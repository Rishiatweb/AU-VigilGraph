"""#12: API inventory from in-scope JavaScript and published API documents."""

import datetime as dt
import json
import socket

import anyio
import httpx
import pytest

from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.http_guard import AddressPolicy, HostRateLimiter, HttpGuard, ManifestExpiredError
from app.layer0_governance.manifest import Scope
from app.layer1_osint.api_extractor import (
    ApiExtractor,
    ApiObservationBuilder,
    ApiStats,
    api_type_of,
    covered_by,
    parse_openapi,
    parse_wsdl,
    redact,
    scan_js,
    version_of,
)
from app.layer1_osint.base import ObservationFactory, SourceMode
from app.layer1_osint.http_fingerprint import HttpFingerprinter
from app.schemas import EdgeType, NodeLabel, ScopeManifest
from app.schemas.nodes import ApiType, AuthScheme

NOW = dt.datetime(2026, 12, 14, 6, 0, tzinfo=dt.timezone.utc)
ROOT = "finbank-demo.internal"
NB = f"https://netbanking.{ROOT}"
SCOPE = Scope(ScopeManifest(
    manifest_id="m", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
    verification_domains=[ROOT], authorised_by="test",
    issued_at=NOW - dt.timedelta(days=1), expires_at=NOW + dt.timedelta(days=30),
))
SECRET = "cha_live_9f8e7d6c5b4a3f2e1d0c"


# --- JavaScript scanning -----------------------------------------------------------------------


def kinds(js):
    return {(h.raw, h.kind) for h in scan_js(js)}


def test_calls_configs_and_api_literals_are_found():
    js = ('axios.create({baseURL: "https://api.finbank-demo.internal/v2"}); fetch("/api/v1/accounts");'
          'axios.get(\'/api/v1/payees\'); $.ajax({url: "/api/v1/statements/" + id}); '
          'x.open("POST", "/legacy/Svc.asmx"); var g = "/graphql"; fetch(`/api/v1/accounts/${id}/tx`);'
          'fetch("search/v2/query")')
    assert kinds(js) == {
        ("https://api.finbank-demo.internal/v2", "apiconfig"), ("/api/v1/accounts", "fetch"),
        ("/api/v1/payees", "axios"), ("/api/v1/statements/", "config"), ("/legacy/Svc.asmx", "xhr"),
        ("/graphql", "literal"), ("/api/v1/accounts/", "fetch"), ("search/v2/query", "fetch"),
    }


@pytest.mark.parametrize("js", [
    'fetch("/static/app.css")', 'var u = {url: "https://twitter.com/finbank"}', '"/about-us"',
    'fetch("/")', 'fetch(`${base}/x`)', 'var p = "/img/logo.png"', 'fetch("data:text/plain,hi")',
    'var t = "/api/v1/spaces in it"',
])
def test_non_api_strings_are_ignored(js):
    assert scan_js(js) == []


def test_strongest_match_kind_wins_per_literal():
    assert kinds('fetch("/api/v1/x")') == {("/api/v1/x", "fetch")}


@pytest.mark.parametrize(("text", "leak"), [
    ('fetch("/api/v1/x?token=abcdef123&lang=en")', "abcdef123"),
    ('const k = "AIzaSyD-very-secret-key-1234567890";', "AIzaSyD"),
    ('const k="AIzaSyD-very-secret-key-12345', "AIzaSyD"),          # window cut after the opening quote
    ('cret-key-1234567890abcdef"; fetch("/api")', "cret-key"),      # window cut before the closing quote
    ('headers: {Authorization: "Bearer abcdefghijkl.mnop"}', "abcdefghijkl"),
    ('var jwt = eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.sig', "eyJhbGciOiJIUzI1"),
])
def test_redaction(text, leak):
    assert leak not in redact(text)


def test_redaction_keeps_paths_and_urls():
    text = 'fetch("/api/v1/accounts/transactions"); fetch("https://api.finbank-demo.internal/v2/payments")'
    assert redact(text) == text


@pytest.mark.parametrize(("url", "api_type", "version"), [
    (f"{NB}/api/v1/accounts", ApiType.REST, "v1"), (f"{NB}/graphql", ApiType.GRAPHQL, None),
    (f"{NB}/legacy/Svc.asmx", ApiType.SOAP, None), (f"{NB}/Service1.svc", ApiType.SOAP, None),
    (f"{NB}/api/2/items", ApiType.REST, "v2"), (f"{NB}/session", ApiType.UNKNOWN, None),
    (f"{NB}/rest/v1.2/x", ApiType.REST, "v1.2"),
])
def test_type_and_version(url, api_type, version):
    assert (api_type_of(url), version_of(url)) == (api_type, version)


# --- API documents ------------------------------------------------------------------------------


def openapi(**extra):
    doc = {"openapi": "3.0.3", "info": {"title": "T", "version": "1.0"}, "paths": {"/a": {"get": {}}}}
    doc.update(extra)
    return json.dumps(doc).encode()


def test_openapi3_servers_security_and_templates():
    body = openapi(
        servers=[{"url": "/api/{ver}", "variables": {"ver": {"default": "v1"}}}, {"url": "https://{env}.x/"}],
        components={"securitySchemes": {"o": {"type": "oauth2"}, "k": {"type": "apiKey"},
                                        "b": {"type": "http", "scheme": "bearer"}}},
        security=[{"k": []}],
        paths={"/accounts/{id}": {"get": {"security": [{"o": []}, {"k": []}]}, "parameters": []},
               "/public": {"get": {"security": []}},
               "/default": {"post": {}},
               "/bearer": {"get": {"security": [{"b": []}]}}})
    doc = parse_openapi(body, f"{NB}/openapi.json")
    eps = {e.url: e for e in doc.endpoints}
    assert set(eps) == {f"{NB}/api/v1/accounts/{{id}}", f"{NB}/api/v1/public", f"{NB}/api/v1/default",
                        f"{NB}/api/v1/bearer"}  # the server with an unresolved variable is skipped
    assert eps[f"{NB}/api/v1/accounts/{{id}}"].auth_scheme is AuthScheme.OAUTH2
    assert eps[f"{NB}/api/v1/accounts/{{id}}"].methods == ["GET"]
    assert eps[f"{NB}/api/v1/public"].auth_scheme is AuthScheme.UNAUTHENTICATED
    assert eps[f"{NB}/api/v1/default"].auth_scheme is AuthScheme.API_KEY  # global security applies
    assert eps[f"{NB}/api/v1/bearer"].auth_scheme is AuthScheme.UNKNOWN  # a bearer token is not assumed JWT
    assert (doc.format, doc.version) == ("openapi 3.0.3", "1.0")


def test_openapi_without_declared_security_is_unknown_not_unauthenticated():
    doc = parse_openapi(openapi(), f"{NB}/openapi.json")
    assert doc.endpoints[0].auth_scheme is AuthScheme.UNKNOWN


def test_swagger2_base_path_and_host():
    body = json.dumps({"swagger": "2.0", "host": f"uat-api.{ROOT}", "basePath": "/svc/v1", "schemes": ["http", "https"],
                       "securityDefinitions": {"basic": {"type": "basic"}}, "security": [{"basic": []}],
                       "paths": {"/c": {"get": {}}}}).encode()
    doc = parse_openapi(body, f"https://uat-api.{ROOT}/swagger.json")
    assert [(e.url, e.auth_scheme) for e in doc.endpoints] == [(f"https://uat-api.{ROOT}/svc/v1/c", AuthScheme.BASIC)]


@pytest.mark.parametrize("body", [
    b"<html><title>Not found</title></html>", b'{"paths": {}}', b'{"openapi": "3.0.0", "paths": []}',
    b'{"swagger": "1.2", "paths": {}}', b"[]", b"\xff\xfe garbage",
])
def test_not_a_document(body):
    assert parse_openapi(body, f"{NB}/openapi.json") is None


def test_path_limit():
    body = openapi(paths={f"/p{i}": {"get": {}} for i in range(600)})
    doc = parse_openapi(body, f"{NB}/openapi.json")
    assert len(doc.endpoints) == 500 and doc.truncated_paths == 100


WSDL = b"""<?xml version="1.0"?><definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
 xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" name="Svc"><portType><operation name="GetBalance"/></portType>
 <service><port><soap:address location="https://netbanking.finbank-demo.internal/legacy/Svc.asmx"/></port></service>
</definitions>"""


def test_wsdl():
    doc = parse_wsdl(WSDL, f"{NB}/legacy/Svc.asmx?wsdl")
    assert [e.url for e in doc.endpoints] == [f"{NB}/legacy/Svc.asmx"]
    assert doc.operations == ["GetBalance"] and doc.format == "wsdl 1.1"


@pytest.mark.parametrize("body", [
    b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><definitions>&lol;</definitions>',
    b"<html><body>error</body></html>", b"not xml", b"<definitions><unclosed></definitions>",
])
def test_unsafe_or_invalid_wsdl_is_refused(body):
    assert parse_wsdl(body, f"{NB}/x.asmx?wsdl") is None


def test_coverage_by_template_and_prefix():
    doc = parse_openapi(openapi(servers=[{"url": "/api/v1"}], paths={"/accounts/{id}/tx": {"get": {}}}),
                        f"{NB}/openapi.json")
    assert covered_by(f"{NB}/api/v1/accounts/42/tx", [doc]) is doc
    assert covered_by(f"{NB}/api/v1/accounts", [doc]) is doc          # a base of a documented path
    assert covered_by(f"{NB}/api/v1/statements", [doc]) is None
    assert covered_by(f"https://www.{ROOT}/api/v1/accounts/42/tx", [doc]) is None  # other host


# --- collection through the guard (mock network) ------------------------------------------------


class Net:
    def __init__(self, routes, fail=()):
        self.routes, self.fail, self.seen = routes, set(fail), []

    def __call__(self, request):
        url = str(request.url)
        self.seen.append(url)
        assert request.method == "GET" and "cookie" not in {k.lower() for k in request.headers}
        if url in self.fail:
            raise httpx.ConnectError("connection refused", request=request)
        return self.routes.get(url, httpx.Response(404, text="<html><title>Not Found</title></html>",
                                                   headers={"content-type": "text/html"}))


def guard(net, now=lambda: NOW):
    async def resolve(host, port):
        if host == f"down.{ROOT}":
            raise socket.gaierror("nxdomain")
        return ["203.0.113.10"]
    return HttpGuard(SCOPE, ControlRoom(), transport=httpx.MockTransport(net), rate_limiter=HostRateLimiter(30),
                     address_policy=AddressPolicy(SCOPE, resolve), now=now)


PAGE = (f'<html><head><title>NetBanking</title><script src="/static/app.js"></script>'
        f'<script src="https://cdn.vendor-demo.example/lib.js"></script>'
        f'<script>window.cfg = {{apiBaseUrl: "https://down.{ROOT}/v3"}};</script></head></html>')
APP_JS = (f'fetch("/api/v1/accounts"); fetch("/api/v1/statements/" + id); x.open("GET", "/legacy/Svc.asmx");'
          f'fetch("https://api.chatassist-demo.example/v1/session", {{headers: {{"x-api-key": "{SECRET}"}}}});'
          f'var h = {{"Authorization": "Bearer " + t}};')
SPEC = openapi(servers=[{"url": "/api/v1"}], components={"securitySchemes": {"o": {"type": "oauth2"}}},
               security=[{"o": []}], paths={"/accounts": {"get": {}}, "/elsewhere": {"get": {}}})


def routes(**overrides):
    r = {
        f"{NB}/": httpx.Response(200, text=PAGE, headers=[
            ("content-type", "text/html"),
            ("content-security-policy", f"default-src 'self'; connect-src 'self' https://uat-api.{ROOT}")]),
        f"{NB}/static/app.js": httpx.Response(200, text=APP_JS, headers={"content-type": "application/javascript"}),
        f"{NB}/openapi.json": httpx.Response(200, content=SPEC, headers={"content-type": "application/json"}),
        f"{NB}/legacy/Svc.asmx?wsdl": httpx.Response(200, content=WSDL, headers={"content-type": "text/xml"}),
    }
    r.update(overrides)
    return r


def collect(net, *, mode=SourceMode.LIVE, folder=None, scope=SCOPE):
    g = guard(net) if mode is not SourceMode.REPLAY else None

    async def run():
        http = HttpFingerprinter(scope, g, mode, folder)
        api = ApiExtractor(scope, g, mode, folder)
        record = await http.fingerprint(f"netbanking.{ROOT}")
        collection = await api.collect([record])
        if g is not None:
            await g.aclose()
        return collection, api

    collection, api = anyio.run(run)
    label = lambda h: NodeLabel.ROOT_DOMAIN if h == ROOT else NodeLabel.SUBDOMAIN  # noqa: E731
    stats = ApiStats()
    observations = ApiObservationBuilder(ObservationFactory("s", NOW), scope, label).build(collection, stats)
    return observations, api, stats


def endpoints(observations):
    out = {}
    for o in observations:
        if o.kind == "node" and o.label is NodeLabel.API_ENDPOINT:
            out[o.key] = o.properties
    return out


def test_requests_made_and_never_made():
    net = Net(routes())
    collect(net)
    fetched = set(net.seen)
    assert f"{NB}/static/app.js" in fetched and f"{NB}/legacy/Svc.asmx?wsdl" in fetched
    assert "https://cdn.vendor-demo.example/lib.js" not in fetched          # third-party code is never fetched
    assert not any("chatassist" in u for u in fetched)                       # third-party APIs are never called
    assert f"{NB}/api/v1/accounts" not in fetched                            # discovered endpoints are never called
    assert f"{NB}/legacy/Svc.asmx" not in fetched
    # Document probing stops at the first valid document; CSP connect-src origins are probed too.
    assert [u for u in net.seen if u.startswith(NB) and u.endswith((".json", "api-docs"))] == [f"{NB}/openapi.json"]
    assert f"https://uat-api.{ROOT}/openapi.json" in fetched and f"https://uat-api.{ROOT}/v3/api-docs" in fetched


def test_inventory_documentation_and_auth():
    obs, _, stats = collect(Net(routes()))
    eps = endpoints(obs)
    accounts = eps[f"{NB}/api/v1/accounts"]
    assert accounts["documented"] is True and accounts["doc_url"] == f"{NB}/openapi.json"
    assert accounts["auth_scheme"] == "OAuth2" and accounts["discovered_via"] == ["js_bundle", "openapi"]
    assert accounts["attributes"]["bundle_auth_hints"] == ["api_key", "bearer"]
    statements = eps[f"{NB}/api/v1/statements"]
    assert statements["documented"] is False and "auth_scheme" not in statements  # never guessed
    soap = eps[f"{NB}/legacy/Svc.asmx"]
    assert soap["api_type"] == "SOAP" and soap["documented"] is True and soap["discovered_via"] == ["js_bundle", "wsdl"]
    # down.<root> could not be reached: its documentation status is unknown, not "undocumented".
    down = eps[f"https://down.{ROOT}/v3"]
    assert "documented" not in down and down["version"] == "v3"
    assert (stats.documented, stats.undocumented) == (3, 1)


def test_exposes_api_and_third_party_dependency():
    obs, _, stats = collect(Net(routes()))
    exposes = {(o.edge.from_key, o.edge.to_key) for o in obs if o.kind == "edge" and o.edge.type is EdgeType.EXPOSES_API}
    assert (f"netbanking.{ROOT}", f"{NB}/api/v1/accounts") in exposes
    assert (f"down.{ROOT}", f"https://down.{ROOT}/v3") in exposes
    depends = [o for o in obs if o.kind == "edge" and o.edge.type is EdgeType.DEPENDS_ON]
    assert [(o.edge.from_key, o.edge.to_key) for o in depends] == [(f"netbanking.{ROOT}", "chatassist-demo.example")]
    assert depends[0].properties["discovered_via"] == ["js_api"]
    assert stats.third_party_apis == 1


def test_secrets_never_reach_evidence():
    obs, _, _ = collect(Net(routes()))
    text = json.dumps([o.model_dump(mode="json") for o in obs])
    assert SECRET not in text and "9f8e7d6c" not in text


def test_documents_for_other_organisations_are_not_recorded():
    spec = openapi(servers=[{"url": "https://api.other-bank.example/v1"}], paths={"/x": {"get": {}}})
    obs, api, _ = collect(Net(routes(**{f"{NB}/openapi.json": httpx.Response(200, content=spec)})))
    assert not any("other-bank" in k for k in endpoints(obs))
    assert any("outside the manifest" in s for s in api.stats.skipped)


def test_soft_404_bundle_and_html_document_are_ignored():
    net = Net(routes(**{
        f"{NB}/static/app.js": httpx.Response(200, text="<html>login</html>", headers={"content-type": "text/html"}),
        f"{NB}/openapi.json": httpx.Response(200, text="<html>app shell</html>", headers={"content-type": "text/html"}),
    }))
    obs, api, stats = collect(net)
    assert any("served HTML" in s for s in api.stats.skipped)
    assert f"{NB}/swagger.json" in net.seen and f"{NB}/v3/api-docs" in net.seen  # kept looking
    assert api.stats.bundles == 0


def test_record_then_replay_is_identical(tmp_path):
    live, recorded, _ = collect(Net(routes()), mode=SourceMode.RECORD, folder=tmp_path)
    offline = Net({})
    replayed, api, _ = collect(offline, mode=SourceMode.REPLAY, folder=tmp_path)
    assert offline.seen == [] and api.stats.requests == recorded.stats.requests
    assert sorted(o.observation_id for o in live) == sorted(o.observation_id for o in replayed)
    assert api.stats.skipped == recorded.stats.skipped


def test_passive_only_scope_fetches_nothing():
    passive = Scope(SCOPE.manifest.model_copy(update={"verification_domains": []}))
    net = Net(routes())
    record = {"host": f"netbanking.{ROOT}", "attempts": [{
        "outcome": "response", "url": f"{NB}/", "status": 200, "headers": [["content-type", "text/html"]],
        "redirect_chain": [], "truncated": False, "body_b64": __import__("base64").b64encode(PAGE.encode()).decode()}]}

    async def run():
        g = guard(net)
        api = ApiExtractor(passive, g)
        await api.collect([record])
        await g.aclose()
        return api

    api = anyio.run(run)
    assert net.seen == [] and api.stats.requests == 0


def test_manifest_expiry_stops_the_scan():
    net = Net(routes())
    record = {"host": f"netbanking.{ROOT}", "attempts": [{
        "outcome": "response", "url": f"{NB}/", "status": 200, "headers": [["content-type", "text/html"]],
        "redirect_chain": [], "truncated": False, "body_b64": __import__("base64").b64encode(PAGE.encode()).decode()}]}

    async def run():
        g = guard(net, now=lambda: NOW + dt.timedelta(days=31))
        try:
            await ApiExtractor(SCOPE, g).collect([record])
        finally:
            await g.aclose()

    with pytest.raises(ManifestExpiredError):
        anyio.run(run)


def test_signed_url_values_never_reach_evidence():
    """[review] page, script and document URLs are stored without their query values."""
    import base64

    page = PAGE.replace('/static/app.js"', '/static/app.js?sig=SCRIPT-SIGNATURE-123"')
    net = Net(routes(**{
        f"{NB}/static/app.js?sig=SCRIPT-SIGNATURE-123": httpx.Response(
            200, text=APP_JS, headers={"content-type": "application/javascript"}),
        f"{NB}/openapi.json": httpx.Response(302, headers={"location": f"{NB}/docs/openapi.json?token=DOC-TOKEN-456"}),
        f"{NB}/docs/openapi.json?token=DOC-TOKEN-456": httpx.Response(200, content=SPEC),
    }))
    record = {"host": f"netbanking.{ROOT}", "attempts": [{
        "outcome": "response", "url": f"{NB}/?session=PAGE-TOKEN-789", "status": 200,
        "headers": [["content-type", "text/html"]], "redirect_chain": [], "truncated": False,
        "body_b64": base64.b64encode(page.encode()).decode()}]}

    async def run():
        g = guard(net)
        api = ApiExtractor(SCOPE, g)
        collection = await api.collect([record])
        await g.aclose()
        return collection, api

    collection, api = anyio.run(run)
    label = lambda h: NodeLabel.SUBDOMAIN  # noqa: E731
    obs = ApiObservationBuilder(ObservationFactory("s", NOW), SCOPE, label).build(collection)
    text = json.dumps([o.model_dump(mode="json") for o in obs]) + json.dumps(api.stats.skipped)
    for token in ("SCRIPT-SIGNATURE-123", "DOC-TOKEN-456", "PAGE-TOKEN-789"):
        assert token not in text
    assert f"{NB}/static/app.js?sig=[redacted]" in text and f"{NB}/docs/openapi.json?token=[redacted]" in text
    assert endpoints(obs)[f"{NB}/api/v1/accounts"]["doc_url"] == f"{NB}/docs/openapi.json?token=[redacted]"


def test_recorded_api_files_keep_no_query_values(tmp_path):
    """[#74] document redirects and signed script URLs are persisted without query values; replay matches."""
    page = PAGE.replace('/static/app.js"', '/static/app.js?sig=SCRIPT-SIGNATURE-123"')
    live_routes = routes(**{
        f"{NB}/": httpx.Response(200, text=page, headers={"content-type": "text/html"}),
        f"{NB}/static/app.js?sig=SCRIPT-SIGNATURE-123": httpx.Response(
            200, text=APP_JS, headers={"content-type": "application/javascript"}),
        f"{NB}/openapi.json": httpx.Response(302, headers={"location": f"{NB}/docs/openapi.json?token=DOC-TOKEN-456"}),
        f"{NB}/docs/openapi.json?token=DOC-TOKEN-456": httpx.Response(200, content=SPEC),
    })
    live, recorded, _ = collect(Net(live_routes), mode=SourceMode.RECORD, folder=tmp_path)
    saved = "".join(f.read_text(encoding="utf-8") for f in sorted(tmp_path.rglob("*.json")))
    for token in ("SCRIPT-SIGNATURE-123", "DOC-TOKEN-456"):
        assert token not in saved, token
    assert "openapi.json?token=[redacted]" in saved
    offline = Net({})
    replayed, api, _ = collect(offline, mode=SourceMode.REPLAY, folder=tmp_path)
    assert offline.seen == [] and api.stats.skipped == recorded.stats.skipped
    assert sorted(o.observation_id for o in live) == sorted(o.observation_id for o in replayed)


def test_incomplete_document_check_leaves_documented_unset(tmp_path):
    """[review] a 404 followed by a missing replay record is not a completed check."""
    import hashlib

    live_routes = routes()
    del live_routes[f"{NB}/openapi.json"]  # 404 for the first path
    collect(Net(live_routes), mode=SourceMode.RECORD, folder=tmp_path)
    url = f"{NB}/swagger.json"
    (tmp_path / "api" / f"netbanking.{ROOT}__{hashlib.sha256(url.encode()).hexdigest()[:16]}.json").unlink()

    obs, api, stats = collect(Net({}), mode=SourceMode.REPLAY, folder=tmp_path)
    eps = endpoints(obs)
    assert "documented" not in eps[f"{NB}/api/v1/accounts"] and "documented" not in eps[f"{NB}/api/v1/statements"]
    # The WSDL documents its own service, and only that.
    assert eps[f"{NB}/legacy/Svc.asmx"]["documented"] is True
    assert any("not recorded" in s for s in api.stats.skipped)
    assert f"api {NB}: documentation status left unknown" in api.stats.skipped
    assert stats.undocumented == 0


@pytest.mark.parametrize("status", [401, 403, 408])
def test_denied_or_timed_out_probe_stays_unknown_after_replay(tmp_path, status):
    """[#75] the recorded denial replays to the same unknown documentation status."""
    live_routes = routes(**{f"{NB}/openapi.json": httpx.Response(status, text="no")})
    collect(Net(live_routes), mode=SourceMode.RECORD, folder=tmp_path)
    obs, _, stats = collect(Net({}), mode=SourceMode.REPLAY, folder=tmp_path)
    assert "documented" not in endpoints(obs)[f"{NB}/api/v1/accounts"] and stats.undocumented == 0


@pytest.mark.parametrize("status", [404, 410, 204])
def test_absent_answers_complete_the_check(status):
    """[#75] control: 404, 410 and 204 on every path establish that the origin has no document."""
    live_routes = routes(**{f"{NB}/{p}": httpx.Response(status) for p in ("openapi.json", "swagger.json",
                                                                          "v3/api-docs")})
    obs, api, stats = collect(Net(live_routes))
    assert endpoints(obs)[f"{NB}/api/v1/accounts"]["documented"] is False and stats.undocumented > 0
    assert not any(NB in note and "status left unknown" in note for note in api.stats.skipped)


@pytest.mark.parametrize("found", [True, False], ids=["later_document", "still_incomplete"])
def test_fallback_reports_one_final_status_per_origin(tmp_path, found):
    """Keep both failed paths in the summary, even when the last path establishes coverage."""
    live_routes = routes(**{
        f"{NB}/openapi.json": httpx.Response(403),
        f"{NB}/swagger.json": httpx.Response(302, headers={"location": "https://docs.other.example/spec"}),
        f"{NB}/v3/api-docs": httpx.Response(200, content=SPEC) if found else httpx.Response(404),
    })
    live, recorded, _ = collect(Net(live_routes), mode=SourceMode.RECORD, folder=tmp_path)
    replay, offline, _ = collect(Net({}), mode=SourceMode.REPLAY, folder=tmp_path)
    assert endpoints(live) == endpoints(replay)
    assert recorded.stats.skipped == offline.stats.skipped
    account = endpoints(live)[f"{NB}/api/v1/accounts"]
    reasons = [f"api {NB}/openapi.json: HTTP 403", f"api {NB}/swagger.json: OutOfScopeRedirectError"]
    if found:
        assert account["documented"] is True and account["doc_url"] == f"{NB}/v3/api-docs"
    else:
        assert "documented" not in account
        reasons.append(f"api {NB}: documentation status left unknown")
    assert [note for note in offline.stats.skipped if NB in note] == reasons
    # The unreachable origin on the same page keeps its own independent outcome.
    assert offline.stats.skipped.count(f"api https://down.{ROOT}: documentation status left unknown") == 1


def test_all_probes_answering_without_a_document_is_conclusive():
    live_routes = routes()
    del live_routes[f"{NB}/openapi.json"]
    obs, _, stats = collect(Net(live_routes))
    eps = endpoints(obs)
    assert eps[f"{NB}/api/v1/accounts"]["documented"] is False
    assert eps[f"{NB}/api/v1/accounts"]["attributes"]["documentation_checked"] == [
        f"{NB}/openapi.json", f"{NB}/swagger.json", f"{NB}/v3/api-docs"]


@pytest.mark.parametrize("first", [
    httpx.Response(200, content=b"{" + b" " * (2 * 1024 * 1024 + 16), headers={"content-type": "application/json"}),
    httpx.Response(503, text="maintenance"),
    httpx.Response(429, text="slow down"),
    httpx.Response(401, text="sign in", headers={"www-authenticate": "Bearer"}),
    httpx.Response(403, text="forbidden"),
    httpx.Response(407, text="proxy authentication required"),
    httpx.Response(408, text="request timeout"),
    httpx.Response(302, headers={"location": "https://docs.other.example/openapi.json"}),
], ids=["truncated_200", "http_503", "http_429", "http_401", "http_403", "http_407", "http_408",
        "out_of_scope_redirect"])
def test_inconclusive_probe_leaves_documented_unset(first):
    """[review, #75] a truncated 200, 5xx, 429, access denial (401, 403, 407), timeout (408) or an
    unfollowed redirect, followed by two 404s, is not a completed check."""
    live_routes = routes(**{f"{NB}/openapi.json": first})
    obs, api, stats = collect(Net(live_routes))
    eps = endpoints(obs)
    assert "documented" not in eps[f"{NB}/api/v1/accounts"] and "documented" not in eps[f"{NB}/api/v1/statements"]
    assert stats.undocumented == 0
    assert api.stats.skipped.count(f"api {NB}: documentation status left unknown") == 1
