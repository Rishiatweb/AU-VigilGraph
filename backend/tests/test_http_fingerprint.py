"""#8 (part 3): HTTP fingerprinting through the scope guard."""

import base64
import datetime as dt
import json
import socket

import httpx
import pytest

from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.http_guard import AddressPolicy, HostRateLimiter, HttpGuard
from app.layer0_governance.manifest import Scope
from app.layer1_osint.base import ObservationFactory, SourceMode
from app.layer1_osint.http_fingerprint import (
    HttpFingerprinter,
    HttpObservationBuilder,
    auth_protocol,
    cookie_flags,
    csp_hosts,
    edge_vendors,
    favicon_hash,
    looks_like_image,
    murmur3_32,
    parse_page,
    redact_set_cookie,
    safe_headers,
)
from app.layer1_osint.tech_signatures import detect
from app.schemas import EdgeType, NodeLabel, ScopeManifest

NOW = dt.datetime(2026, 12, 14, 6, 0, tzinfo=dt.timezone.utc)
ROOT = "finbank-demo.internal"
SCOPE = Scope(ScopeManifest(
    manifest_id="m", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
    verification_domains=[ROOT], authorised_by="test",
    issued_at=NOW - dt.timedelta(days=1), expires_at=NOW + dt.timedelta(days=30),
))
ICO = b"\x00\x00\x01\x00\x01\x00\x10\x10" + bytes(range(64))


# --- pure helpers --------------------------------------------------------------------------


def test_murmur3_matches_mmh3_reference_values():
    assert murmur3_32(b"foo") == -156908512
    assert murmur3_32(b"hello") == 613153351
    assert murmur3_32(b"foo", seed=42) == -1322301282
    assert murmur3_32(b"") == 0
    assert favicon_hash(ICO) == murmur3_32(base64.encodebytes(ICO))


def test_soft_404_is_not_an_icon():
    assert looks_like_image(ICO) and looks_like_image(b"\x89PNG\r\n") and looks_like_image(b"<svg xmlns=...>")
    assert not looks_like_image(b"<!doctype html><title>Not found</title>")


def test_parser_tolerates_broken_html_and_extracts_signals():
    html = (b"<html><head><title>  NetBanking &amp; Cards |\n Login </title>"
            b"<meta name=Generator content='WordPress 6.4.2'><link rel='shortcut icon' href='/i.ico'>"
            b"<script src='https://code.jquery.com/jquery-1.12.4.min.js'></script>"
            b"<script src=/app.js integrity=sha384-abc></script><div><form><input TYPE=Password name=p>"
            b"<script>var x = '<title>fake</title>';</script>")
    page = parse_page(html, "text/html; charset=utf-8")
    assert page.title == "NetBanking & Cards | Login"
    assert page.password_input and page.generator == "WordPress 6.4.2" and page.icons == ["/i.ico"]
    assert page.scripts == [("https://code.jquery.com/jquery-1.12.4.min.js", False), ("/app.js", True)]
    assert parse_page(b'{"status": "ok"}', "application/json") is None


def test_charset_from_header_and_meta():
    assert parse_page("<title>Café</title>".encode("latin-1"), "text/html; charset=iso-8859-1").title == "Café"
    body = b"<meta charset='windows-1252'><title>\x93quoted\x94</title>"
    assert parse_page(body, "text/html").title == "“quoted”"
    assert parse_page(b"<title>x</title>", "text/html; charset=bogus-charset").title == "x"


def test_cookie_values_are_redacted_and_flags_kept():
    assert redact_set_cookie("sid=s3cr3t; Path=/; Secure; HttpOnly") == "sid=<redacted>; Path=/; Secure; HttpOnly"
    flags = cookie_flags([["set-cookie", "sid=<redacted>; Secure; HttpOnly; SameSite=Strict"],
                          ["Set-Cookie", "pref=<redacted>"]])
    assert flags == [{"name": "pref", "secure": False, "httponly": False, "samesite": None},
                     {"name": "sid", "secure": True, "httponly": True, "samesite": "Strict"}]


def test_csp_hosts():
    policy = ("default-src 'self'; script-src 'self' 'nonce-abc' https://js.stripe.com *.googletagmanager.com "
              "data: blob:; img-src *; connect-src https://api.razorpay.com wss://rt.example.net; "
              "report-uri https://r.example.org")
    assert csp_hosts(policy) == {"api.razorpay.com": ["connect-src"], "googletagmanager.com": ["script-src"],
                                 "js.stripe.com": ["script-src"], "rt.example.net": ["connect-src"]}


def test_edge_vendors_and_auth_protocol():
    assert edge_vendors([["Server", "cloudflare"], ["CF-RAY", "1"]]) == {"cloudflare.com": "cdn"}
    assert edge_vendors([["Server", "AkamaiGHost"], ["X-Iinfo", "1"]]) == {"akamai.com": "cdn", "imperva.com": "waf"}
    assert auth_protocol("https://login.microsoftonline.com/t/oauth2/v2.0/authorize?client_id=x&scope=openid") == "oidc"
    assert auth_protocol("https://idp.okta.com/app/sso/saml?SAMLRequest=abc") == "saml"
    assert auth_protocol("https://idp.example/authorize?response_type=code") == "oauth2"


@pytest.mark.parametrize(("headers", "scripts", "expected"), [
    ([("Server", "nginx/1.18.0 (Ubuntu)")], [], {("f5", "nginx", "1.18.0")}),
    ([("Server", "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f")], [],
     {("apache", "http_server", "2.4.41"), ("openssl", "openssl", "1.1.1f")}),
    ([("Server", "Apache-Coyote/1.1")], [], {("apache", "tomcat", None)}),
    ([("X-Powered-By", "Express")], [], {("expressjs", "express", None)}),
    ([("X-Powered-By", "PHP/7.4.3"), ("X-AspNet-Version", "4.0.30319")], [],
     {("php", "php", "7.4.3"), ("microsoft", "asp.net", "4.0.30319")}),
    ([], ["https://code.jquery.com/jquery-1.12.4.min.js", "https://code.jquery.com/ui/1.12.1/jquery-ui.min.js"],
     {("jquery", "jquery", "1.12.4"), ("jqueryui", "jquery_ui", None)}),
    ([], ["https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.min.js",
          "https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.bundle.min.js"],
     {("jquery", "jquery", "3.5.1"), ("getbootstrap", "bootstrap", "4.3.1")}),
    # The same product with and without a version on one page: keep only the versioned one.
    ([], ["/static/jquery.min.js", "https://code.jquery.com/jquery-3.6.0.min.js"], {("jquery", "jquery", "3.6.0")}),
    ([("Server", "nginx/1.18.0;rm -rf")], [], {("f5", "nginx", "1.18.0")}),
    ([("Server", "SecretServer"), ("X-Powered-By", "Expressive")], ["/my-jquery-plugin.js"], set()),
])
def test_signatures(headers, scripts, expected):
    found = {(m.vendor, m.product, m.version) for m in detect(headers, [], None, scripts)}
    assert found == expected
    for m in detect(headers, [], None, scripts):
        assert m.cpe.startswith(f"cpe:2.3:a:{m.vendor}:{m.product}:") and m.cpe.count(":") == 12


def test_cookie_and_generator_signals():
    found = {(m.product, m.version, m.field) for m in detect([], ["PHPSESSID"], "WordPress 6.4.2", [])}
    assert found == {("php", None, "cookie"), ("wordpress", "6.4.2", "meta:generator")}


# --- live fetching through the guard (mock network) -----------------------------------------


class Net:
    def __init__(self, routes, fail=()):
        self.routes, self.fail, self.seen = routes, set(fail), []

    def __call__(self, request):
        url = str(request.url)
        self.seen.append(url)
        assert "cookie" not in {k.lower() for k in request.headers}
        if url in self.fail:
            raise httpx.ConnectError("connection refused", request=request)
        return self.routes.get(url, httpx.Response(404, text="<html><title>Not Found</title></html>",
                                                   headers={"content-type": "text/html"}))


def resolver(mapping):
    async def resolve(host, port):
        if host not in mapping:
            raise socket.gaierror("nxdomain")
        return mapping[host]
    return resolve


def fingerprinter(net, *, mapping=None, mode=SourceMode.LIVE, folder=None, events=None):
    mapping = mapping or {h: ["203.0.113.10"] for h in (f"www.{ROOT}", ROOT, f"netbanking.{ROOT}",
                                                         f"mail.{ROOT}", f"api.{ROOT}")}
    guard = HttpGuard(SCOPE, ControlRoom(), transport=httpx.MockTransport(net), rate_limiter=HostRateLimiter(30),
                      address_policy=AddressPolicy(SCOPE, resolver(mapping)), now=lambda: NOW,
                      on_event=(events.append if events is not None else None))
    return HttpFingerprinter(SCOPE, guard, mode, folder)


LOGIN_PAGE = (
    "<html><head><title>FinBank NetBanking | Login</title><link rel=icon href=/static/fav.ico>"
    "<script src='https://code.jquery.com/jquery-1.12.4.min.js'></script>"
    "<script src='https://www.googletagmanager.com/gtm.js?id=GTM-1' integrity='sha384-x'></script>"
    "<script src='https://static.finbank-demo.internal/app.js'></script></head>"
    "<body><form action=/session><input type=password name=pin></form></body></html>"
)


def login_routes():
    return {
        f"https://netbanking.{ROOT}/": httpx.Response(200, text=LOGIN_PAGE, headers=[
            ("content-type", "text/html; charset=utf-8"), ("server", "nginx/1.18.0"),
            ("strict-transport-security", "max-age=31536000"),
            ("content-security-policy", "script-src 'self' code.jquery.com https://js.stripe.com"),
            ("set-cookie", "sid=SECRET-SESSION; Secure; HttpOnly"), ("set-cookie", "lang=en"),
            ("x-environment", "Production"),
        ]),
        f"https://netbanking.{ROOT}/static/fav.ico": httpx.Response(200, content=ICO,
                                                                     headers={"content-type": "image/x-icon"}),
    }


def build(record, scope=SCOPE):
    label = lambda h: NodeLabel.ROOT_DOMAIN if h == ROOT else NodeLabel.SUBDOMAIN  # noqa: E731
    observations, techs, vendors = HttpObservationBuilder(ObservationFactory("s", NOW), scope, label).build(record)
    return observations, techs, vendors


def node(observations, label, key, source="http_fingerprint"):
    return next(o for o in observations if o.kind == "node" and o.label is label and o.key == key
                and o.source == source)


def edges(observations, edge_type):
    return {(o.edge.from_key, o.edge.to_key): o.properties for o in observations
            if o.kind == "edge" and o.edge.type is edge_type}


@pytest.mark.anyio
async def test_login_page_fingerprint():
    net = Net(login_routes())
    record = await fingerprinter(net).fingerprint(f"netbanking.{ROOT}")
    assert net.seen == [f"https://netbanking.{ROOT}/", f"https://netbanking.{ROOT}/static/fav.ico"]
    assert "SECRET-SESSION" not in json.dumps(record)  # cookie values never recorded

    obs, techs, vendors = build(record)
    host = node(obs, NodeLabel.SUBDOMAIN, f"netbanking.{ROOT}").properties
    assert host["http_status"] == 200 and host["page_title"] == "FinBank NetBanking | Login"
    assert host["is_login_portal"] is True and host["is_admin_interface"] is False
    assert host["favicon_mmh3"] == favicon_hash(ICO)
    assert host["security_headers"]["x-environment"] == "Production"
    assert set(host["attributes"]["missing_security_headers"]) == {"x-content-type-options", "x-frame-options",
                                                                   "referrer-policy"}
    assert [c["name"] for c in host["attributes"]["cookie_flags"]] == ["lang", "sid"]
    assert "SECRET-SESSION" not in json.dumps([o.model_dump(mode="json") for o in obs])

    runs = edges(obs, EdgeType.RUNS_TECH)
    assert set(runs) == {(f"netbanking.{ROOT}", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"),
                         (f"netbanking.{ROOT}", "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*")}
    loads = edges(obs, EdgeType.LOADS_SCRIPT)
    assert set(loads) == {(f"netbanking.{ROOT}", "jquery.com"), (f"netbanking.{ROOT}", "googletagmanager.com")}
    assert loads[(f"netbanking.{ROOT}", "jquery.com")]["sri_present"] is False
    assert loads[(f"netbanking.{ROOT}", "googletagmanager.com")]["sri_present"] is True
    csp = edges(obs, EdgeType.DEPENDS_ON)
    assert set(csp) == {(f"netbanking.{ROOT}", "jquery.com"), (f"netbanking.{ROOT}", "stripe.com")}
    assert (techs, vendors) == (2, 3)  # own static host is not a vendor


@pytest.mark.anyio
async def test_redirect_to_another_authorised_host_moves_page_facts():
    net = Net({f"https://{ROOT}/": httpx.Response(301, headers={"location": f"https://www.{ROOT}/"}),
               f"https://www.{ROOT}/": httpx.Response(200, text="<title>FinBank</title>",
                                                      headers={"content-type": "text/html", "server": "AkamaiGHost"})})
    record = await fingerprinter(net).fingerprint(ROOT)
    obs, _, _ = build(record)
    www = node(obs, NodeLabel.SUBDOMAIN, f"www.{ROOT}").properties
    assert www["page_title"] == "FinBank" and www["attributes"]["redirect_chain"] == [f"https://{ROOT}/"]
    apex = node(obs, NodeLabel.ROOT_DOMAIN, ROOT).properties  # RootDomain: no page fields, only attributes
    assert apex == {"attributes": {"redirects_to": f"https://www.{ROOT}/"}}
    assert set(edges(obs, EdgeType.PROTECTED_BY)) == {(f"www.{ROOT}", "akamai.com")}


@pytest.mark.anyio
async def test_root_domain_page_facts_fit_the_contract():
    net = Net({f"https://{ROOT}/": httpx.Response(200, text="<title>Apex</title>", headers={"content-type": "text/html"})})
    obs, _, _ = build(await fingerprinter(net).fingerprint(ROOT))
    apex = node(obs, NodeLabel.ROOT_DOMAIN, ROOT).properties
    assert set(apex) == {"attributes"} and apex["attributes"]["page_title"] == "Apex"


@pytest.mark.anyio
async def test_non_redirecting_apex_keeps_page_facts_nested_under_attributes():
    """Schema guard for consumers (env classifier): a RootDomain that serves its own page carries
    page_title and security_headers inside attributes, never as top-level properties."""
    net = Net({f"https://{ROOT}/": httpx.Response(200, text="<title>FinBank UAT Portal</title>", headers=[
        ("content-type", "text/html"), ("x-environment", "UAT"), ("strict-transport-security", "max-age=1")])})
    obs, _, _ = build(await fingerprinter(net).fingerprint(ROOT))
    apex = node(obs, NodeLabel.ROOT_DOMAIN, ROOT).properties
    assert set(apex) == {"attributes"}
    attrs = apex["attributes"]
    assert "redirects_to" not in attrs and "redirect_chain" not in attrs
    assert attrs["page_title"] == "FinBank UAT Portal"
    assert attrs["security_headers"] == {"strict-transport-security": "max-age=1", "x-environment": "UAT"}
    assert attrs["http_status"] == 200 and attrs["final_url"] == f"https://{ROOT}/"


@pytest.mark.anyio
async def test_identity_provider_redirect_is_recorded_not_followed():
    target = "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize?client_id=1&scope=openid"
    net = Net({f"https://mail.{ROOT}/": httpx.Response(302, headers={"location": target})})
    record = await fingerprinter(net).fingerprint(f"mail.{ROOT}")
    assert net.seen == [f"https://mail.{ROOT}/"]  # the IdP is never contacted
    obs, _, vendors = build(record)
    auth = edges(obs, EdgeType.AUTHENTICATES_VIA)
    assert auth == {(f"mail.{ROOT}", "microsoftonline.com"): {"protocol": "oidc",
                                                              "redirect_host": "login.microsoftonline.com"}}
    assert node(obs, NodeLabel.SUBDOMAIN, f"mail.{ROOT}").properties["attributes"]["redirects_out_of_scope_to"] == (
        "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize?client_id=[redacted]&scope=[redacted]")
    assert vendors == 1


@pytest.mark.anyio
async def test_https_failure_falls_back_to_http_once():
    net = Net({f"http://api.{ROOT}/": httpx.Response(200, json={"status": "ok"},
                                                     headers={"x-powered-by": "Express"})},
              fail={f"https://api.{ROOT}/"})
    record = await fingerprinter(net).fingerprint(f"api.{ROOT}")
    assert net.seen == [f"https://api.{ROOT}/", f"http://api.{ROOT}/"]
    assert "favicon" not in record  # JSON, not a page: no favicon request
    obs, techs, _ = build(record)
    host = node(obs, NodeLabel.SUBDOMAIN, f"api.{ROOT}").properties
    assert "page_title" not in host and "strict-transport-security" not in host["attributes"]["missing_security_headers"]
    assert techs == 1


@pytest.mark.anyio
async def test_soft_404_favicon_is_ignored():
    net = Net({f"https://www.{ROOT}/": httpx.Response(200, text="<title>x</title>", headers={"content-type": "text/html"})})
    record = await fingerprinter(net).fingerprint(f"www.{ROOT}")
    assert record["favicon"]["status"] == 404
    obs, _, _ = build(record)
    assert "favicon_mmh3" not in node(obs, NodeLabel.SUBDOMAIN, f"www.{ROOT}").properties


@pytest.mark.anyio
async def test_unsafe_or_unresolvable_hosts_are_not_contacted():
    net, events = Net({}), []
    fp = fingerprinter(net, mapping={f"www.{ROOT}": ["10.0.0.7"]}, events=events)
    record = await fp.fingerprint(f"www.{ROOT}")
    assert net.seen == [] and record["attempts"][-1]["type"] == "UnsafeAddressError"
    assert events[-1].action == "refused"
    record = await fp.fingerprint(f"mail.{ROOT}")
    assert net.seen == [] and record["attempts"][-1]["type"] == "UnresolvableHostError"
    assert len(fp.stats.skipped) == 2 and build(record)[0] == []


@pytest.mark.anyio
async def test_out_of_scope_host_is_not_fetched():
    net = Net({})
    assert await fingerprinter(net).fingerprint("www.other.example") is None
    assert net.seen == []


@pytest.mark.anyio
async def test_record_then_replay(tmp_path):
    net = Net(login_routes())
    recorded = await fingerprinter(net, mode=SourceMode.RECORD, folder=tmp_path).fingerprint(f"netbanking.{ROOT}")
    assert "SECRET-SESSION" not in (tmp_path / "http" / f"netbanking.{ROOT}.json").read_text(encoding="utf-8")
    replayed = await HttpFingerprinter(SCOPE, None, SourceMode.REPLAY, tmp_path).fingerprint(f"netbanking.{ROOT}")
    assert replayed == recorded
    assert [o.observation_id for o in build(replayed)[0]] == [o.observation_id for o in build(recorded)[0]]


@pytest.mark.anyio
async def test_signed_url_values_never_reach_evidence():
    """Query values in the final URL, redirect chain, Location header, script and favicon URLs are not stored."""
    net = Net({
        f"https://netbanking.{ROOT}/": httpx.Response(302, headers={
            "location": f"https://netbanking.{ROOT}/login?state=STATE-TOKEN-1&sig=SIG-TOKEN-2"}),
        f"https://netbanking.{ROOT}/login?state=STATE-TOKEN-1&sig=SIG-TOKEN-2": httpx.Response(200, text=(
            "<title>Login</title><link rel=icon href='/fav.ico?v=ICON-TOKEN-3'>"
            "<script src='https://code.jquery.com/jquery-1.12.4.min.js?token=SCRIPT-TOKEN-4'></script>"),
            headers={"content-type": "text/html", "content-location": "/login?session=LOC-TOKEN-5"}),
        f"https://netbanking.{ROOT}/fav.ico?v=ICON-TOKEN-3": httpx.Response(200, content=ICO),
    })
    target = "https://login.microsoftonline.com/t/oauth2/authorize?client_id=1&state=OUT-TOKEN-6"
    mail = Net({f"https://mail.{ROOT}/": httpx.Response(302, headers={"location": target})})
    records = [await fingerprinter(net).fingerprint(f"netbanking.{ROOT}"),
               await fingerprinter(mail).fingerprint(f"mail.{ROOT}")]
    text = json.dumps([o.model_dump(mode="json") for r in records for o in build(r)[0]])
    for token in ("STATE-TOKEN-1", "SIG-TOKEN-2", "ICON-TOKEN-3", "SCRIPT-TOKEN-4", "LOC-TOKEN-5", "OUT-TOKEN-6"):
        assert token not in text, token
    assert f"https://netbanking.{ROOT}/login?state=[redacted]&sig=[redacted]" in text
    obs, _, _ = build(records[0])  # detection still reads the raw URL: the version comes from the path
    assert set(edges(obs, EdgeType.RUNS_TECH)) == {(f"netbanking.{ROOT}", "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*")}



@pytest.mark.anyio
async def test_recordings_keep_no_query_values(tmp_path):
    """[#74] record mode persists sanitised URL metadata (final and requested URLs, redirect chains,
    URL-valued headers, out-of-scope targets) and replays it to the same observations."""
    routes = {
        f"https://netbanking.{ROOT}/": httpx.Response(302, headers={
            "location": f"https://netbanking.{ROOT}/login?state=STATE-TOKEN-1&sig=SIG-TOKEN-2"}),
        f"https://netbanking.{ROOT}/login?state=STATE-TOKEN-1&sig=SIG-TOKEN-2": httpx.Response(200, text=(
            "<title>Login</title><link rel=icon href='/fav.ico?v=ICON-TOKEN-3'>"), headers={
            "content-type": "text/html", "content-location": "/login?session=LOC-TOKEN-5",
            "link": f"<https://netbanking.{ROOT}/next?key=LINK-TOKEN-7>; rel=next"}),
        f"https://netbanking.{ROOT}/fav.ico?v=ICON-TOKEN-3": httpx.Response(200, content=ICO),
        f"https://mail.{ROOT}/": httpx.Response(302, headers={
            "location": "https://login.microsoftonline.com/t/oauth2/authorize?scope=openid&state=OUT-TOKEN-6"}),
    }
    hosts = (f"netbanking.{ROOT}", f"mail.{ROOT}")
    recorder = fingerprinter(Net(routes), mode=SourceMode.RECORD, folder=tmp_path)
    recorded = [await recorder.fingerprint(h) for h in hosts]
    saved = "".join(f.read_text(encoding="utf-8") for f in sorted((tmp_path / "http").iterdir()))
    for token in ("STATE-TOKEN-1", "SIG-TOKEN-2", "ICON-TOKEN-3", "LOC-TOKEN-5", "OUT-TOKEN-6", "LINK-TOKEN-7"):
        assert token not in saved and token not in json.dumps(recorded), token
    assert "login?state=[redacted]&sig=[redacted]" in saved and "fav.ico?v=[redacted]" in saved
    offline = Net({})
    replayer = HttpFingerprinter(SCOPE, None, SourceMode.REPLAY, tmp_path)
    replayed = [await replayer.fingerprint(h) for h in hosts]
    assert offline.seen == [] and replayed == recorded
    for before, after in zip(recorded, replayed):
        assert [o.observation_id for o in build(after)[0]] == [o.observation_id for o in build(before)[0]]
    # The protocol was read before the query values went.
    auth = edges(build(replayed[1])[0], EdgeType.AUTHENTICATES_VIA)
    assert auth[(f"mail.{ROOT}", "microsoftonline.com")]["protocol"] == "oidc"


@pytest.mark.anyio
async def test_recording_sanitises_relative_header_targets_and_reporting_urls(tmp_path):
    host = f"netbanking.{ROOT}"
    headers = [
        ("Location", "//user:MARK-1@assets.example/path?key=MARK-2#MARK-3"),
        ("Content-Location", "/home?sig=first;MARK-4#MARK-5"),
        ("Link", '<//demo:MARK-6@assets.example/file?sig=MARK-7>; rel=next, </old#MARK-8>; rel=prev'),
        ("Refresh", '0; URL="/login#access_token=MARK-9"'),
        ("Content-Security-Policy", "report-uri /report?k=MARK-10; script-src https://js.example"),
        ("Report-To", r'{"endpoints":[{"url":"https:\/\/report.example/log?key=MARK-11"}]}'),
        ("Reporting-Endpoints", 'default="https://report.example/log?token=MARK-12"'),
    ]
    response = httpx.Response(200, content=b"ok", headers=headers)
    net = Net({f"https://{host}/": response})
    record = await fingerprinter(net, mode=SourceMode.RECORD, folder=tmp_path).fingerprint(host)
    saved = (tmp_path / "http" / f"{host}.json").read_text(encoding="utf-8")
    assert "MARK-" not in saved
    clean = dict(record["attempts"][0]["headers"])
    assert clean["location"] == "//assets.example/path?key=[redacted]"
    assert clean["content-location"] == "/home?sig=[redacted]"
    assert clean["link"] == "<//assets.example/file?sig=[redacted]>; rel=next, </old>; rel=prev"
    assert clean["refresh"] == '0; URL="/login"'
    assert clean["content-security-policy"] == "report-uri /report?k=[redacted]; script-src https://js.example"
    assert clean["report-to"] == clean["reporting-endpoints"] == "[redacted]"
    replay = await HttpFingerprinter(SCOPE, None, SourceMode.REPLAY, tmp_path).fingerprint(host)
    assert replay == record
    # Older files may have raw URLs in the CSP, which is also copied into host properties.
    replay["attempts"][0]["headers"] = response.headers.multi_items()
    legacy_obs = build(replay)[0]
    assert legacy_obs == build(record)[0]
    assert all("MARK-" not in o.model_dump_json() for o in legacy_obs)


@pytest.mark.parametrize(("header", "raw", "expected"), [
    ("Link", '</p?sig=abc\'MARK>; anchor="//u:MARK@h.example/old?x=MARK"; rel=next',
     '</p?sig=[redacted]>; anchor="//h.example/old?x=[redacted]"; rel=next'),
    ("Refresh", "0; url='/doc?sig=MARK#token'", "0; url='/doc?sig=[redacted]'"),
    ("Refresh", "0; url=/doc?sig=a'MARK", "0; url=/doc?sig=[redacted]"),
    ("Content-Security-Policy-Report-Only", "report-uri /csp?k=MARK; default-src 'self'",
     "report-uri /csp?k=[redacted]; default-src 'self'"),
])
def test_header_redaction_preserves_structure_and_is_idempotent(header, raw, expected):
    clean = safe_headers([[header, raw]])
    assert clean == [[header, expected]]
    assert safe_headers(clean) == clean


@pytest.mark.anyio
async def test_recording_does_not_copy_relative_query_from_transport_error(tmp_path):
    host = f"netbanking.{ROOT}"

    def timeout(request):
        if request.url.path == "/":
            return httpx.Response(200, text="<link rel=icon href='/fav.ico?sig=RELATIVE-MARK'>",
                                  headers={"content-type": "text/html"})
        raise httpx.ReadTimeout("Timed out on " + request.url.raw_path.decode(), request=request)

    record = await fingerprinter(timeout, mode=SourceMode.RECORD, folder=tmp_path).fingerprint(host)
    assert "RELATIVE-MARK" not in (tmp_path / "http" / f"{host}.json").read_text(encoding="utf-8")
    assert record["favicon"]["type"] == "ReadTimeout"
    assert record["favicon"]["url"] == f"https://{host}/fav.ico?sig=[redacted]"
    assert record["favicon"]["url"] in record["favicon"]["message"]
    assert await HttpFingerprinter(SCOPE, None, SourceMode.REPLAY, tmp_path).fingerprint(host) == record


@pytest.mark.anyio
async def test_legacy_error_replay_sanitises_skipped_reason(tmp_path):
    host = f"netbanking.{ROOT}"
    (tmp_path / "http").mkdir()
    error = {"outcome": "error", "type": "ReadTimeout", "message": "Timed out on /index?token=MARK"}
    (tmp_path / "http" / f"{host}.json").write_text(json.dumps({"host": host, "attempts": [error]}), encoding="utf-8")
    replay = HttpFingerprinter(SCOPE, None, SourceMode.REPLAY, tmp_path)
    await replay.fingerprint(host)
    assert replay.stats.skipped == [f"http {host}: ReadTimeout: Timed out on /index?token=[redacted]"]


@pytest.mark.anyio
async def test_live_and_recorded_fingerprints_match(tmp_path):
    """[#74] sanitising at record creation keeps live and record mode identical."""
    live = await fingerprinter(Net(login_routes())).fingerprint(f"netbanking.{ROOT}")
    recorded = await fingerprinter(Net(login_routes()), mode=SourceMode.RECORD,
                                   folder=tmp_path).fingerprint(f"netbanking.{ROOT}")
    assert live == recorded


@pytest.mark.anyio
async def test_vendor_evidence_headers_are_sanitised():
    """[review] the CDN/WAF vendor node and its PROTECTED_BY edge copy headers through safe_headers."""
    net = Net({f"https://www.{ROOT}/": httpx.Response(200, text="<title>FinBank</title>", headers=[
        ("content-type", "text/html"), ("server", "AkamaiGHost"),
        ("content-location", "/home?session=VENDOR-TOKEN-7"), ("set-cookie", "ak_bmsc=COOKIE-VALUE-8; Secure")])})
    obs, _, _ = build(await fingerprinter(net).fingerprint(f"www.{ROOT}"))
    vendor = [o for o in obs if (o.kind == "node" and o.label is NodeLabel.THIRD_PARTY_VENDOR) or
              (o.kind == "edge" and o.edge.type is EdgeType.PROTECTED_BY)]
    assert len(vendor) == 2
    for o in vendor:
        headers = dict(o.raw_evidence.payload["headers"])
        assert headers["content-location"] == "/home?session=[redacted]"
        assert "set-cookie" not in headers
    assert "VENDOR-TOKEN-7" not in json.dumps([o.model_dump(mode="json") for o in obs])
