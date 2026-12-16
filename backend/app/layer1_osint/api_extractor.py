"""API inventory from the organisation's own JavaScript and published API documents (#12).

Runs inside active verification, after the HTTP fingerprint, on the pages it fetched.
Every request goes through ``HttpGuard`` (GET only, manifest-authorised hosts only,
redirects rechecked, rate limit, body cap, no cookies, halt and expiry rechecked).

What it requests, and nothing else:

* the page's own JavaScript bundles (``<script src>`` on hosts the manifest authorises;
  third-party scripts are never fetched);
* three well-known API document paths per authorised origin, stopping at the first
  valid document: ``/openapi.json``, ``/swagger.json``, ``/v3/api-docs``;
* ``<endpoint>?wsdl`` for SOAP endpoints found in that JavaScript.

Discovered API endpoints themselves are never called, GraphQL is never introspected,
and nothing is submitted.

What it records:

* ``APIEndpoint`` nodes for URLs on the organisation's own hosts, from ``fetch`` /
  ``axios`` / ``$.ajax`` / ``XMLHttpRequest`` calls, URL config keys and API-looking
  string literals (``/api/``, ``/v1/``, ``/graphql``, ``.asmx``, ``?wsdl`` ...), and from
  OpenAPI 3 / Swagger 2 and WSDL documents; with type, version, documentation status,
  authentication scheme (only from a document; never guessed) and evidence;
* ``EXPOSES_API`` from the endpoint's host;
* ``DEPENDS_ON`` (``js_api``) from the page's host to the vendor of a third-party API
  called from the organisation's JavaScript.

An endpoint is ``documented`` when a document found at its origin covers it, and
``documented: false`` only when its origin was checked and nothing covered it. When
the origin could not be checked, documentation status is left unset.

Evidence snippets are redacted: query-string values and long token-like literals
(API keys, JWTs) are replaced before anything is stored.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from app.layer0_governance.http_guard import GuardError, HttpGuard, ManifestExpiredError
from app.layer0_governance.manifest import Scope
from app.schemas import EdgeType, NodeLabel, Observation, Source, canonical_key
from app.schemas.nodes import ApiDiscoveryMethod, ApiType, AuthScheme

from .base import ObservationFactory, Recorder, ReplayMissError, SourceMode, safe_url
from .http_fingerprint import (
    HttpObservationBuilder,
    _content_type,
    _error_record,
    _response_record,
    _vendor_props,
    csp_hosts,
    decode_body,
    parse_page,
)

# ---------------------------------------------------------------------------
# Limits and confidences
# ---------------------------------------------------------------------------

MAX_BUNDLES_PER_PAGE = 10
MAX_BUNDLES = 100
MAX_SPEC_ORIGINS = 50
MAX_WSDL_PER_HOST = 5
MAX_WSDL = 20
MAX_ENDPOINTS_PER_SOURCE = 300
MAX_SPEC_PATHS = 500
MAX_EVIDENCE_PER_ENDPOINT = 5
MAX_URL_CHARS = 2048
MAX_PAGES_PER_ENDPOINT = 10
MAX_VENDOR_URLS = 20
SNIPPET_RADIUS = 80
MAX_SNIPPET = 320

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs")

CONF_DOCUMENT = 0.95
CONF_JS_CALL = 0.85
CONF_JS_LITERAL = 0.7
CONF_THIRD_PARTY = 0.8

HTTP_METHODS = frozenset({"get", "put", "post", "delete", "options", "head", "patch", "trace"})

# ---------------------------------------------------------------------------
# JavaScript scanning
# ---------------------------------------------------------------------------

_U = r"(?P<q>['\"`])(?P<u>[^'\"`\s<>]{1,%d})(?P=q)" % MAX_URL_CHARS
_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fetch", re.compile(r"\bfetch\s*\(\s*" + _U)),
    ("axios", re.compile(r"\baxios(?:\s*\.\s*(?:get|post|put|patch|delete|head|options|request))?\s*\(\s*" + _U)),
    ("jquery", re.compile(r"\$\s*\.\s*(?:ajax|get|post|getJSON)\s*\(\s*" + _U)),
    ("xhr", re.compile(r"\.open\s*\(\s*['\"][A-Za-z]{3,7}['\"]\s*,\s*" + _U)),
    ("apiconfig", re.compile(r"\b(?:baseURL|baseUrl|apiUrl|apiURL|apiBase|apiBaseUrl|apiRoot|graphqlUri|graphqlUrl"
                             r"|serviceUrl)\s*[:=]\s*" + _U)),
    ("config", re.compile(r"\b(?:url|endpoint)\s*[:=]\s*" + _U)),
    ("literal", re.compile(r"(?P<q>['\"`])(?P<u>(?:(?:https?|wss?):)?/[^'\"`\s<>]{1,%d})(?P=q)" % MAX_URL_CHARS)),
)
#: Kinds that call (or configure a base for) an API: any non-static URL counts. ``config`` (a generic
#: ``url:`` key) and bare literals count only when the path looks like an API.
_CALL_KINDS = frozenset({"fetch", "axios", "jquery", "xhr", "apiconfig"})
_KIND_RANK = {"fetch": 0, "axios": 0, "jquery": 0, "xhr": 0, "apiconfig": 1, "config": 2, "literal": 3}

#: Paths that look like an API. Literals must match; calls only need not to be static files.
API_PATH = re.compile(r"(?:/api(?:/|$)|/v\d+(?:\.\d+)?(?:/|$)|/graphql(?:/|$)|\.asmx(?:/|$)|\.svc(?:/|$)|/rest/"
                      r"|/odata/|/soap(?:/|$)|[?&]wsdl\b)", re.I)
_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|html?|txt|md|pdf)$", re.I)
_SOAP = re.compile(r"(?:\.asmx|\.svc)$|/soap$", re.I)
_GRAPHQL = re.compile(r"/graphql$", re.I)
_VERSION = re.compile(r"/v(\d+(?:\.\d+)?)(?=/|$)", re.I)
_API_NUMBER = re.compile(r"/api/(\d+)(?=/|$)", re.I)

_AUTH_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("bearer", re.compile(r"['\"`]Bearer\s", re.I)),
    ("api_key", re.compile(r"['\"`](?:x-api-key|api[-_]?key|apikey|ocp-apim-subscription-key)['\"`]", re.I)),
    ("basic", re.compile(r"['\"`]Basic\s['\"`]?", re.I)),
    ("cookie", re.compile(r"withCredentials\s*:\s*!?(?:0|true)|credentials\s*:\s*['\"]include['\"]")),
)

_QUERY_VALUE = re.compile(r"([?&][^=&\s'\"`#]{1,64}=)[^&\s'\"`#]+")
_TOKEN_LITERAL = re.compile(r"(['\"`])([A-Za-z0-9_\-+/=.:]{20,})\1")
_AUTH_VALUE = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9_\-+/=.~]{8,}", re.I)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
# A snippet window can cut a quoted token in half: redact a token-like fragment at either edge.
_EDGE_TAIL = re.compile(r"(['\"`])([A-Za-z0-9_\-+/=.:]{8,})$")
_EDGE_HEAD = re.compile(r"^([A-Za-z0-9_\-+/=.:]{8,})(['\"`])")


def redact(text: str) -> str:
    """Strip secrets from evidence text: query-string values and long token-like literals.

    Paths and URLs stay readable; anything else 20+ characters long without spaces
    (API keys, JWTs, base64 credentials) is replaced.
    """
    text = _QUERY_VALUE.sub(r"\1[redacted]", text)
    text = _JWT.sub("[redacted]", text)
    text = _AUTH_VALUE.sub(r"\1 [redacted]", text)

    def readable(value: str) -> bool:
        return value.startswith("/") or re.match(r"(?:https?|wss?)://", value) is not None

    def token(m: re.Match[str]) -> str:
        return m.group(0) if readable(m.group(2)) else f"{m.group(1)}[redacted]{m.group(1)}"

    text = _TOKEN_LITERAL.sub(token, text)
    text = _EDGE_TAIL.sub(lambda m: m.group(0) if readable(m.group(2)) else f"{m.group(1)}[redacted]", text)
    return _EDGE_HEAD.sub(lambda m: m.group(0) if readable(m.group(1)) else f"[redacted]{m.group(2)}", text)


@dataclass(frozen=True)
class JsHit:
    raw: str      # the literal as written, cut at the first template placeholder
    kind: str     # fetch | axios | jquery | xhr | apiconfig | config | literal
    snippet: str  # redacted surrounding code


def _cut_template(raw: str) -> str:
    for marker in ("${", "{{", "#{"):
        if marker in raw:
            raw = raw.split(marker, 1)[0]
    return raw.strip()


def _snippet(text: str, start: int, end: int) -> str:
    piece = text[max(0, start - SNIPPET_RADIUS): end + SNIPPET_RADIUS]
    return redact(" ".join(piece.split()))[:MAX_SNIPPET]


def scan_js(text: str) -> list[JsHit]:
    """API-looking URLs in JavaScript, strongest match kind per literal position."""
    best: dict[int, tuple[str, str, int, int]] = {}
    for kind, pattern in _JS_PATTERNS:
        for m in pattern.finditer(text):
            start, end = m.span("u")
            current = best.get(start)
            if current is None or _KIND_RANK[kind] < _KIND_RANK[current[0]]:
                best[start] = (kind, m.group("u"), start, end)
    hits: list[JsHit] = []
    for start in sorted(best):
        kind, raw, s, e = best[start]
        raw = _cut_template(raw)
        if not _plausible(raw, kind):
            continue
        hits.append(JsHit(raw, kind, _snippet(text, s, e)))
    return hits


def _plausible(raw: str, kind: str) -> bool:
    if not raw or raw in ("/", "//") or len(raw) > MAX_URL_CHARS:
        return False
    absolute = re.match(r"(?:https?|wss?)://", raw, re.I) is not None
    if not (absolute or raw.startswith("/") or (kind in _CALL_KINDS and re.match(r"[\w.-]+/", raw))):
        return False
    path = urlsplit(raw if absolute or raw.startswith("//") else "https://x" + ("" if raw.startswith("/") else "/")
                    + raw).path
    if _STATIC.search(path):
        return False
    if kind not in _CALL_KINDS:
        return API_PATH.search(raw) is not None
    return path not in ("", "/") or API_PATH.search(raw) is not None


def auth_hints(text: str) -> list[str]:
    """Bundle-level authentication hints. Names only; header values are never kept."""
    return [name for name, pattern in _AUTH_HINTS if pattern.search(text)]


def api_type_of(url: str, raw: str = "") -> ApiType:
    path = urlsplit(url).path
    if _GRAPHQL.search(path):
        return ApiType.GRAPHQL
    if _SOAP.search(path) or re.search(r"[?&]wsdl\b", raw, re.I):
        return ApiType.SOAP
    if API_PATH.search(path):
        return ApiType.REST
    return ApiType.UNKNOWN


def version_of(url: str) -> str | None:
    path = urlsplit(url).path
    if m := _VERSION.search(path):
        return f"v{m.group(1)}"
    if m := _API_NUMBER.search(path):
        return f"v{m.group(1)}"
    return None


def endpoint_key(base_url: str, raw: str) -> str | None:
    """Canonical APIEndpoint key for a literal seen on ``base_url``, or None if it is not a usable URL."""
    try:
        url = urljoin(base_url, raw)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https", "ws", "wss") or not parts.hostname:
            return None
        return canonical_key(NodeLabel.API_ENDPOINT, url)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# API documents
# ---------------------------------------------------------------------------


@dataclass
class SpecEndpoint:
    url: str
    template: str
    methods: list[str]
    auth_scheme: AuthScheme
    auth_schemes: list[str]


@dataclass
class ApiDocument:
    url: str
    kind: str               # openapi | wsdl
    format: str             # "openapi 3.0.3", "swagger 2.0", "wsdl 1.1"
    sha256: str
    title: str | None = None
    version: str | None = None
    endpoints: list[SpecEndpoint] = field(default_factory=list)
    operations: list[str] = field(default_factory=list)
    truncated_paths: int = 0


_AUTH_RANK = [AuthScheme.OAUTH2, AuthScheme.JWT, AuthScheme.API_KEY, AuthScheme.BASIC]


def _scheme_of(definition: Any) -> tuple[str, AuthScheme]:
    if not isinstance(definition, dict):
        return "unknown", AuthScheme.UNKNOWN
    kind = str(definition.get("type", "")).lower()
    if kind in ("oauth2", "openidconnect"):
        return kind, AuthScheme.OAUTH2
    if kind == "apikey":
        return "apiKey", AuthScheme.API_KEY
    if kind == "basic":
        return "basic", AuthScheme.BASIC
    if kind == "http":
        scheme = str(definition.get("scheme", "")).lower()
        if scheme == "basic":
            return "http basic", AuthScheme.BASIC
        if scheme == "bearer":
            jwt = "jwt" in str(definition.get("bearerFormat", "")).lower()
            return ("http bearer jwt" if jwt else "http bearer"), (AuthScheme.JWT if jwt else AuthScheme.UNKNOWN)
        return f"http {scheme}".strip(), AuthScheme.UNKNOWN
    return kind or "unknown", AuthScheme.UNKNOWN


def _auth(requirements: Any, schemes: dict[str, Any]) -> tuple[AuthScheme, list[str]] | None:
    """Auth for one operation. ``[]`` means explicitly unauthenticated; None means not declared."""
    if requirements is None:
        return None
    if not isinstance(requirements, list):
        return AuthScheme.UNKNOWN, []
    names = sorted({name for req in requirements if isinstance(req, dict) for name in req})
    if not names:
        return AuthScheme.UNAUTHENTICATED, []
    found = [_scheme_of(schemes.get(n)) for n in names]
    labels = sorted({label for label, _ in found})
    for scheme in _AUTH_RANK:
        if any(s is scheme for _, s in found):
            return scheme, labels
    return AuthScheme.UNKNOWN, labels


def _bases(data: dict[str, Any], spec_url: str, openapi3: bool) -> list[str]:
    spec = urlsplit(spec_url)
    if openapi3:
        bases = []
        servers = data.get("servers") if isinstance(data.get("servers"), list) else []
        for server in servers[:10] or [{"url": "/"}]:
            if not isinstance(server, dict) or not isinstance(server.get("url"), str):
                continue
            url = server["url"]
            variables = server.get("variables") if isinstance(server.get("variables"), dict) else {}
            for name, var in variables.items():
                if isinstance(var, dict) and isinstance(var.get("default"), str):
                    url = url.replace("{" + name + "}", var["default"])
            if "{" not in url:
                bases.append(urljoin(spec_url, url))
        return bases or [f"{spec.scheme}://{spec.netloc}/"]
    schemes = [s for s in data.get("schemes") or [] if s in ("https", "http")]
    scheme = "https" if "https" in schemes else (schemes[0] if schemes else spec.scheme)
    host = data.get("host") if isinstance(data.get("host"), str) and data.get("host") else spec.netloc
    base_path = data.get("basePath") if isinstance(data.get("basePath"), str) else "/"
    return [f"{scheme}://{host}{base_path if base_path.startswith('/') else '/' + base_path}"]


def parse_openapi(body: bytes, spec_url: str) -> ApiDocument | None:
    """An OpenAPI 3 / Swagger 2 JSON document, or None for anything else (soft 404 pages included)."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        return None
    version = data.get("openapi") if isinstance(data.get("openapi"), str) else None
    if version and version.startswith("3"):
        openapi3, fmt = True, f"openapi {version}"
        components = data.get("components") if isinstance(data.get("components"), dict) else {}
        schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), dict) else {}
    elif data.get("swagger") == "2.0":
        openapi3, fmt = False, "swagger 2.0"
        schemes = data.get("securityDefinitions") if isinstance(data.get("securityDefinitions"), dict) else {}
    else:
        return None
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    doc = ApiDocument(url=spec_url, kind="openapi", format=fmt, sha256=hashlib.sha256(body).hexdigest(),
                      title=str(info["title"])[:200] if info.get("title") else None,
                      version=str(info["version"])[:64] if info.get("version") else None)
    global_security = data.get("security")
    paths = [(p, item) for p, item in data["paths"].items() if isinstance(p, str) and p.startswith("/")
             and isinstance(item, dict)]
    doc.truncated_paths = max(0, len(paths) - MAX_SPEC_PATHS)
    for base in _bases(data, spec_url, openapi3):
        for path, item in paths[:MAX_SPEC_PATHS]:
            methods = sorted(m.upper() for m in item if isinstance(m, str) and m.lower() in HTTP_METHODS)
            auths = []
            for m in item:
                op = item[m] if isinstance(m, str) and m.lower() in HTTP_METHODS else None
                if isinstance(op, dict):
                    auths.append(_auth(op["security"] if "security" in op else global_security, schemes))
            declared = [a for a in auths if a is not None]
            if not declared:
                scheme, labels = AuthScheme.UNKNOWN, []
            elif all(a[0] is AuthScheme.UNAUTHENTICATED for a in declared):
                scheme, labels = AuthScheme.UNAUTHENTICATED, []
            else:
                labels = sorted({label for a in declared for label in a[1]})
                ranked = [s for s in _AUTH_RANK if any(a[0] is s for a in declared)]
                scheme = ranked[0] if ranked else AuthScheme.UNKNOWN
            url = base.rstrip("/") + path
            try:
                key = canonical_key(NodeLabel.API_ENDPOINT, url)
            except ValueError:
                continue
            doc.endpoints.append(SpecEndpoint(key, path, methods, scheme, labels))
    return doc


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_wsdl(body: bytes, wsdl_url: str) -> ApiDocument | None:
    """A WSDL 1.1 / 2.0 document, or None. Documents with a DTD or entities are refused unparsed."""
    head = body.lstrip()[:1]
    if head != b"<" or re.search(rb"<!\s*(?:DOCTYPE|ENTITY)", body, re.I):
        return None
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    name = _local(root.tag)
    if name not in ("definitions", "description"):
        return None
    doc = ApiDocument(url=wsdl_url, kind="wsdl", format="wsdl 1.1" if name == "definitions" else "wsdl 2.0",
                      sha256=hashlib.sha256(body).hexdigest(), title=root.get("name"))
    locations = []
    for el in root.iter():
        local = _local(el.tag)
        if local in ("address", "endpoint") and (loc := el.get("location") or el.get("address")):
            locations.append(loc)
        elif local == "operation" and el.get("name"):
            doc.operations.append(el.get("name") or "")
    doc.operations = sorted(set(doc.operations))[:200]
    endpoint = wsdl_url.split("?", 1)[0]
    for loc in [endpoint, *locations]:
        try:
            key = canonical_key(NodeLabel.API_ENDPOINT, urljoin(wsdl_url, loc))
        except ValueError:
            continue
        if all(e.url != key for e in doc.endpoints):
            doc.endpoints.append(SpecEndpoint(key, urlsplit(key).path, [], AuthScheme.UNKNOWN, []))
    return doc


def _template_regex(path: str) -> re.Pattern[str]:
    parts = [("[^/]+" if re.fullmatch(r"\{[^/{}]+\}", seg) else re.escape(seg)) for seg in path.split("/")]
    return re.compile("^" + "/".join(parts) + "$")


def covered_by(url: str, documents: Iterable[ApiDocument]) -> ApiDocument | None:
    """The document covering ``url``: same scheme and host, and an exact template match or a path prefix."""
    target = urlsplit(url)
    for doc in documents:
        for ep in doc.endpoints:
            spec = urlsplit(ep.url)
            if (spec.scheme, spec.netloc) != (target.scheme, target.netloc):
                continue
            if _template_regex(spec.path).match(target.path):
                return doc
            prefix = target.path.rstrip("/") + "/"
            if target.path not in ("", "/") and spec.path.startswith(prefix):
                return doc
    return None


# ---------------------------------------------------------------------------
# Collection (live / record / replay)
# ---------------------------------------------------------------------------


@dataclass
class ApiStats:
    pages: int = 0
    bundles: int = 0
    documents: int = 0
    endpoints: int = 0
    documented: int = 0
    undocumented: int = 0
    third_party_apis: int = 0
    requests: int = 0
    skipped: list[str] = field(default_factory=list)


@dataclass
class EndpointFinding:
    url: str
    source: Source
    method: ApiDiscoveryMethod
    evidence: dict[str, Any]
    confidence: float
    page_host: str | None = None
    raw: str = ""
    document: ApiDocument | None = None
    spec_endpoint: SpecEndpoint | None = None


@dataclass
class ThirdPartyCall:
    page_host: str
    host: str
    url: str
    evidence: dict[str, Any]


@dataclass
class ApiCollection:
    findings: list[EndpointFinding] = field(default_factory=list)
    third_party: list[ThirdPartyCall] = field(default_factory=list)
    documents: list[ApiDocument] = field(default_factory=list)
    checked_origins: set[str] = field(default_factory=set)
    auth_hints: dict[str, list[str]] = field(default_factory=dict)  # endpoint url -> hints of its bundle(s)


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _body(record: dict[str, Any]) -> bytes:
    return base64.b64decode(record.get("body_b64") or "")


#: Answers that establish a document path holds no document (with a complete 200 that is not one).
_NO_DOCUMENT_STATUSES = frozenset({204, 404, 410})


class ApiExtractor:
    def __init__(self, scope: Scope, guard: HttpGuard | None, mode: SourceMode = SourceMode.LIVE,
                 folder: Path | None = None) -> None:
        if mode is not SourceMode.REPLAY and guard is None:
            raise ValueError("live and record modes need an HttpGuard")
        self.scope, self.guard = scope, guard
        self.recorder = Recorder(folder / "api" if folder else None, mode)
        self.stats = ApiStats()

    def own(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        return bool(host) and (self.scope.allows_passive(host) or self.scope.allows_verification(host))

    async def _live(self, url: str) -> str:
        assert self.guard is not None
        try:
            record = _response_record(await self.guard.fetch(url), url)
        except ManifestExpiredError:
            raise  # the scan must stop, not record a failure
        except (GuardError, httpx.HTTPError) as exc:
            record = _error_record(url, exc)
        return json.dumps(record, sort_keys=True)

    async def fetch(self, url: str) -> dict[str, Any] | None:
        host = (urlsplit(url).hostname or "").lower()
        if not self.scope.allows_verification(host):
            self.stats.skipped.append(f"api {safe_url(url)}: host not authorised for verification; not fetched")
            return None
        name = f"{host}__{hashlib.sha256(url.encode()).hexdigest()[:16]}.json"
        try:
            record = json.loads(await self.recorder.aget(name, lambda: self._live(url)))
        except ReplayMissError as exc:
            self.stats.skipped.append(f"api {safe_url(url)}: {exc}")
            return None
        self.stats.requests += 1
        return record

    # -- JavaScript --------------------------------------------------------

    def _from_js(self, out: ApiCollection, text: str, page_url: str, script_url: str | None) -> None:
        page_host = (urlsplit(page_url).hostname or "").lower()
        sha = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        hints = auth_hints(text)
        count = 0
        for hit in scan_js(text):
            key = endpoint_key(page_url, hit.raw)
            if key is None:
                continue
            host = urlsplit(key).hostname or ""
            evidence = {"type": "js_snippet", "source_url": safe_url(script_url or page_url),
                        "payload": {"page_url": safe_url(page_url), "script_url": safe_url(script_url),
                                    "script_sha256": sha,
                                    "match": hit.kind, "literal": redact(hit.raw), "snippet": hit.snippet}}
            if self.own(host):
                if count >= MAX_ENDPOINTS_PER_SOURCE:
                    self.stats.skipped.append(f"api {safe_url(script_url or page_url)}: over {MAX_ENDPOINTS_PER_SOURCE} "
                                              "endpoints; rest ignored")
                    break
                count += 1
                conf = CONF_JS_CALL if hit.kind in _CALL_KINDS else CONF_JS_LITERAL
                out.findings.append(EndpointFinding(key, Source.JS_PARSE, ApiDiscoveryMethod.JS_BUNDLE, evidence,
                                                    conf, page_host, hit.raw))
                if hints:
                    out.auth_hints[key] = sorted({*out.auth_hints.get(key, []), *hints})
            elif re.match(r"(?:https?|wss?)://", hit.raw, re.I):  # a call, or a literal with an API path
                out.third_party.append(ThirdPartyCall(page_host, host, key, evidence))

    async def collect(self, http_records: Iterable[dict[str, Any]]) -> ApiCollection:
        out = ApiCollection()
        origins: set[str] = set()
        bundles: list[tuple[str, str]] = []  # (script url, page url)
        seen_bundles: set[str] = set()
        for record in http_records:
            page = record["attempts"][-1]
            if page.get("outcome") != "response":
                continue
            page_url = page["url"]
            page_host = (urlsplit(page_url).hostname or "").lower()
            if self.scope.allows_verification(page_host):
                origins.add(_origin(page_url))
            parsed = parse_page(_body(page), _content_type(page["headers"]))
            policy = next((v for k, v in page["headers"] if k.lower() == "content-security-policy"), "")
            for host, directives in csp_hosts(policy).items():
                if "connect-src" in directives and self.scope.allows_verification(host):
                    origins.add(f"https://{host}")
            if parsed is None:
                continue
            self.stats.pages += 1
            for text in parsed.inline_scripts:
                if text.strip():
                    self._from_js(out, text, page_url, None)
            per_page = 0
            for src, _ in parsed.scripts:
                url = urljoin(page_url, src)
                parts = urlsplit(url)
                if parts.scheme not in ("http", "https") or not self.scope.allows_verification(parts.hostname or ""):
                    continue  # third-party code is never fetched
                if url in seen_bundles:
                    continue
                if per_page >= MAX_BUNDLES_PER_PAGE or len(bundles) >= MAX_BUNDLES:
                    self.stats.skipped.append(f"api {safe_url(url)}: over the bundle limit; not fetched")
                    continue
                seen_bundles.add(url)
                bundles.append((url, page_url))
                per_page += 1

        for script_url, page_url in bundles:
            record = await self.fetch(script_url)
            if record is None:
                continue
            if record.get("outcome") != "response" or record.get("status") != 200:
                self.stats.skipped.append(f"api {safe_url(script_url)}: {record.get('status') or record.get('type')}")
                continue
            content_type = _content_type(record["headers"])
            if "html" in content_type:
                self.stats.skipped.append(f"api {safe_url(script_url)}: served HTML, not JavaScript")
                continue
            self.stats.bundles += 1
            self._from_js(out, decode_body(_body(record), content_type), page_url, script_url)

        for finding in out.findings:
            host = urlsplit(finding.url).hostname or ""
            if urlsplit(finding.url).scheme in ("http", "https") and self.scope.allows_verification(host):
                origins.add(_origin(finding.url))
        ordered = sorted(origins)
        if len(ordered) > MAX_SPEC_ORIGINS:
            self.stats.skipped.append(f"api documents: {len(ordered) - MAX_SPEC_ORIGINS} origins over the limit")
            ordered = ordered[:MAX_SPEC_ORIGINS]
        for origin in ordered:
            await self._documents_at(out, origin)

        await self._wsdl(out)
        return out

    async def _documents_at(self, out: ApiCollection, origin: str) -> None:
        """Probe the document paths in order. The origin counts as checked only when a document was
        found or every path answered conclusively that it holds none: a complete 200 without a
        document, 204, 404 or 410. Anything else leaves the documentation status unknown: a missing
        or unreachable answer, access denied (401, 403, 407), a timeout (408), rate limiting (429), a
        server error (5xx), a redirect that could not be followed, or a truncated body."""
        conclusive = True
        for path in SPEC_PATHS:
            url = origin + path
            record = await self.fetch(url)
            if record is None:
                conclusive = False
                break  # fetch already reported the refusal or missing replay
            if record.get("outcome") == "error":
                self.stats.skipped.append(f"api {url}: {record.get('type')}")
                conclusive = False
                if record.get("type") != "OutOfScopeRedirectError":
                    break  # unreachable
                continue
            status = record.get("status")
            if record.get("truncated") or status not in _NO_DOCUMENT_STATUSES | {200}:
                reason = "truncated" if record.get("truncated") else f"HTTP {status}"
                self.stats.skipped.append(f"api {url}: {reason}")
                conclusive = False
                continue  # a later path may still hold a document
            if status != 200:
                continue
            doc = parse_openapi(_body(record), record["url"])
            if doc is None:
                continue
            out.checked_origins.add(origin)
            self._add_document(out, doc)
            return
        if conclusive:
            out.checked_origins.add(origin)
        else:
            # Only the final outcome applies to the origin. A later document can resolve a failed path.
            self.stats.skipped.append(f"api {origin}: documentation status left unknown")

    async def _wsdl(self, out: ApiCollection) -> None:
        per_host: dict[str, int] = {}
        candidates = sorted({f.url for f in out.findings if api_type_of(f.url, f.raw) is ApiType.SOAP
                             and urlsplit(f.url).scheme in ("http", "https")})
        fetched = 0
        for url in candidates:
            host = urlsplit(url).hostname or ""
            if not self.scope.allows_verification(host):
                continue
            if fetched >= MAX_WSDL or per_host.get(host, 0) >= MAX_WSDL_PER_HOST:
                self.stats.skipped.append(f"api {safe_url(url)}?wsdl: over the WSDL limit; not fetched")
                continue
            per_host[host] = per_host.get(host, 0) + 1
            fetched += 1
            record = await self.fetch(url + "?wsdl")
            if record is None or record.get("outcome") != "response" or record.get("status") != 200:
                continue
            # A WSDL documents its own service only; it says nothing about the origin's other endpoints.
            doc = parse_wsdl(_body(record), record["url"])
            if doc is not None:
                self._add_document(out, doc)

    def _add_document(self, out: ApiCollection, doc: ApiDocument) -> None:
        doc.url = safe_url(doc.url) or doc.url  # stored as doc_url and in evidence
        self.stats.documents += 1
        out.documents.append(doc)
        if doc.truncated_paths:
            self.stats.skipped.append(f"api {doc.url}: {doc.truncated_paths} paths over the limit of "
                                      f"{MAX_SPEC_PATHS}")
        method = ApiDiscoveryMethod.WSDL if doc.kind == "wsdl" else ApiDiscoveryMethod.OPENAPI
        for ep in doc.endpoints:
            host = urlsplit(ep.url).hostname or ""
            if not self.own(host):
                self.stats.skipped.append(f"api {doc.url}: documents {ep.url} outside the manifest; not recorded")
                continue
            payload = {"document_url": doc.url, "document_sha256": doc.sha256, "format": doc.format,
                       "title": doc.title, "document_version": doc.version, "path": ep.template,
                       "methods": ep.methods, "security": ep.auth_schemes}
            if doc.kind == "wsdl":
                payload["operations"] = doc.operations[:50]
            evidence = {"type": "api_document", "source_url": doc.url, "payload": payload}
            out.findings.append(EndpointFinding(ep.url, Source.API_DOC, method, evidence, CONF_DOCUMENT,
                                                document=doc, spec_endpoint=ep))


# ---------------------------------------------------------------------------
# Observations
# ---------------------------------------------------------------------------


class ApiObservationBuilder:
    """Turns a collection into observations: one node observation per (endpoint, evidence)."""

    def __init__(self, f: ObservationFactory, scope: Scope, host_label: Callable[[str], NodeLabel]) -> None:
        self.f, self.scope, self.host_label = f, scope, host_label
        self._vendors = HttpObservationBuilder(f, scope, host_label)

    def build(self, collection: ApiCollection, stats: ApiStats | None = None) -> list[Observation]:
        stats = stats if stats is not None else ApiStats()
        out: list[Observation] = []
        by_url: dict[str, list[EndpointFinding]] = {}
        for finding in collection.findings:
            by_url.setdefault(finding.url, []).append(finding)

        for url in sorted(by_url):
            findings = sorted(by_url[url], key=lambda x: (-x.confidence, json.dumps(x.evidence, sort_keys=True)))
            props = self._props(url, findings, collection)
            if props.get("documented") is True:
                stats.documented += 1
            elif props.get("documented") is False:
                stats.undocumented += 1
            stats.endpoints += 1
            for finding in findings[:MAX_EVIDENCE_PER_ENDPOINT]:
                out.append(self.f.node(finding.source, NodeLabel.API_ENDPOINT, url, props, finding.evidence,
                                       finding.confidence))
            host = (urlsplit(url).hostname or "").lower()
            if not _is_ip(host):
                top = findings[0]
                out.append(self.f.edge(top.source, EdgeType.EXPOSES_API, self.host_label(host), host,
                                       NodeLabel.API_ENDPOINT, url, {}, top.evidence, top.confidence))
        out += self._third_party(collection, stats)
        return out

    def _props(self, url: str, findings: list[EndpointFinding], collection: ApiCollection) -> dict[str, Any]:
        docs = [f for f in findings if f.document is not None]
        js = [f for f in findings if f.source is Source.JS_PARSE]
        doc = docs[0].document if docs else covered_by(url, collection.documents)
        kinds = {f.document.kind for f in docs if f.document}
        if "wsdl" in kinds:
            api_type = ApiType.SOAP
        else:
            heuristic = next((t for t in (api_type_of(url, f.raw) for f in js) if t is not ApiType.UNKNOWN),
                             api_type_of(url))
            api_type = heuristic if heuristic in (ApiType.GRAPHQL, ApiType.SOAP) or not docs else ApiType.REST
        props: dict[str, Any] = {
            "api_type": api_type.value,
            "discovered_via": sorted({f.method.value for f in findings}),
        }
        if version := version_of(url):
            props["version"] = version
        attributes: dict[str, Any] = {}
        if doc is not None:
            props["documented"], props["doc_url"] = True, doc.url
        elif _origin(url) in collection.checked_origins:
            props["documented"] = False
            attributes["documentation_checked"] = [_origin(url) + p for p in SPEC_PATHS]
        spec_eps = [f.spec_endpoint for f in docs if f.spec_endpoint is not None]
        if spec_eps:
            schemes = [ep.auth_scheme for ep in spec_eps if ep.auth_scheme is not AuthScheme.UNKNOWN]
            if schemes:  # only a document asserts authentication; nothing is guessed
                props["auth_scheme"] = schemes[0].value
            methods = sorted({m for ep in spec_eps for m in ep.methods})
            if methods:
                attributes["methods"] = methods
            labels = sorted({label for ep in spec_eps for label in ep.auth_schemes})
            if labels:
                attributes["security_schemes"] = labels
            if docs[0].document and docs[0].document.version:
                attributes["document_version"] = docs[0].document.version
        if hints := collection.auth_hints.get(url):
            attributes["bundle_auth_hints"] = hints
        pages = sorted({f.page_host for f in js if f.page_host})
        if pages:
            attributes["seen_on_pages"] = pages[:MAX_PAGES_PER_ENDPOINT]
        if attributes:
            props["attributes"] = attributes
        return props

    def _third_party(self, collection: ApiCollection, stats: ApiStats) -> list[Observation]:
        out: list[Observation] = []
        grouped: dict[tuple[str, str], list[ThirdPartyCall]] = {}
        for call in collection.third_party:
            vendor = self._vendors._vendor_key(call.host)
            if vendor and call.page_host:
                grouped.setdefault((call.page_host, vendor), []).append(call)
        for (page_host, vendor), calls in sorted(grouped.items()):
            calls.sort(key=lambda c: c.url)
            evidence = calls[0].evidence
            stats.third_party_apis += 1
            out.append(self.f.node(Source.JS_PARSE, NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                   _vendor_props(vendor, "js_api", "external_api"), evidence, CONF_THIRD_PARTY))
            props = {"discovered_via": ["js_api"], "dependency_type": "external_api",
                     "attributes": {"api_urls": sorted({c.url for c in calls})[:MAX_VENDOR_URLS]}}
            out.append(self.f.edge(Source.JS_PARSE, EdgeType.DEPENDS_ON, self.host_label(page_host), page_host,
                                   NodeLabel.THIRD_PARTY_VENDOR, vendor, props, evidence, CONF_THIRD_PARTY))
        return out


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True
