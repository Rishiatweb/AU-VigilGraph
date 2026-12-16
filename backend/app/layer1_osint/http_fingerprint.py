"""HTTP fingerprinting through the scope guard (#8, part 3).

For each manifest-authorised host: one GET for ``/`` (https first, plain http only if
https cannot connect) and, for HTML pages, one GET for the favicon. Every request
goes through ``HttpGuard``: GET only, redirects rechecked per hop, per-host rate
limit, body cap, no cookies, halt and manifest window rechecked, and the resolved
addresses checked by ``AddressPolicy``. Nothing is submitted, no login is tried,
no path is guessed.

From the response it derives:

* page facts on the host node: status, title, login and admin markers, favicon
  hash (Shodan-compatible MurmurHash3), security headers present and missing,
  cookie flags (names and flags only: cookie values are never stored or recorded);
* ``Technology`` nodes (CPE keys) with ``RUNS_TECH`` from headers, cookies, the meta
  generator and script URLs (see ``tech_signatures``);
* third-party script hosts as ``ThirdPartyVendor`` with ``LOADS_SCRIPT`` (and whether
  every script from that vendor carries Subresource Integrity);
* vendors allowed by the Content-Security-Policy as ``DEPENDS_ON`` (``csp``);
* CDN and WAF vendors from response headers as ``PROTECTED_BY``;
* a redirect to an identity provider outside the manifest (the guard stops before
  contacting it) as ``AUTHENTICATES_VIA``.

When a redirect lands on another authorised host, page facts belong to that host and
the requested host only records where it redirects. Root domains have no page fields
in the contract, so their page facts go under ``attributes``.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx

from app.layer0_governance.http_guard import (
    GuardedResponse,
    GuardError,
    HttpGuard,
    ManifestExpiredError,
    OutOfScopeRedirectError,
)
from app.layer0_governance.manifest import Scope
from app.schemas import EdgeType, NodeLabel, Observation, Source

from .base import ObservationFactory, Recorder, SourceMode, registrable_domain, safe_text, safe_url
from .tech_signatures import detect
from .vendor_catalog import vendor_props

MAX_SCRIPTS = 200
MAX_INLINE_SCRIPT_CHARS = 256 * 1024  # inline <script> text kept for the API extractor
MAX_VENDORS = 100
MAX_TITLE = 300
MAX_HEADER_VALUE = 1024
MAX_FAVICON_BYTES = 200 * 1024
CONF_PAGE = 0.95
CONF_VENDOR = 0.9
CONF_CSP = 0.8
CONF_EDGE_HEADER = 0.85

#: Headers reported as present or missing. ``x-environment`` style headers are kept
#: too because the environment classifier reads them from ``security_headers``.
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                    "x-frame-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy")
ENVIRONMENT_HEADERS = ("x-environment", "x-app-environment")
EXPECTED_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                    "x-frame-options", "referrer-policy")

_LOGIN_TITLE = re.compile(r"\b(log ?in|sign ?in|log ?on|net ?banking)\b", re.I)
_ADMIN_TITLE = re.compile(
    r"\b(admin(istrator|istration)?|phpmyadmin|jenkins|grafana|kibana|cpanel|webmin|tomcat (web application )?manager)\b",
    re.I)
_CSP_DIRECTIVES = ("default-src", "script-src", "script-src-elem", "connect-src", "frame-src", "form-action")

#: Identity providers recognised in out-of-scope login redirects (registrable domain -> name).
IDENTITY_PROVIDERS = {
    "microsoftonline.com": "Microsoft Entra ID", "okta.com": "Okta", "oktapreview.com": "Okta",
    "auth0.com": "Auth0", "onelogin.com": "OneLogin", "pingone.com": "Ping Identity",
    "pingidentity.com": "Ping Identity", "duosecurity.com": "Duo", "google.com": "Google",
}
#: Known vendor names and categories for script, CSP and CDN vendors.
# Vendor names and categories come from ``vendor_catalog`` (#12).


# ---------------------------------------------------------------------------
# Favicon hash (Shodan-compatible)
# ---------------------------------------------------------------------------


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, signed, as ``mmh3.hash`` returns it."""
    c1, c2, mask = 0xCC9E2D51, 0x1B873593, 0xFFFFFFFF
    h = seed & mask
    length = len(data)
    rounded = length - (length % 4)
    for i in range(0, rounded, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
        h = ((h << 13) | (h >> 19)) & mask
        h = (h * 5 + 0xE6546B64) & mask
    k = 0
    tail = data[rounded:]
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & mask
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & mask
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def favicon_hash(data: bytes) -> int:
    """Shodan ``http.favicon.hash``: MurmurHash3 of the base64 text with 76-char lines."""
    return murmur3_32(base64.encodebytes(data))


def looks_like_image(data: bytes) -> bool:
    """Reject soft-404 HTML pages served at /favicon.ico."""
    head = data[:512].lstrip().lower()
    return (data.startswith((b"\x00\x00\x01\x00", b"\x89PNG", b"GIF8", b"\xff\xd8", b"BM"))
            or (data.startswith(b"RIFF") and data[8:12] == b"WEBP")
            or head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head))


# ---------------------------------------------------------------------------
# Page parsing
# ---------------------------------------------------------------------------


class PageParser(HTMLParser):
    """Collects title, scripts (external and inline), icons, meta generator and password inputs.
    Tolerates broken HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str | None = None
        self._in_title = False
        self._title_parts: list[str] = []
        self.scripts: list[tuple[str, bool]] = []  # (src, has integrity)
        self.icons: list[str] = []
        self.generator: str | None = None
        self.password_input = False
        self.inline_scripts: list[str] = []
        self._in_inline_script = False
        self._inline_chars = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title" and self.title is None:
            self._in_title = True
        elif tag == "script" and a.get("src"):
            if len(self.scripts) < MAX_SCRIPTS:
                self.scripts.append((a["src"].strip(), bool(a.get("integrity", "").strip())))
        elif tag == "script":
            self._in_inline_script = True
            self.inline_scripts.append("")
        elif tag == "link" and "icon" in a.get("rel", "").lower().split() and a.get("href"):
            self.icons.append(a["href"].strip())
        elif tag == "meta" and a.get("name", "").lower() == "generator" and self.generator is None:
            self.generator = a.get("content", "").strip()[:MAX_HEADER_VALUE] or None
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_input = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_inline_script = False
        if tag == "title" and self._in_title:
            self._in_title = False
            text = " ".join(unescape("".join(self._title_parts)).split())
            self.title = text[:MAX_TITLE] or None

    def handle_data(self, data: str) -> None:
        if self._in_inline_script and self._inline_chars < MAX_INLINE_SCRIPT_CHARS:
            data_part = data[: MAX_INLINE_SCRIPT_CHARS - self._inline_chars]
            self.inline_scripts[-1] += data_part
            self._inline_chars += len(data_part)
        if self._in_title:
            self._title_parts.append(data)


def _content_type(headers: list[list[str]]) -> str:
    return next((v for k, v in headers if k.lower() == "content-type"), "")


def decode_body(body: bytes, content_type: str) -> str:
    charset = None
    match = re.search(r"charset=[\"']?([\w-]+)", content_type, re.I) or \
        re.search(rb"<meta[^>]+charset=[\"']?([\w-]+)", body[:4096], re.I)
    if match:
        raw = match.group(1)
        charset = raw.decode("ascii", "ignore") if isinstance(raw, bytes) else raw
    try:
        codecs.lookup(charset or "utf-8")
    except LookupError:
        charset = None
    return body.decode(charset or "utf-8", errors="replace")


def is_html(body: bytes, content_type: str) -> bool:
    if content_type:
        return "html" in content_type.lower()
    return body[:256].lstrip().lower().startswith((b"<!doctype html", b"<html"))


def parse_page(body: bytes, content_type: str) -> PageParser | None:
    if not is_html(body, content_type):
        return None
    parser = PageParser()
    try:
        parser.feed(decode_body(body, content_type))
        parser.close()
    except Exception:  # noqa: BLE001 - malformed markup must not stop the scan
        pass
    return parser


# ---------------------------------------------------------------------------
# Header analysis
# ---------------------------------------------------------------------------


def redact_set_cookie(value: str) -> str:
    """'sid=abc; Secure' -> 'sid=<redacted>; Secure'. Values are never kept."""
    first, _, rest = value.partition(";")
    name = first.split("=", 1)[0].strip()
    return f"{name}=<redacted>" + (f";{rest}" if rest else "")


def _safe_header(name: str, value: str) -> str:
    if name in {"location", "content-location"}:
        return safe_url(value) or ""
    if name in {"link", "refresh"}:
        # Link can contain several targets as well as a quoted anchor URL.
        return safe_text(value)
    if name in {"report-to", "reporting-endpoints"}:
        # Replay needs neither the reporting configuration nor its potentially escaped credentials.
        return "[redacted]"
    if name in {"content-security-policy", "content-security-policy-report-only"}:
        # A report-uri can be relative. Its query must stop at the next directive.
        return ";".join(safe_text(directive) for directive in value.split(";"))
    return value


def safe_headers(headers: list[list[str]]) -> list[list[str]]:
    """Headers as stored in evidence: URL-valued headers (absolute or relative) lose their query values
    and credentials."""
    return [[k, _safe_header(k.lower(), v)] for k, v in headers]


def cookie_flags(headers: list[list[str]]) -> list[dict[str, Any]]:
    flags = []
    for k, v in headers:
        if k.lower() != "set-cookie":
            continue
        first, *attrs = [p.strip() for p in v.split(";")]
        names = {a.split("=", 1)[0].lower(): (a.split("=", 1)[1] if "=" in a else "") for a in attrs}
        flags.append({"name": first.split("=", 1)[0].strip(), "secure": "secure" in names,
                      "httponly": "httponly" in names, "samesite": names.get("samesite") or None})
    return sorted(flags, key=lambda c: c["name"])


def csp_hosts(policy: str) -> dict[str, list[str]]:
    """Host sources in the CSP's fetch directives: host -> directives allowing it."""
    hosts: dict[str, set[str]] = {}
    for directive in policy.split(";"):
        parts = directive.split()
        if not parts or parts[0].lower() not in _CSP_DIRECTIVES:
            continue
        for source in parts[1:]:
            if source.startswith("'") or source.endswith(":") or source == "*":
                continue  # keywords, nonces, hashes, bare schemes, wildcard-all
            host = urlsplit(source if "://" in source else f"https://{source}").hostname or ""
            host = host.lstrip("*.").lower()
            if host and "." in host:
                hosts.setdefault(host, set()).add(parts[0].lower())
    return {h: sorted(d) for h, d in sorted(hosts.items())}


def edge_vendors(headers: list[list[str]]) -> dict[str, str]:
    """CDN / WAF in front of the host, from response headers: vendor domain -> protection type."""
    h = {k.lower(): v.lower() for k, v in headers}
    found: dict[str, str] = {}
    if "cloudflare" in h.get("server", "") or "cf-ray" in h:
        found["cloudflare.com"] = "cdn"
    if "akamaighost" in h.get("server", "") or any(k.startswith("x-akamai") for k in h):
        found["akamai.com"] = "cdn"
    if "x-amz-cf-id" in h or "cloudfront" in h.get("via", ""):
        found["cloudfront.net"] = "cdn"
    if "x-fastly-request-id" in h or "fastly" in h.get("x-served-by", ""):
        found["fastly.com"] = "cdn"
    if "x-iinfo" in h or "incapsula" in h.get("x-cdn", ""):
        found["imperva.com"] = "waf"
    if "x-sucuri-id" in h:
        found["sucuri.net"] = "waf"
    return found


def auth_protocol(url: str) -> str:
    query = {k.lower(): v for k, v in parse_qs(urlsplit(url).query).items()}
    if "samlrequest" in query:
        return "saml"
    if "openid" in " ".join(query.get("scope", [])).lower():
        return "oidc"
    if "response_type" in query or "client_id" in query:
        return "oauth2"
    return "other"


# ---------------------------------------------------------------------------
# Fetching (live / record / replay)
# ---------------------------------------------------------------------------


# A response or error record is what a recording persists, and live, record and replay modes all
# read the same record, so its URL metadata is sanitised here, once: the final and requested URL,
# the redirect chain, URL-valued headers (Location, Content-Location, Refresh, Link) and error
# messages and targets lose query values and credentials. The body is kept as fetched.


def _response_record(resp: GuardedResponse, requested_url: str) -> dict[str, Any]:
    headers = [[k, redact_set_cookie(v) if k.lower() == "set-cookie" else v] for k, v in resp.header_items]
    return {"outcome": "response", "url": safe_url(resp.url), "requested_url": safe_url(requested_url),
            "status": resp.status_code, "headers": safe_headers(headers),
            "redirect_chain": [safe_url(u) for u in resp.redirect_chain], "truncated": resp.truncated,
            "body_b64": base64.b64encode(resp.body).decode("ascii")}


def _error_record(url: str, exc: Exception) -> dict[str, Any]:
    # Transport messages can echo arbitrary request data. Keep the type and the sanitised URL.
    requested = safe_url(url)
    message = safe_text(str(exc)) if isinstance(exc, GuardError) else f"Request failed for {requested}"
    record: dict[str, Any] = {"outcome": "error", "url": requested, "type": type(exc).__name__,
                              "message": message or type(exc).__name__}
    if isinstance(exc, OutOfScopeRedirectError):
        # The protocol is read from the raw query (scope=openid, SAMLRequest) before its values go.
        record.update(target=safe_url(exc.target), chain=[safe_url(u) for u in exc.chain],
                      auth_protocol=auth_protocol(exc.target))
    return record


@dataclass
class HttpStats:
    hosts: int = 0
    pages: int = 0
    technologies: int = 0
    vendors: int = 0
    skipped: list[str] = field(default_factory=list)


class HttpFingerprinter:
    def __init__(self, scope: Scope, guard: HttpGuard | None, mode: SourceMode = SourceMode.LIVE,
                 folder: Path | None = None) -> None:
        if mode is not SourceMode.REPLAY and guard is None:
            raise ValueError("live and record modes need an HttpGuard")
        self.scope, self.guard = scope, guard
        self.recorder = Recorder(folder / "http" if folder else None, mode)
        self.stats = HttpStats()

    async def _get(self, url: str) -> dict[str, Any]:
        assert self.guard is not None
        try:
            return _response_record(await self.guard.fetch(url), url)
        except ManifestExpiredError:
            raise  # the scan must stop, not record a failure
        except (GuardError, httpx.HTTPError) as exc:
            return _error_record(url, exc)

    async def _live(self, host: str) -> str:
        attempts = [await self._get(f"https://{host}/")]
        if attempts[0]["outcome"] == "error" and attempts[0]["type"] in _TRANSPORT_ERRORS:
            attempts.append(await self._get(f"http://{host}/"))
        record: dict[str, Any] = {"host": host, "attempts": attempts}
        page = attempts[-1]
        if page["outcome"] == "response":
            body = base64.b64decode(page["body_b64"])
            parsed = parse_page(body, _content_type(page["headers"]))
            if parsed is not None:
                icon = self._icon_url(page["url"], parsed)
                fav = await self._get(icon)
                if fav["outcome"] == "response" and len(base64.b64decode(fav["body_b64"])) > MAX_FAVICON_BYTES:
                    fav.update(body_b64="", oversize=True)  # not an icon worth hashing; keep the recording small
                record["favicon"] = fav
        return json.dumps(record, sort_keys=True)

    def _icon_url(self, page_url: str, parsed: PageParser) -> str:
        for href in parsed.icons:
            url = urljoin(page_url, href)
            parts = urlsplit(url)
            if parts.scheme in ("http", "https") and self.scope.allows_verification(parts.hostname or ""):
                return url
        parts = urlsplit(page_url)
        return f"{parts.scheme}://{parts.netloc}/favicon.ico"

    async def fingerprint(self, host: str) -> dict[str, Any] | None:
        if not self.scope.allows_verification(host):
            self.stats.skipped.append(f"http {host}: not authorised for verification")
            return None
        self.stats.hosts += 1
        record = json.loads(await self.recorder.aget(f"{host}.json", lambda: self._live(host)))
        page = record["attempts"][-1]
        if page["outcome"] == "response":
            self.stats.pages += 1
        elif page["type"] != "OutOfScopeRedirectError":
            self.stats.skipped.append(f"http {host}: {page['type']}: {safe_text(page['message'])}")
        return record


_TRANSPORT_ERRORS = frozenset({"ConnectError", "ConnectTimeout", "ReadTimeout", "WriteTimeout", "PoolTimeout",
                               "RemoteProtocolError", "ReadError", "WriteError", "LocalProtocolError"})


# ---------------------------------------------------------------------------
# Observations
# ---------------------------------------------------------------------------


def _vendor_props(domain: str, method: str, default_category: str | None = None) -> dict[str, Any]:
    """Catalog name and category. An unknown vendor gets a category only when the caller has a real
    signal for it (an API call, for example); a script or CSP host alone does not say what it is."""
    return vendor_props(domain, method, default_category)


class HttpObservationBuilder:
    """Turns one host's raw HTTP record into observations."""

    def __init__(self, f: ObservationFactory, scope: Scope, host_label: Callable[[str], NodeLabel]) -> None:
        self.f, self.scope, self.host_label = f, scope, host_label

    def _own(self, host: str) -> bool:
        """Hosts of the organisation itself: never reported as third-party vendors."""
        return self.scope.allows_passive(host) or self.scope.allows_verification(host)

    def _vendor_key(self, host: str) -> str | None:
        host = (host or "").lower().rstrip(".")
        if not host or "." not in host or self._own(host):
            return None
        try:
            ipaddress.ip_address(host.strip("[]"))
            return None  # IP-literal sources have no vendor domain
        except ValueError:
            pass
        if host.endswith("cdnjs.cloudflare.com"):
            return "cdnjs.cloudflare.com"  # a public library CDN, not the site's Cloudflare edge
        return registrable_domain(host)

    def _host_node(self, host: str, props: dict[str, Any], evidence: dict[str, Any]) -> Observation:
        label = self.host_label(host)
        if label is NodeLabel.ROOT_DOMAIN:  # the contract has no page fields on RootDomain
            attrs = dict(props.pop("attributes", {}))
            attrs.update({k: v for k, v in props.items()})
            props = {"attributes": attrs}
        return self.f.node(Source.HTTP_FINGERPRINT, label, host, props, evidence, CONF_PAGE)

    def build(self, record: dict[str, Any]) -> tuple[list[Observation], int, int]:
        """Observations, technology count and vendor count for one host record."""
        host = record["host"]
        out: list[Observation] = []
        page = record["attempts"][-1]
        if page["outcome"] == "error":
            if page["type"] == "OutOfScopeRedirectError" and page.get("target"):
                out = self._external_redirect(host, page, out)
                return out, 0, sum(o.label is NodeLabel.THIRD_PARTY_VENDOR for o in out)
            return out, 0, 0

        # Older recordings may still have raw values. Clean them before deriving properties or evidence.
        headers = safe_headers(page["headers"])
        body = base64.b64decode(page["body_b64"])
        final_url = page["url"]
        shown = safe_url(final_url)  # every stored copy of a URL loses its query values
        final_host = (urlsplit(final_url).hostname or host).lower()
        subject = final_host if final_host != host and self.scope.allows_verification(final_host) else host
        content_type = _content_type(headers)
        parsed = parse_page(body, content_type)
        lower = {}
        for k, v in headers:
            lower.setdefault(k.lower(), v)

        payload: dict[str, Any] = {
            "requested_url": safe_url(page.get("requested_url")), "final_url": shown,
            "status": page["status"], "headers": headers,
            "redirect_chain": [safe_url(u) for u in page["redirect_chain"]],
            "truncated": page["truncated"], "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body),
        }
        props: dict[str, Any] = {"http_status": page["status"]}
        attributes: dict[str, Any] = {"final_url": shown, "content_type": content_type or None}
        if page["redirect_chain"]:
            attributes["redirect_chain"] = [safe_url(u) for u in page["redirect_chain"]]
        if page["truncated"]:
            attributes["body_truncated"] = True
        present = {h: lower[h][:MAX_HEADER_VALUE] for h in (*SECURITY_HEADERS, *ENVIRONMENT_HEADERS) if h in lower}
        props["security_headers"] = present
        https = final_url.startswith("https://")
        attributes["missing_security_headers"] = [
            h for h in EXPECTED_HEADERS if h not in lower and (https or h != "strict-transport-security")]
        cookies = cookie_flags(headers)
        if cookies:
            attributes["cookie_flags"] = cookies
        if parsed is not None:
            props["page_title"] = parsed.title
            props["is_login_portal"] = parsed.password_input or bool(parsed.title and _LOGIN_TITLE.search(parsed.title))
            props["is_admin_interface"] = bool(
                (parsed.title and _ADMIN_TITLE.search(parsed.title)) or
                (parsed.generator and _ADMIN_TITLE.search(parsed.generator)))
            payload["title"] = parsed.title
        fav = record.get("favicon")
        if fav and fav.get("outcome") == "response" and fav.get("status") == 200 and fav.get("body_b64"):
            data = base64.b64decode(fav["body_b64"])
            if looks_like_image(data):
                props["favicon_mmh3"] = favicon_hash(data)
                payload["favicon"] = {"url": safe_url(fav["url"]), "sha256": hashlib.sha256(data).hexdigest(),
                                      "mmh3": props["favicon_mmh3"]}
        props["attributes"] = {k: v for k, v in attributes.items() if v is not None}
        props = {k: v for k, v in props.items() if v is not None}
        evidence = {"type": "http_headers", "payload": payload, "source_url": shown}
        out.append(self._host_node(subject, props, evidence))
        if subject != host:
            out.append(self._host_node(host, {"attributes": {"redirects_to": shown}}, evidence))

        subject_label = self.host_label(subject)
        techs = 0
        scripts = [(urljoin(final_url, src), sri) for src, sri in (parsed.scripts if parsed else [])]
        scripts = [(u, sri) for u, sri in scripts if urlsplit(u).scheme in ("http", "https")]
        cookie_names = [c["name"] for c in cookies]
        for match in detect(((k, v) for k, v in headers if k.lower() != "set-cookie"), cookie_names,
                            parsed.generator if parsed else None, [u for u, _ in scripts]):
            value = safe_url(match.value) if match.field == "script" else match.value
            ev = {"type": "html_snippet" if match.field == "script" else "http_headers", "source_url": shown,
                  "payload": {"page_url": shown, "signature": match.name, "signature_set": "builtin/1",
                              "field": match.field, "value": value}}
            props_t = {"vendor": match.vendor, "product": match.product, "category": match.category.value}
            if match.version:
                props_t["version"] = match.version
            out.append(self.f.node(Source.HTTP_FINGERPRINT, NodeLabel.TECHNOLOGY, match.cpe, props_t, ev,
                                   match.confidence))
            out.append(self.f.edge(Source.HTTP_FINGERPRINT, EdgeType.RUNS_TECH, subject_label, subject,
                                   NodeLabel.TECHNOLOGY, match.cpe, {}, ev, match.confidence))
            techs += 1

        vendors: set[str] = set()
        by_vendor: dict[str, list[tuple[str, bool]]] = {}
        for url, sri in scripts:
            key = self._vendor_key(urlsplit(url).hostname or "")
            if key:
                by_vendor.setdefault(key, []).append((url, sri))
        for vendor, items in sorted(by_vendor.items())[:MAX_VENDORS]:
            urls = sorted({safe_url(u) or u for u, _ in items})
            ev = {"type": "html_snippet", "source_url": shown,
                  "payload": {"page_url": shown, "scripts": [{"src": safe_url(u), "integrity": s} for u, s in items]}}
            out.append(self.f.node(Source.HTTP_FINGERPRINT, NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                   _vendor_props(vendor, "script"), ev, CONF_VENDOR))
            out.append(self.f.edge(Source.HTTP_FINGERPRINT, EdgeType.LOADS_SCRIPT, subject_label, subject,
                                   NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                   {"script_url": urls[0], "page_url": shown,
                                    "sri_present": all(s for _, s in items),
                                    "attributes": {"script_urls": urls}}, ev, CONF_VENDOR))
            vendors.add(vendor)

        policy = lower.get("content-security-policy")
        if policy:
            by_csp: dict[str, set[str]] = {}
            for csp_host, directives in csp_hosts(policy).items():
                key = self._vendor_key(csp_host)
                if key:
                    by_csp.setdefault(key, set()).update(directives)
            for vendor, directives in sorted(by_csp.items())[:MAX_VENDORS]:
                ev = {"type": "csp_header", "source_url": shown,
                      "payload": {"page_url": shown, "content_security_policy": policy[:8192]}}
                out.append(self.f.node(Source.HTTP_FINGERPRINT, NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                       _vendor_props(vendor, "csp"), ev, CONF_CSP))
                out.append(self.f.edge(Source.HTTP_FINGERPRINT, EdgeType.DEPENDS_ON, subject_label, subject,
                                       NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                       {"discovered_via": ["csp"], "attributes": {"csp_directives": sorted(directives)}},
                                       ev, CONF_CSP))
                vendors.add(vendor)

        for vendor, kind in sorted(edge_vendors(headers).items()):
            ev = {"type": "http_headers", "source_url": shown,
                  "payload": {"page_url": shown,
                              "headers": [[k, v] for k, v in headers if k.lower() != "set-cookie"]}}
            out.append(self.f.node(Source.HTTP_FINGERPRINT, NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                   {k: v for k, v in vendor_props(vendor, "cname", "cdn").items()
                                    if k != "discovered_via"},
                                   ev, CONF_EDGE_HEADER))
            out.append(self.f.edge(Source.HTTP_FINGERPRINT, EdgeType.PROTECTED_BY, subject_label, subject,
                                   NodeLabel.THIRD_PARTY_VENDOR, vendor, {"protection_type": kind}, ev,
                                   CONF_EDGE_HEADER))
            vendors.add(vendor)
        return out, techs, len(vendors)

    def _external_redirect(self, host: str, page: dict[str, Any], out: list[Observation]) -> list[Observation]:
        target = page["target"]
        target_host = (urlsplit(target).hostname or "").lower()
        evidence = {"type": "http_headers", "source_url": safe_url(page["url"]),
                    "payload": {"requested_url": safe_url(page["url"]),
                                "redirect_chain": [safe_url(u) for u in page.get("chain", [])],
                                "blocked_target": safe_url(target), "reason": safe_text(page["message"])}}
        out.append(self._host_node(host, {"attributes": {"redirects_out_of_scope_to": safe_url(target)}}, evidence))
        vendor = self._vendor_key(target_host)
        if vendor and vendor in IDENTITY_PROVIDERS:
            out.append(self.f.node(Source.HTTP_FINGERPRINT, NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                   {"name": IDENTITY_PROVIDERS[vendor], "category": "auth_sso",
                                    "discovered_via": ["oauth_redirect"]}, evidence, CONF_VENDOR))
            out.append(self.f.edge(Source.HTTP_FINGERPRINT, EdgeType.AUTHENTICATES_VIA, self.host_label(host), host,
                                   NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                   {"protocol": page.get("auth_protocol") or auth_protocol(target),
                                    "redirect_host": target_host},
                                   evidence, CONF_VENDOR))
        return out
