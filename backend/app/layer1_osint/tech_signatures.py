"""Built-in technology signatures for HTTP fingerprinting.

A small, reviewed set in the spirit of the Wappalyzer format (header, cookie, meta
generator and script-URL patterns with a named ``v`` group for the version), each
mapped to the CPE 2.3 vendor/product that NVD uses, so the CVE stage (#7) can match
on the Technology key directly. The open webappanalyzer dataset is GPL-licensed and
is deliberately not bundled; this list covers the banking twin and common stacks.

Rules for adding a signature:
* the pattern runs against a capped, single value (a header, a cookie name, a script
  URL path), never the whole page, so it cannot backtrack across megabytes;
* the version group must only capture ``[0-9a-z.]`` style versions; anything else is
  dropped and the CPE gets ``*``;
* prefer under-detection: a wrong product sends the CVE stage after the wrong CVEs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.schemas.nodes import TechCategory

MAX_VALUE = 2048
_VERSION = re.compile(r"^[0-9][0-9a-z._-]{0,39}$")


@dataclass(frozen=True)
class Signature:
    name: str
    vendor: str
    product: str
    category: TechCategory
    headers: dict[str, str] = field(default_factory=dict)  # lower-case header -> regex
    cookies: tuple[str, ...] = ()
    generator: str | None = None  # <meta name="generator"> regex
    script: tuple[str, ...] = ()  # regexes over the script URL (host + path)


@dataclass(frozen=True)
class TechMatch:
    name: str
    vendor: str
    product: str
    category: TechCategory
    version: str | None
    field: str  # e.g. "header:server", "script", "cookie", "meta:generator"
    value: str
    confidence: float

    @property
    def cpe(self) -> str:
        return f"cpe:2.3:a:{self.vendor}:{self.product}:{self.version or '*'}:*:*:*:*:*:*:*"


_V = r"(?P<v>\d+(?:\.\d+){0,3}[a-z]?)"

SIGNATURES: tuple[Signature, ...] = (
    Signature("nginx", "f5", "nginx", TechCategory.WEB_SERVER, headers={"server": rf"\bnginx(?:/{_V})?"}),
    Signature("Apache HTTP Server", "apache", "http_server", TechCategory.WEB_SERVER,
              headers={"server": rf"\bApache(?![\w-])(?:/{_V})?"}),
    Signature("Apache Tomcat", "apache", "tomcat", TechCategory.WEB_SERVER,
              headers={"server": r"Apache-Coyote", "x-powered-by": rf"Tomcat(?:/{_V})?"}),
    Signature("Microsoft IIS", "microsoft", "internet_information_services", TechCategory.WEB_SERVER,
              headers={"server": rf"Microsoft-IIS(?:/{_V})?"}),
    Signature("OpenSSL", "openssl", "openssl", TechCategory.OTHER, headers={"server": rf"OpenSSL/{_V}"}),
    Signature("PHP", "php", "php", TechCategory.LANGUAGE,
              headers={"x-powered-by": rf"\bPHP(?:/{_V})?", "server": rf"\bPHP/{_V}"}, cookies=("PHPSESSID",)),
    Signature("ASP.NET", "microsoft", "asp.net", TechCategory.FRAMEWORK,
              headers={"x-aspnet-version": _V, "x-powered-by": r"\bASP\.NET\b"}, cookies=("ASP.NET_SessionId",)),
    Signature("Express", "expressjs", "express", TechCategory.FRAMEWORK, headers={"x-powered-by": r"^Express$"}),
    Signature("Next.js", "vercel", "next.js", TechCategory.FRAMEWORK,
              headers={"x-powered-by": rf"\bNext\.js(?: {_V})?"}),
    Signature("Varnish", "varnish-cache", "varnish", TechCategory.OTHER,
              headers={"via": rf"\bvarnish(?: \(Varnish/{_V}\))?"}),
    Signature("WordPress", "wordpress", "wordpress", TechCategory.CMS,
              generator=rf"\bWordPress(?: {_V})?", script=(r"/wp-(?:content|includes)/",)),
    Signature("Drupal", "drupal", "drupal", TechCategory.CMS,
              headers={"x-generator": rf"\bDrupal(?: {_V})?"}, generator=rf"\bDrupal(?: {_V})?"),
    Signature("jQuery UI", "jqueryui", "jquery_ui", TechCategory.JS_LIBRARY,
              script=(rf"/jquery-ui[.-]{_V}(?:\.custom)?(?:\.min)?\.js$", rf"/jqueryui/{_V}/jquery-ui(?:\.min)?\.js$",
                      r"/jquery-ui(?:\.min)?\.js$")),
    Signature("jQuery", "jquery", "jquery", TechCategory.JS_LIBRARY,
              script=(rf"/jquery-{_V}(?:\.slim)?(?:\.min)?\.js$", rf"/jquery/{_V}/jquery(?:\.slim)?(?:\.min)?\.js$",
                      rf"/npm/jquery@{_V}/", r"/jquery(?:\.slim)?(?:\.min)?\.js$")),
    Signature("Bootstrap", "getbootstrap", "bootstrap", TechCategory.JS_LIBRARY,
              script=(rf"/bootstrap@{_V}/", rf"/twitter-bootstrap/{_V}/", rf"/bootstrap/{_V}/",
                      rf"/bootstrap-{_V}(?:\.bundle)?(?:\.min)?\.js$", r"/bootstrap(?:\.bundle)?(?:\.min)?\.js$")),
    Signature("AngularJS", "angularjs", "angular.js", TechCategory.JS_LIBRARY,
              script=(rf"/angular\.js/{_V}/", rf"/angularjs/{_V}/", rf"/angular@{_V}/", r"/angular(?:\.min)?\.js$")),
    Signature("React", "facebook", "react", TechCategory.JS_LIBRARY,
              script=(rf"/react(?:-dom)?@{_V}/", rf"/react/{_V}/", r"/react(?:-dom)?\.production\.min\.js$")),
    Signature("Vue.js", "vuejs", "vue.js", TechCategory.JS_LIBRARY,
              script=(rf"/vue@{_V}/", rf"/vue/{_V}/", r"/vue(?:\.global)?(?:\.prod)?(?:\.min)?\.js$")),
    Signature("Lodash", "lodash", "lodash", TechCategory.JS_LIBRARY,
              script=(rf"/lodash@{_V}/", rf"/lodash\.js/{_V}/", r"/lodash(?:\.min)?\.js$")),
    Signature("Moment.js", "momentjs", "moment", TechCategory.JS_LIBRARY,
              script=(rf"/moment@{_V}/", rf"/moment\.js/{_V}/", r"/moment(?:\.min)?\.js$")),
    Signature("DOMPurify", "cure53", "dompurify", TechCategory.JS_LIBRARY,
              script=(rf"/dompurify@{_V}/", rf"/dompurify/{_V}/", r"/purify(?:\.min)?\.js$")),
)

_COMPILED = [
    (sig,
     {h: re.compile(p, re.I) for h, p in sig.headers.items()},
     re.compile(sig.generator, re.I) if sig.generator else None,
     [re.compile(p, re.I) for p in sig.script])
    for sig in SIGNATURES
]

# Confidence by kind of signal: a version string the server states outright is the
# strongest; a library file name is strong; a bare product name or a cookie is weaker.
CONF_HEADER_VERSION, CONF_HEADER, CONF_SCRIPT_VERSION, CONF_SCRIPT, CONF_GENERATOR, CONF_COOKIE = (
    0.9, 0.8, 0.85, 0.7, 0.85, 0.6)


def clean_version(raw: str | None) -> str | None:
    if not raw:
        return None
    version = raw.strip().lower()
    return version if _VERSION.match(version) else None


def _version(match: re.Match[str]) -> str | None:
    return clean_version(match.groupdict().get("v"))


def _script_key(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.netloc}{parts.path}"[:MAX_VALUE]


def detect(
    headers: Iterable[tuple[str, str]],
    cookie_names: Iterable[str],
    generator: str | None,
    script_urls: Iterable[str],
) -> list[TechMatch]:
    """All technologies the signals point to, one per (product, version).

    A product seen with a version drops its version-less match from the same page.
    """
    header_list = [(k.lower(), v[:MAX_VALUE]) for k, v in headers]
    cookies = set(cookie_names)
    scripts = [(u, _script_key(u)) for u in script_urls]
    found: list[TechMatch] = []
    for sig, header_res, generator_re, script_res in _COMPILED:
        def add(version: str | None, where: str, value: str, conf: float, sig: Signature = sig) -> None:
            found.append(TechMatch(sig.name, sig.vendor, sig.product, sig.category, version, where, value, conf))

        for name, value in header_list:
            regex = header_res.get(name)
            if regex and (m := regex.search(value)):
                version = _version(m)
                add(version, f"header:{name}", value, CONF_HEADER_VERSION if version else CONF_HEADER)
        for cookie in sig.cookies:
            if cookie in cookies:
                add(None, "cookie", cookie, CONF_COOKIE)
        if generator_re and generator and (m := generator_re.search(generator[:MAX_VALUE])):
            add(_version(m), "meta:generator", generator[:MAX_VALUE], CONF_GENERATOR)
        for url, key in scripts:
            for regex in script_res:
                if m := regex.search(key):
                    version = _version(m)
                    add(version, "script", url[:MAX_VALUE], CONF_SCRIPT_VERSION if version else CONF_SCRIPT)
                    break

    best: dict[tuple[str, str, str | None], TechMatch] = {}
    for match in found:
        key = (match.vendor, match.product, match.version)
        if key not in best or match.confidence > best[key].confidence:
            best[key] = match
    versioned = {(v, p) for v, p, ver in best if ver}
    return sorted((m for (v, p, ver), m in best.items() if ver or (v, p) not in versioned),
                  key=lambda m: (m.vendor, m.product, m.version or ""))
