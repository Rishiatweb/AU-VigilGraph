"""Generate the offline TLS + HTTP recording for the synthetic twin domain.

    python -m scripts.make_active_fixture [--folder ../demo_twin/recordings/passive-finbank-demo]

It runs the real verifier (TLS auditor + HTTP fingerprinter + API extractor through
``HttpGuard``) in ``record`` mode against simulated hosts, and writes ``tls/``, ``http/``
and ``api/`` next to the CT + DNS recording. The servers present the certificates from that recording, so the
handshake observations merge with the CT certificate nodes. OpenSSL output uses the
exact format of OpenSSL 3.5+ ``s_client -brief``. Only the network is simulated; all
parsing and decisions are the production code.

Scenario covered:
  * netbanking: TLS 1.3 with hybrid ML-KEM (``hybrid_pqc``); login page loading jQuery
    1.12.4 from code.jquery.com without SRI, Google Tag Manager, a chat widget from a
    fourth-party host; CSP allowing Stripe; nginx 1.18.0; session cookie
  * www: Akamai edge, TLS 1.3 but refuses the ML-KEM offer (``classical_only``);
    Bootstrap 4.3.1 from jsDelivr; same OV certificate as netbanking, so the
    certificate's own status is the weakest of the two
  * apex: redirects to www
  * uat-api: TLS 1.2 only (``classical_only``); JSON API on Express behind nginx 1.14.0,
    ``X-Environment: UAT``, no security headers
  * mail: probe connection reset (``unknown``, never asserted); redirects to Microsoft
    Entra ID for sign-in, which the guard records without contacting
  * APIs (#12): the NetBanking bundle calls documented REST endpoints (OpenAPI 3 at
    ``/openapi.json``, OAuth2), undocumented ones (statements, an internal admin API,
    GraphQL), a legacy SOAP service with a WSDL, an API host ``api.finbank-demo.internal``
    with no published document, and a third-party chat API with a hard-coded key (which
    must never reach the evidence); uat-api publishes Swagger 2.0 with an unauthenticated
    customer lookup
"""

from __future__ import annotations

import argparse
import base64
import json
import ssl
from pathlib import Path
from typing import Any

import anyio
import httpx

from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.http_guard import AddressPolicy, HostRateLimiter, HttpGuard
from app.layer0_governance.manifest import Scope
from app.layer1_osint.active_verify import ActiveVerifier
from app.layer1_osint.api_extractor import ApiExtractor
from app.layer1_osint.base import SourceMode, read_recording_time
from app.layer1_osint.http_fingerprint import HttpFingerprinter
from app.layer1_osint.passive_ct_dns import build_collector
from app.layer1_osint.tls_pqc_auditor import OpenSslProbe, TlsAuditor
from app.schemas import SignedManifest

ROOT = "finbank-demo.internal"
TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
DEFAULT_FOLDER = TWIN / "recordings" / "passive-finbank-demo"

ADDRESSES = {ROOT: "203.0.113.5", f"www.{ROOT}": "198.51.100.80", f"netbanking.{ROOT}": "203.0.113.10",
             f"uat-api.{ROOT}": "203.0.113.20", f"mail.{ROOT}": "203.0.113.25", f"api.{ROOT}": "203.0.113.30"}
CERT_FOR = {ROOT: 9100001, f"www.{ROOT}": 9100001, f"netbanking.{ROOT}": 9100001,
            f"uat-api.{ROOT}": 9100002, f"mail.{ROOT}": 9100005}
TLS = {  # host -> (protocol, cipher, probe outcome)
    ROOT: ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "alert40"),
    f"www.{ROOT}": ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "alert40"),
    f"netbanking.{ROOT}": ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "mlkem"),
    f"uat-api.{ROOT}": ("TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256", None),
    f"mail.{ROOT}": ("TLSv1.3", "TLS_AES_128_GCM_SHA256", "reset"),
}
OPENSSL_VERSION = "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)"
PROBES = {
    "mlkem": (0, "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n"
                 "Peer certificate: CN=netbanking.finbank-demo.internal, O=FinBank Demo Limited, C=IN\n"
                 "Hash used: SHA256\nSignature type: rsa_pss_rsae_sha256\nVerification: OK\n"
                 "Negotiated TLS1.3 group: X25519MLKEM768\nDONE\n", ""),
    "alert40": (1, "", "40A70000:error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure:"
                       "ssl/record/rec_layer_s3.c:916:SSL alert number 40\n"),
    "reset": (1, "", "40A70000:error:8000006B:system library:BIO_read_ex:Connection reset by peer:"
                     "crypto/bio/bss_sock.c:131:read:errno=104\n"),
}
ICO = bytes.fromhex("00000100010010100000010020006804000016000000") + bytes(range(256)) * 4

NETBANKING = """<!doctype html><html><head><meta charset="utf-8">
<title>FinBank NetBanking | Login</title><link rel="icon" href="/static/favicon.ico">
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-FBDEMO" async></script>
<script src="https://widget.chatassist-demo.example/v2/widget.js"></script>
<script src="/static/app.4f2c.js" integrity="sha384-demo"></script></head>
<body><form method="post" action="/session"><input name="customer_id"><input type="password" name="pin">
<button>Sign in</button></form></body></html>"""
WWW = """<!doctype html><html><head><title>FinBank Demo | Personal Banking</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/css/bootstrap.min.css">
<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.bundle.min.js"
 integrity="sha384-demo" crossorigin="anonymous"></script>
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-FBDEMO" async></script></head>
<body><a href="https://netbanking.finbank-demo.internal/">NetBanking login</a></body></html>"""

APP_JS = """/* FinBank NetBanking bundle (synthetic demo) */
(function () {
  var cfg = {apiBaseUrl: "https://api.finbank-demo.internal/v2", region: "in"};
  var http = axios.create({baseURL: cfg.apiBaseUrl, withCredentials: true});
  function accounts() {
    return fetch("/api/v1/accounts", {credentials: "include", headers: {"Authorization": "Bearer " + token()}});
  }
  function transactions(id) { return fetch(`/api/v1/accounts/${id}/transactions?from=${from}`); }
  function payees() { return axios.get("/api/v1/payees"); }
  function statement(id) { return $.ajax({url: "/api/v1/statements/" + id + "/pdf"}); }
  function legacyBalance() { var x = new XMLHttpRequest(); x.open("POST", "/legacy/CustomerService.asmx"); return x; }
  var graphqlUri = "/graphql";
  var adminUsers = "/internal/v1/admin/users";
  function chat() {
    return fetch("https://api.chatassist-demo.example/v1/session",
                 {method: "POST", headers: {"x-api-key": "cha_live_9f8e7d6c5b4a3f2e1d0c"}});
  }
  window.fb = {accounts: accounts, transactions: transactions, payees: payees, statement: statement,
               legacyBalance: legacyBalance, chat: chat, http: http, graphqlUri: graphqlUri, adminUsers: adminUsers};
})();
"""
OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "FinBank NetBanking API", "version": "1.4.0"},
    "servers": [{"url": "/api/v1"}],
    "components": {"securitySchemes": {"oauth": {"type": "oauth2", "flows": {"authorizationCode": {
        "authorizationUrl": "https://netbanking.finbank-demo.internal/oauth/authorize",
        "tokenUrl": "https://netbanking.finbank-demo.internal/oauth/token", "scopes": {"accounts": "read"}}}}}},
    "security": [{"oauth": ["accounts"]}],
    "paths": {
        "/accounts": {"get": {"summary": "List accounts"}},
        "/accounts/{id}/transactions": {"get": {"summary": "Account transactions"}},
        "/payees": {"get": {"summary": "List payees"}, "post": {"summary": "Add payee"}},
    },
}
WSDL = """<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions name="CustomerService" targetNamespace="urn:finbank-demo:legacy"
    xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <wsdl:portType name="CustomerServiceSoap">
    <wsdl:operation name="GetBalance"/>
    <wsdl:operation name="GetMiniStatement"/>
  </wsdl:portType>
  <wsdl:service name="CustomerService">
    <wsdl:port name="CustomerServiceSoap" binding="tns:CustomerServiceSoap">
      <soap:address location="https://netbanking.finbank-demo.internal/legacy/CustomerService.asmx"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>
"""
SWAGGER = {
    "swagger": "2.0",
    "info": {"title": "accounts-api (UAT)", "version": "0.9.2-uat"},
    "host": "uat-api.finbank-demo.internal",
    "basePath": "/accounts-api/v1",
    "schemes": ["https"],
    "securityDefinitions": {"api_key": {"type": "apiKey", "name": "X-API-Key", "in": "header"}},
    "security": [{"api_key": []}],
    "paths": {
        "/customers": {"get": {"summary": "Search customers"}},
        "/customers/{customerId}": {"get": {"summary": "Customer by ID (debug)", "security": []}},
        "/health": {"get": {"security": []}},
    },
}

ROUTES = {
    f"https://{ROOT}/": httpx.Response(301, headers={"location": f"https://www.{ROOT}/", "server": "AkamaiGHost"}),
    f"https://www.{ROOT}/": httpx.Response(200, text=WWW, headers=[
        ("content-type", "text/html; charset=utf-8"), ("server", "AkamaiGHost"),
        ("strict-transport-security", "max-age=31536000; includeSubDomains"), ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin")]),
    f"https://www.{ROOT}/favicon.ico": httpx.Response(200, content=ICO, headers={"content-type": "image/x-icon"}),
    f"https://netbanking.{ROOT}/": httpx.Response(200, text=NETBANKING, headers=[
        ("content-type", "text/html; charset=utf-8"), ("server", "nginx/1.18.0"),
        ("strict-transport-security", "max-age=31536000"), ("x-frame-options", "DENY"),
        ("content-security-policy", "default-src 'self'; script-src 'self' code.jquery.com *.googletagmanager.com "
                                    "widget.chatassist-demo.example https://js.stripe.com; frame-src https://js.stripe.com"),
        ("set-cookie", "FBSESSION=demo-session-value; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ("set-cookie", "lb_route=node-2; Path=/")]),
    f"https://netbanking.{ROOT}/static/favicon.ico": httpx.Response(200, content=ICO,
                                                                     headers={"content-type": "image/x-icon"}),
    f"https://netbanking.{ROOT}/static/app.4f2c.js": httpx.Response(200, text=APP_JS, headers={
        "content-type": "application/javascript"}),
    f"https://netbanking.{ROOT}/openapi.json": httpx.Response(200, json=OPENAPI),
    f"https://netbanking.{ROOT}/legacy/CustomerService.asmx?wsdl": httpx.Response(200, text=WSDL, headers={
        "content-type": "text/xml; charset=utf-8"}),
    f"https://uat-api.{ROOT}/swagger.json": httpx.Response(200, json=SWAGGER),
    f"https://uat-api.{ROOT}/": httpx.Response(200, json={"service": "accounts-api", "status": "ok"}, headers=[
        ("server", "nginx/1.14.0"), ("x-powered-by", "Express"), ("x-environment", "UAT")]),
    f"https://mail.{ROOT}/": httpx.Response(302, headers={
        "location": "https://login.microsoftonline.com/finbankdemo.onmicrosoft.com/oauth2/v2.0/authorize"
                    "?client_id=00000002-0000-0ff1-ce00-000000000000&response_type=code&scope=openid"}),
}


def _cert_der(folder: Path, cert_id: int) -> str:
    pem = (folder / "crtsh" / f"cert_{cert_id}.pem").read_text(encoding="ascii")
    return base64.b64encode(ssl.PEM_cert_to_DER_cert(pem)).decode("ascii")


class SimulatedProbe(OpenSslProbe):
    def __init__(self) -> None:
        super().__init__("openssl")

    def version(self) -> str | None:
        return OPENSSL_VERSION

    async def run(self, host: str, ip: str, port: int = 443) -> dict[str, Any]:
        rc, out, err = PROBES[TLS[host][2]]
        return {"ran": True, "openssl_version": OPENSSL_VERSION, "command": self.command("openssl", host, ip, port)[1:],
                "timed_out": False, "returncode": rc, "stdout": out, "stderr": err}


class OpenPolicy(AddressPolicy):
    """The simulated addresses are documentation ranges; allow them for the recording only."""

    def allowed(self, address: str) -> bool:
        return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--folder", type=Path, default=DEFAULT_FOLDER)
    args = parser.parse_args(argv)
    folder: Path = args.folder

    signed = SignedManifest.model_validate_json((TWIN / "signed_manifest.json").read_text(encoding="utf-8"))
    scope = Scope(signed.manifest)
    collected_at = read_recording_time(folder)
    room = ControlRoom()

    async def resolve(host: str, port: int) -> list[str]:
        return [ADDRESSES[host]]

    def handshake(host: str, ip: str, port: int, *, verify: bool) -> dict[str, Any]:
        version, cipher, _ = TLS[host]
        return {"ok": True, "verify": verify, "tls_version": version, "cipher": cipher,
                "cert_der_b64": _cert_der(folder, CERT_FOR[host])}

    def transport(request: httpx.Request) -> httpx.Response:
        return ROUTES.get(str(request.url), httpx.Response(404, text="not found"))

    for sub in ("tls", "http", "api"):
        for old in (folder / sub).glob("*.json"):
            old.unlink()
    limiter = HostRateLimiter(scope.manifest.max_requests_per_host_per_minute)
    policy = OpenPolicy(scope, resolve)
    guard = HttpGuard(scope, room, transport=httpx.MockTransport(transport), rate_limiter=limiter,
                      address_policy=policy, verify_tls=False)
    tls = TlsAuditor(scope, room, limiter, policy, SourceMode.RECORD, folder, probe=SimulatedProbe(),
                     handshake=handshake)
    http = HttpFingerprinter(scope, guard, SourceMode.RECORD, folder)
    api = ApiExtractor(scope, guard, SourceMode.RECORD, folder)
    verifier = ActiveVerifier(scope, tls, http, api=api, guard=guard, now=lambda: collected_at)

    base = build_collector(scope, SourceMode.REPLAY, folder, room=room).collect("fixture")

    async def run() -> int:
        async with verifier:
            batch = await verifier.verify(base)
        return len(batch.observations) - len(base.observations)

    added = anyio.run(run)
    print(json.dumps({"hosts": verifier.stats.hosts_selected, "added_observations": added,
                      "pqc": verifier.stats.tls.pqc, "api": {k: v for k, v in vars(verifier.stats.api).items()
                                                            if k != "skipped"},
                      "skipped": verifier.stats.skipped + verifier.stats.tls.skipped + verifier.stats.http.skipped
                      + verifier.stats.api.skipped}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
