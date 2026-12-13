"""Generate the offline CT + DNS recording for the synthetic twin domain.

    python -m scripts.make_passive_fixture [--out ../demo_twin/recordings/passive-finbank-demo]

It runs the real collector in ``record`` mode against an in-memory crt.sh and
DNS that describe ``finbank-demo.internal``. The recorded files are what
``--replay`` scans and the tests read. Re-running creates new certificates
(new fingerprints), so only regenerate on purpose.

Scenario covered:
  * OV certificate for the public site and netbanking portal; DV certificates
    for a UAT API and a status page; an expired certificate for a legacy host
  * wildcard, e-mail and out-of-scope SANs that must be ignored
  * A records, a CNAME to an Akamai edge, and a dangling CNAME to a status-page SaaS
  * NS (Cloudflare), MX (Microsoft 365), SPF includes, TXT verification tokens, DMARC
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.layer0_governance.manifest import Scope
from app.layer1_osint.passive_ct_dns import (
    CrtShSource,
    DnsSource,
    PassiveCtDnsCollector,
    SourceMode,
    write_recording_meta,
)
from app.schemas import ScopeManifest

ROOT = "finbank-demo.internal"
DEFAULT_OUT = Path(__file__).resolve().parents[2] / "demo_twin" / "recordings" / "passive-finbank-demo"
COLLECTED_AT = dt.datetime(2026, 12, 13, 6, 0, tzinfo=dt.timezone.utc)
OV, DV = "2.23.140.1.2.2", "2.23.140.1.2.1"

CERTS = [
    # crt.sh id, SANs, policy, valid from, valid to, key
    (9100001, [ROOT, f"www.{ROOT}", f"netbanking.{ROOT}"], OV, "2026-06-01", "2027-06-01", "rsa"),
    (9100002, [f"uat-api.{ROOT}"], DV, "2026-11-20", "2027-02-18", "ec"),
    (9100003, [f"legacy.{ROOT}"], DV, "2023-03-01", "2024-03-01", "rsa"),
    (9100004, [f"status.{ROOT}"], DV, "2026-09-01", "2026-12-30", "ec"),
    (9100005, [f"*.{ROOT}", f"mail.{ROOT}", "finbank-demo.partner.example"], DV, "2026-10-01", "2027-01-01", "ec"),
]

DNS = {
    (ROOT, "NS"): (3600, ["ns1.cloudflare.com.", "ns2.cloudflare.com."]),
    (ROOT, "MX"): (3600, ["10 finbankdemo-internal.mail.protection.outlook.com."]),
    (ROOT, "TXT"): (3600, ['"v=spf1 include:spf.protection.outlook.com include:_spf.salesforce.com -all"',
                           '"google-site-verification=Zx9-demo-token"', '"MS=ms48151623"']),
    (f"_dmarc.{ROOT}", "TXT"): (3600, ['"v=DMARC1; p=quarantine; rua=mailto:dmarc@finbank-demo.internal"']),
    (ROOT, "A"): (300, ["203.0.113.5"]),
    (f"www.{ROOT}", "CNAME"): (300, [f"www.{ROOT}.edgekey.net."]),
    (f"www.{ROOT}.edgekey.net", "A"): (20, ["198.51.100.80"]),
    (f"netbanking.{ROOT}", "A"): (300, ["203.0.113.10"]),
    (f"netbanking.{ROOT}", "AAAA"): (300, ["2001:db8:10::10"]),
    (f"uat-api.{ROOT}", "A"): (300, ["203.0.113.20"]),
    (f"status.{ROOT}", "CNAME"): (300, ["finbank-demo.statuspage.io."]),
    (f"mail.{ROOT}", "A"): (300, ["203.0.113.25"]),
}
NXDOMAIN = {f"legacy.{ROOT}", "finbank-demo.statuspage.io"}


class FakeResolver:
    """Duck-types dns.resolver.Resolver.resolve for the recorded scenario."""

    lifetime = 8.0

    def resolve(self, name: str, rtype: str, raise_on_no_answer: bool = True):
        name = name.rstrip(".")
        if name in NXDOMAIN:
            raise dns.resolver.NXDOMAIN()
        if (name, rtype) not in DNS:
            return SimpleNamespace(rrset=None)
        ttl, records = DNS[(name, rtype)]
        rdata = [SimpleNamespace(to_text=lambda r=r: r) for r in records]
        return SimpleNamespace(rrset=_RRset(ttl, rdata))


class _RRset(list):
    """Iterable of rdata with a ``ttl``, like dns.rrset.RRset."""

    def __init__(self, ttl, items):
        super().__init__(items)
        self.ttl = ttl


def _cert(sans, policy, start, end, key_kind, ca_key, ca_name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if key_kind == "rsa" \
        else ec.generate_private_key(ec.SECP256R1())
    first = next(s for s in sans if not s.startswith("*."))
    subject = [x509.NameAttribute(NameOID.COMMON_NAME, first)]
    if policy == OV:
        subject += [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FinBank Demo Limited"),
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "IN")]
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(subject))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.fromisoformat(start).replace(tzinfo=dt.timezone.utc))
        .not_valid_after(dt.datetime.fromisoformat(end).replace(tzinfo=dt.timezone.utc))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
        .add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(policy), None)]),
                       critical=False)
    )
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")


def crtsh_routes() -> dict[str, str]:
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example Demo Issuing CA"),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Demo Trust")])
    entries, routes = [], {}
    for cert_id, sans, policy, start, end, kind in CERTS:
        routes[f"d={cert_id}"] = _cert(sans, policy, start, end, kind, ca_key, ca_name)
        entries.append({
            "issuer_ca_id": 1, "issuer_name": ca_name.rfc4514_string(), "common_name": sans[0],
            "name_value": "\n".join(sans + (["hostmaster@finbank-demo.internal"] if cert_id == 9100005 else [])),
            "id": cert_id, "entry_timestamp": f"{start}T00:05:00", "not_before": f"{start}T00:00:00",
            "not_after": f"{end}T00:00:00", "serial_number": f"{cert_id:x}",
        })
    routes[f"q=%.{ROOT}"] = json.dumps(entries)
    return routes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    if args.out.exists():
        shutil.rmtree(args.out)
    routes = crtsh_routes()

    def handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        key = f"d={params['d']}" if "d" in params else f"q={params['q']}"
        return httpx.Response(200, text=routes[key]) if key in routes else httpx.Response(404)

    manifest = ScopeManifest(
        manifest_id="fixture", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
        verification_domains=[ROOT], authorised_by="fixture", issued_at=COLLECTED_AT - dt.timedelta(days=1),
        expires_at=COLLECTED_AT + dt.timedelta(days=60),
    )
    collector = PassiveCtDnsCollector(
        Scope(manifest),
        CrtShSource(SourceMode.RECORD, args.out, client=httpx.Client(transport=httpx.MockTransport(handler))),
        DnsSource(SourceMode.RECORD, args.out, resolver=FakeResolver()),  # type: ignore[arg-type]
        now=lambda: COLLECTED_AT,
    )
    batch = collector.collect("scan-passive-fixture")
    write_recording_meta(args.out, COLLECTED_AT)
    (args.out / "README.md").write_text(
        "Synthetic CT + DNS recording for finbank-demo.internal, made by "
        "`backend/scripts/make_passive_fixture.py`. Replay with "
        "`python -m app.layer1_osint.worker scan --replay demo_twin/recordings/passive-finbank-demo`.\n"
        f"Collected at {COLLECTED_AT.isoformat()}. No real hosts or certificates.\n",
        encoding="utf-8",
    )
    print(f"recorded {len(batch.observations)} observations, stats {collector.stats} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
