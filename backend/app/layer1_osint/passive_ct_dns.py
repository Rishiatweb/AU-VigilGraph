"""Passive discovery from Certificate Transparency (crt.sh) and DNS (#8).

Neither source contacts the organisation's web servers: crt.sh is a public CT
log index, and DNS answers come from the configured recursive resolver.

What it emits (all ``Observed``):

* ``RootDomain`` for each manifest root, with nameservers, SPF and DMARC.
* ``Subdomain`` for every in-scope name found in CT logs, with CT first/last
  seen dates and whether it currently resolves.
* ``TLSCertificate`` for recent certificates (PEM downloaded from crt.sh):
  SHA-256 key, SANs, issuer tier (DV/OV/EV from policy OIDs), subject O,
  validity, key type and size. ``pqc_status`` is not set: CT shows the
  certificate, not the negotiated key exchange (that is the TLS auditor's job),
  and asserting ``unknown`` here would overwrite a probed result on replay.
* ``IPAddress`` + ``RESOLVES_TO`` for A/AAAA answers.
* ``CNAME_DELEGATES`` to in-scope names or to a ``ThirdPartyVendor``; a CNAME
  whose target does not resolve is flagged ``dangling``.
* ``DEPENDS_ON`` from the root domain to vendors found in MX, NS, SPF
  ``include:`` and TXT verification records.
* ``OWNS`` from each root domain to its subdomains (DNS hierarchy).
* ``PROTECTED_BY`` from a name to a certificate that lists it, at lower
  confidence: CT proves the certificate covers the name, not that it is served.

Sources run in three modes, so every scan can be replayed offline:
``live`` (network), ``record`` (network, raw answers saved to a folder) and
``replay`` (folder only, no network). A recording stores its collection time in
``recording.json``; replays reuse it, so replaying a scan reproduces the same
observations, timestamps included.
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from app.layer1_osint.progress import NO_PROGRESS, Progress
from app.layer0_governance.control_room import ControlRoom, control_room
from app.layer0_governance.manifest import Scope
from app.schemas import EdgeType, NodeLabel, Observation, ObservationBatch, Source, utcnow
from app.schemas.nodes import normalise_hostname

from .base import (
    RECORDING_META,
    ObservationFactory,
    Recorder,
    ReplayMissError,
    SourceMode,
    read_recording_time,
    registrable_domain,
    write_recording_meta,
)
from . import vendor_catalog

__all__ = [
    "RECORDING_META", "CrtShSource", "DnsSource", "PassiveCtDnsCollector", "Recorder", "ReplayMissError",
    "SourceMode", "build_collector", "dmarc_policy", "parse_certificate", "read_recording_time", "spf_includes",
    "write_recording_meta",
]

CRTSH_URL = "https://crt.sh/"
USER_AGENT = "AU-VigilGraph-passive/0.1 (certificate transparency lookups)"


# ---------------------------------------------------------------------------
# crt.sh
# ---------------------------------------------------------------------------


class CrtShSource:
    """crt.sh JSON search and PEM download, with retry/backoff and recording."""

    def __init__(
        self,
        mode: SourceMode = SourceMode.LIVE,
        folder: Path | None = None,
        *,
        client: httpx.Client | None = None,
        retries: int = 3,
        backoff_seconds: float = 5.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._recorder = Recorder(folder / "crtsh" if folder else None, mode)
        self._client = client or httpx.Client(
            timeout=90.0, headers={"User-Agent": USER_AGENT}, follow_redirects=False, trust_env=False
        )
        self._retries, self._backoff, self._sleep = retries, backoff_seconds, sleep

    def close(self) -> None:
        self._client.close()

    def _get(self, params: dict[str, str]) -> str:
        last: Exception | None = None
        for attempt in range(self._retries):
            try:
                response = self._client.get(CRTSH_URL, params=params)
                if response.status_code == 200:
                    return response.text
                last = httpx.HTTPStatusError(f"crt.sh returned {response.status_code}", request=response.request,
                                             response=response)
            except httpx.TransportError as exc:
                last = exc
            self._sleep(self._backoff * (2**attempt))
        raise RuntimeError(f"crt.sh unavailable after {self._retries} attempts: {last}")

    def search(self, domain: str) -> list[dict[str, Any]]:
        text = self._recorder.get(f"search_{domain}.json", lambda: self._get({"q": f"%.{domain}", "output": "json"}))
        data = json.loads(text) if text.strip() else []
        return data if isinstance(data, list) else []

    def pem(self, crtsh_id: int) -> str:
        return self._recorder.get(f"cert_{crtsh_id}.pem", lambda: self._get({"d": str(crtsh_id)}))


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")


@dataclass(frozen=True)
class DnsAnswer:
    """``status`` is 'ok', 'nxdomain' or 'nodata'. ``records`` are presentation-format strings."""

    status: str
    ttl: int | None = None
    records: tuple[str, ...] = ()


class DnsSource:
    def __init__(
        self,
        mode: SourceMode = SourceMode.LIVE,
        folder: Path | None = None,
        *,
        resolver: dns.resolver.Resolver | None = None,
    ) -> None:
        self._recorder = Recorder(folder / "dns" if folder else None, mode)
        self._resolver = resolver  # created on first live query, so replay needs no system resolver

    def _live(self, name: str, rtype: str) -> str:
        if self._resolver is None:
            self._resolver = dns.resolver.Resolver()
            self._resolver.lifetime = 8.0
        try:
            answer = self._resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return json.dumps({"status": "nxdomain"})
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            return json.dumps({"status": "error", "error": type(exc).__name__})
        if answer.rrset is None:
            return json.dumps({"status": "nodata"})
        records = sorted(r.to_text() for r in answer.rrset)
        return json.dumps({"status": "ok", "ttl": answer.rrset.ttl, "records": records})

    def query(self, name: str, rtype: str) -> DnsAnswer:
        data = json.loads(self._recorder.get(f"{name}_{rtype}.json", lambda: self._live(name, rtype)))
        if data["status"] == "error":
            return DnsAnswer("nodata")
        return DnsAnswer(data["status"], data.get("ttl"), tuple(data.get("records", ())))


# ---------------------------------------------------------------------------
# Certificate parsing
# ---------------------------------------------------------------------------

_POLICY_TIER = {"2.23.140.1.1": "EV", "2.23.140.1.2.2": "OV", "2.23.140.1.2.3": "OV", "2.23.140.1.2.1": "DV"}


def _name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value) if values else None


def parse_certificate(pem: str) -> dict[str, Any]:
    """Extract contract properties from a PEM certificate. Returns {'fingerprint': ..., 'properties': {...}}."""
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = sorted({n.lower() for n in sans.get_values_for_type(x509.DNSName)})
    except x509.ExtensionNotFound:
        names = []
    tier = "unknown"
    if cert.issuer == cert.subject:
        tier = "self_signed"
    else:
        try:
            policies = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
            found = {_POLICY_TIER[p.policy_identifier.dotted_string] for p in policies
                     if p.policy_identifier.dotted_string in _POLICY_TIER}
            for candidate in ("EV", "OV", "DV"):
                if candidate in found:
                    tier = candidate
                    break
        except x509.ExtensionNotFound:
            pass
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_size = "ECDSA", key.curve.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_type, key_size = "Ed25519", 256
    else:
        key_type, key_size = "other", None
    props: dict[str, Any] = {
        "subject_cn": _name_attr(cert.subject, NameOID.COMMON_NAME),
        "subject_org": _name_attr(cert.subject, NameOID.ORGANIZATION_NAME),
        "sans": names,
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_tier": tier,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "key_type": key_type,
        "key_size": key_size,
        "signature_algorithm": getattr(cert.signature_algorithm_oid, "_name", None)
        or cert.signature_algorithm_oid.dotted_string,
    }
    return {
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "properties": {k: v for k, v in props.items() if v is not None},
    }


# ---------------------------------------------------------------------------
# Record parsing helpers
# ---------------------------------------------------------------------------

#: TXT verification prefixes that reveal a SaaS dependency -> vendor root domain.
TXT_VERIFICATION = {
    "google-site-verification=": "google.com",
    "ms=": "microsoft.com",
    "atlassian-domain-verification=": "atlassian.com",
    "docusign=": "docusign.com",
    "facebook-domain-verification=": "facebook.com",
    "apple-domain-verification=": "apple.com",
    "adobe-idp-site-verification=": "adobe.com",
    "zoom-domain-verification=": "zoom.us",
    "stripe-verification=": "stripe.com",
    "salesforce-domain-verification=": "salesforce.com",
    "hubspot-developer-verification=": "hubspot.com",
    "zoho-verification=": "zoho.com",
}


def _unquote_txt(record: str) -> str:
    """dnspython TXT presentation format: one or more quoted strings."""
    return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', record)) or record


def spf_includes(txt_records: Iterable[str]) -> list[str]:
    out: list[str] = []
    for record in txt_records:
        text = _unquote_txt(record)
        if text.lower().startswith("v=spf1"):
            out += [m.lower().rstrip(".") for m in re.findall(r"\binclude:([^\s]+)", text, flags=re.I)]
    return sorted(set(out))


def dmarc_policy(txt_records: Iterable[str]) -> str | None:
    for record in txt_records:
        text = _unquote_txt(record)
        if text.lower().startswith("v=dmarc1"):
            match = re.search(r"\bp=([a-z]+)", text, flags=re.I)
            return match.group(1).lower() if match else "none"
    return None


def _host(value: str) -> str:
    return value.strip().rstrip(".").lower()


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------

# Confidence defaults per ADR-006 §4.
CONF_DNS = 0.95
CONF_CT = 0.90
CONF_CT_PROTECTS = 0.60
CONF_DERIVED_VENDOR = 0.85


@dataclass
class CollectorStats:
    ct_entries: int = 0
    names_in_scope: int = 0
    names_out_of_scope: int = 0
    certificates: int = 0
    dns_queries: int = 0
    skipped: list[str] = field(default_factory=list)


def _is_in_scope(scope: Scope, host: str) -> bool:
    try:
        return scope.allows_passive(host)
    except ValueError:
        return False


class PassiveCtDnsCollector:
    def __init__(
        self,
        scope: Scope,
        crtsh: CrtShSource,
        dns_source: DnsSource,
        *,
        max_certificates: int = 100,
        room: ControlRoom = control_room,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.scope, self.crtsh, self.dns = scope, crtsh, dns_source
        self.max_certificates, self.room, self.now = max_certificates, room, now
        self.stats = CollectorStats()
        self.progress: Progress = NO_PROGRESS

    def close(self) -> None:
        """Release the crt.sh connection; called whether the scan finished, failed or was halted."""
        self.crtsh.close()

    # -- public ----------------------------------------------------------------

    def collect(self, scan_id: str) -> ObservationBatch:
        taken_at = self.now()
        f = ObservationFactory(scan_id, taken_at)
        observations: list[Observation] = []
        roots = self.scope.manifest.root_domains
        self.progress.begin("certificate_search", total=len(roots))
        for root in roots:
            self.room.check()
            self.progress.step("certificate_search", detail=f"querying crt.sh for {root}", count=0)
            names, cert_ids, ct_by_name = self._ct_discovery(root, f, observations)
            self.progress.step("certificate_search", detail=f"{root}: {len(names)} names found")
            self.progress.begin("certificates", total=len(cert_ids), detail=root)
            self._certificates(cert_ids, ct_by_name, f, observations)
            self.progress.begin("dns", total=len(names) + 1, detail=root)
            self._root_dns(root, f, observations)
            self.progress.step("dns", detail=root)
            for name in sorted(names):
                self.room.check()
                self._name_dns(root, name, f, observations)
                self.progress.step("dns", detail=name)
        for phase in ("certificate_search", "certificates", "dns"):
            self.progress.end(phase)
        return ObservationBatch(
            scan_id=scan_id,
            organisation=self.scope.manifest.organisation,
            taken_at=taken_at,
            description="Passive CT + DNS discovery",
            observations=_dedupe(observations),
        )

    def _root_of(self, name: str) -> str | None:
        """The most specific manifest root domain that ``name`` sits under."""
        roots = sorted(self.scope.manifest.root_domains, key=len, reverse=True)
        return next((r for r in roots if name == r or name.endswith("." + r)), None)

    # -- CT ----------------------------------------------------------------------

    def _ct_discovery(
        self, root: str, f: ObservationFactory, out: list[Observation]
    ) -> tuple[set[str], list[int], dict[str, list[int]]]:
        entries = self.crtsh.search(root)
        self.stats.ct_entries += len(entries)
        seen: dict[str, dict[str, Any]] = {}
        ct_by_name: dict[str, list[int]] = defaultdict(list)
        cert_dates: dict[int, str] = {}
        for entry in entries:
            cert_id = int(entry["id"])
            cert_dates[cert_id] = entry.get("not_after", "")
            for raw in str(entry.get("name_value", "")).split("\n"):
                raw = raw.strip()
                if not raw or raw.startswith("*.") or "@" in raw:
                    continue  # wildcards say nothing about a concrete host; skip e-mail SANs
                try:
                    name = normalise_hostname(raw)
                except ValueError:
                    continue
                if not _is_in_scope(self.scope, name):
                    self.stats.names_out_of_scope += 1
                    continue
                info = seen.setdefault(name, {"first": entry.get("not_before"), "last": entry.get("not_before"),
                                              "ids": set()})
                nb = entry.get("not_before") or ""
                info["first"] = min(filter(None, [info["first"], nb]), default=None)
                info["last"] = max(filter(None, [info["last"], nb]), default=None)
                info["ids"].add(cert_id)
                ct_by_name[name].append(cert_id)
        self.stats.names_in_scope += len(seen)

        out.append(f.node(Source.CRT_SH, NodeLabel.ROOT_DOMAIN, root, {},
                          {"type": "ct_log_entry", "payload": {"query": f"%.{root}", "entries": len(entries)},
                           "source_url": f"{CRTSH_URL}?q=%25.{root}"}, CONF_CT))
        names = set(seen) - {root}
        for name in sorted(names):
            info = seen[name]
            ids = sorted(info["ids"])
            evidence = {"type": "ct_log_entry", "source_url": f"{CRTSH_URL}?q={name}",
                        "payload": {"name": name, "crtsh_ids": ids[:50], "count": len(ids)}}
            out.append(f.node(Source.CRT_SH, NodeLabel.SUBDOMAIN, name, {
                "attributes": {"ct_first_seen": info["first"], "ct_last_seen": info["last"], "ct_cert_count": len(ids)},
            }, evidence, CONF_CT))
            parent = self._root_of(name) or root
            out.append(f.edge(Source.CRT_SH, EdgeType.OWNS, NodeLabel.ROOT_DOMAIN, parent, NodeLabel.SUBDOMAIN,
                              name, {}, evidence, CONF_CT))

        # Newest unexpired certificates first; expired ones only if there is room.
        now_iso = self.now().strftime("%Y-%m-%dT%H:%M:%S")
        ranked = sorted(cert_dates, key=lambda i: (cert_dates[i] >= now_iso, cert_dates[i], i), reverse=True)
        return names, ranked[: self.max_certificates], ct_by_name

    def _certificates(
        self, cert_ids: list[int], ct_by_name: dict[str, list[int]], f: ObservationFactory, out: list[Observation]
    ) -> None:
        wanted = set(cert_ids)
        names_for: dict[int, list[str]] = defaultdict(list)
        for name, ids in ct_by_name.items():
            for cert_id in ids:
                if cert_id in wanted:
                    names_for[cert_id].append(name)
        for cert_id in cert_ids:
            self.room.check()
            self.progress.step("certificates", detail=f"crt.sh certificate {cert_id}")
            try:
                pem = self.crtsh.pem(cert_id)
                parsed = parse_certificate(pem)
            except (ReplayMissError, RuntimeError, ValueError) as exc:
                self.stats.skipped.append(f"cert {cert_id}: {exc}")
                continue
            self.stats.certificates += 1
            evidence = {"type": "tls_certificate", "payload": pem, "source_url": f"{CRTSH_URL}?d={cert_id}"}
            out.append(f.node(Source.CRT_SH, NodeLabel.TLS_CERTIFICATE, parsed["fingerprint"],
                              {**parsed["properties"], "attributes": {"crtsh_id": cert_id}}, evidence, CONF_CT))
            for name in sorted(set(names_for[cert_id])):
                label = NodeLabel.ROOT_DOMAIN if name in self.scope.manifest.root_domains else NodeLabel.SUBDOMAIN
                out.append(f.edge(Source.CRT_SH, EdgeType.PROTECTED_BY, label, name, NodeLabel.TLS_CERTIFICATE,
                                  parsed["fingerprint"],
                                  {"protection_type": "tls", "attributes": {"basis": "ct_san_listing"}},
                                  evidence, CONF_CT_PROTECTS))

    # -- DNS ---------------------------------------------------------------------

    def _query(self, name: str, rtype: str) -> DnsAnswer:
        self.stats.dns_queries += 1
        return self.dns.query(name, rtype)

    @staticmethod
    def _dns_evidence(name: str, rtype: str, answer: DnsAnswer) -> dict[str, Any]:
        lines = [f"{name}. {answer.ttl} IN {rtype} {r}" for r in answer.records] or [f"{name}. {rtype} {answer.status}"]
        return {"type": "dns_record", "payload": "\n".join(lines)}

    def _vendor_dependency(
        self, root: str, vendor_host: str, method: str, category: str | None, evidence: dict[str, Any],
        f: ObservationFactory, out: list[Observation],
    ) -> None:
        vendor = registrable_domain(vendor_host)
        if _is_in_scope(self.scope, vendor):
            return
        out.append(f.node(Source.DNS, NodeLabel.THIRD_PARTY_VENDOR, vendor, _dns_vendor_props(vendor, method, category),
                          evidence, CONF_DERIVED_VENDOR))
        out.append(f.edge(Source.DNS, EdgeType.DEPENDS_ON, NodeLabel.ROOT_DOMAIN, root, NodeLabel.THIRD_PARTY_VENDOR,
                          vendor, {"discovered_via": [method], "attributes": {"record_value": vendor_host}},
                          evidence, CONF_DERIVED_VENDOR))

    def _root_dns(self, root: str, f: ObservationFactory, out: list[Observation]) -> None:
        ns = self._query(root, "NS")
        mx = self._query(root, "MX")
        txt = self._query(root, "TXT")
        dmarc = self._query(f"_dmarc.{root}", "TXT")
        nameservers = sorted(_host(r) for r in ns.records)
        props: dict[str, Any] = {"nameservers": nameservers}
        policy = dmarc_policy(dmarc.records)
        props["attributes"] = {"dmarc_policy": policy, "spf_present": any(
            _unquote_txt(r).lower().startswith("v=spf1") for r in txt.records)}
        evidence = {"type": "dns_record", "payload": "\n".join(
            [self._dns_evidence(root, t, a)["payload"] for t, a in (("NS", ns), ("MX", mx), ("TXT", txt))]
            + [self._dns_evidence(f"_dmarc.{root}", "TXT", dmarc)["payload"]])}
        out.append(f.node(Source.DNS, NodeLabel.ROOT_DOMAIN, root, props, evidence, CONF_DNS))
        self._name_dns(root, root, f, out, label=NodeLabel.ROOT_DOMAIN)

        for host in nameservers:
            self._vendor_dependency(root, host, "ns", "dns", self._dns_evidence(root, "NS", ns), f, out)
        for record in mx.records:
            host = _host(record.split()[-1])
            if host:
                self._vendor_dependency(root, host, "mx", "email", self._dns_evidence(root, "MX", mx), f, out)
        for include in spf_includes(txt.records):
            self._vendor_dependency(root, include, "spf", "email", self._dns_evidence(root, "TXT", txt), f, out)
        for record in txt.records:
            text = _unquote_txt(record).lower()
            for prefix, vendor in TXT_VERIFICATION.items():
                if text.startswith(prefix):
                    self._vendor_dependency(root, vendor, "txt", None, self._dns_evidence(root, "TXT", txt), f, out)

    def _name_dns(
        self, root: str, name: str, f: ObservationFactory, out: list[Observation],
        label: NodeLabel = NodeLabel.SUBDOMAIN,
    ) -> None:
        cname = self._query(name, "CNAME")
        if cname.status == "ok" and cname.records:
            target = _host(cname.records[0])
            self._cname(name, label, target, cname, f, out)
            return  # A/AAAA for a CNAME owner are the target's records
        a, aaaa = self._query(name, "A"), self._query(name, "AAAA")
        resolves = bool(a.records or aaaa.records)
        evidence = {"type": "dns_record", "payload": "\n".join(
            self._dns_evidence(name, t, ans)["payload"] for t, ans in (("A", a), ("AAAA", aaaa)))}
        if label is NodeLabel.SUBDOMAIN:
            out.append(f.node(Source.DNS, label, name, {"resolves": resolves}, evidence, CONF_DNS))
        for rtype, answer, version in (("A", a, 4), ("AAAA", aaaa, 6)):
            for ip in answer.records:
                ev = self._dns_evidence(name, rtype, answer)
                out.append(f.node(Source.DNS, NodeLabel.IP_ADDRESS, ip, {"version": version}, ev, CONF_DNS))
                out.append(f.edge(Source.DNS, EdgeType.RESOLVES_TO, label, name, NodeLabel.IP_ADDRESS, ip,
                                  {"record_type": rtype, "ttl": answer.ttl}, ev, CONF_DNS))

    def _cname(
        self, name: str, label: NodeLabel, target: str, cname: DnsAnswer,
        f: ObservationFactory, out: list[Observation],
    ) -> None:
        target_a = self._query(target, "A")
        target_aaaa = self._query(target, "AAAA") if not target_a.records else None
        dangling = target_a.status == "nxdomain"
        resolves = bool(target_a.records or (target_aaaa and target_aaaa.records))
        # The evidence holds every answer the resolves/dangling conclusion rests on, AAAA included.
        lines = [self._dns_evidence(name, "CNAME", cname)["payload"],
                 self._dns_evidence(target, "A", target_a)["payload"]]
        if target_aaaa is not None:
            lines.append(self._dns_evidence(target, "AAAA", target_aaaa)["payload"])
        evidence = {"type": "dns_record", "payload": "\n".join(lines)}
        if label is NodeLabel.SUBDOMAIN:
            out.append(f.node(Source.DNS, label, name, {"resolves": resolves}, evidence, CONF_DNS))
        props: dict[str, Any] = {"target": target, "dangling": dangling}
        if dangling:
            props["dangling_reason"] = "CNAME target returns NXDOMAIN"
        if _is_in_scope(self.scope, target):
            target_label, target_key = NodeLabel.SUBDOMAIN, target
        else:
            target_label, target_key = NodeLabel.THIRD_PARTY_VENDOR, registrable_domain(target)
            out.append(f.node(Source.DNS, NodeLabel.THIRD_PARTY_VENDOR, target_key,
                              _dns_vendor_props(target_key, "cname", None), evidence, CONF_DERIVED_VENDOR))
        out.append(f.edge(Source.DNS, EdgeType.CNAME_DELEGATES, label, name, target_label, target_key, props,
                          evidence, CONF_DNS))


def _dns_vendor_props(vendor: str, method: str, default_category: str | None) -> dict[str, Any]:
    """Catalog name and category when the vendor is known; otherwise the record type's default
    category (none for a CNAME target) and no name."""
    props: dict[str, Any] = {"discovered_via": [method]}
    found = vendor_catalog.lookup(vendor)
    if found:
        props["name"], props["category"] = found[0], found[1].value
    elif default_category is not None:
        props["category"] = default_category
    return props


def _dedupe(observations: list[Observation]) -> list[Observation]:
    seen: dict[str, Observation] = {}
    for obs in observations:
        seen.setdefault(obs.observation_id, obs)
    return list(seen.values())


def build_collector(
    scope: Scope, mode: SourceMode = SourceMode.LIVE, folder: Path | None = None, **kwargs: Any
) -> PassiveCtDnsCollector:
    """Live scans use the clock; recordings save their start time; replays reuse the saved time."""
    if mode is SourceMode.REPLAY:
        assert folder is not None
        recorded = read_recording_time(folder)
        kwargs.setdefault("now", lambda: recorded)
    elif mode is SourceMode.RECORD:
        assert folder is not None
        started = utcnow()
        write_recording_meta(folder, started)
        kwargs.setdefault("now", lambda: started)
    return PassiveCtDnsCollector(scope, CrtShSource(mode, folder), DnsSource(mode, folder), **kwargs)

