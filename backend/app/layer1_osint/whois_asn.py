"""Registration, routing and hosting enrichment (#8, part 2).

Passive lookups about assets already discovered by the CT + DNS collector.
Nothing here contacts the organisation's hosts; every source is a public
registry or a provider-published list:

* **RDAP** (via the rdap.org bootstrap redirector, then the registry): registrar,
  registrant organisation, registration and expiry dates, nameservers for each
  manifest root domain. Redacted registrant values are kept as collected and
  flagged, because the attribution rule set treats them as uninformative.
* **RIPEstat**: announcing ASN and prefix for each discovered IP address, plus
  the AS holder name. Emits ``ASN`` nodes and ``ANNOUNCED_BY`` edges.
* **Cloud and CDN ranges** published by AWS, Google Cloud, Oracle Cloud,
  Cloudflare and Fastly: longest-prefix match per IP sets ``cloud_provider``,
  ``cloud_region`` or ``cdn_provider``. CDN-fronted IPs also get a
  ``PROTECTED_BY`` edge to the CDN vendor. Azure publishes its ranges at a
  weekly-changing URL, so it is loaded only from a recorded or supplied file.

All sources support ``live`` / ``record`` / ``replay`` like the CT + DNS
collector, and replay reuses the recording's collection time.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from app.layer1_osint.progress import NO_PROGRESS, Progress
from app.layer0_governance.control_room import ControlRoom, control_room
from app.layer0_governance.manifest import Scope
from app.schemas import EdgeType, NodeLabel, Observation, ObservationBatch, Source, utcnow

from .base import (
    RECORDING_META,
    ObservationFactory,
    Recorder,
    ReplayMissError,
    SourceMode,
    http_get_text,
    read_recording_time,
)

USER_AGENT = "AU-VigilGraph-passive/0.1 (registry and routing lookups)"
RDAP_URL = "https://rdap.org/domain/{domain}"
RIPESTAT_NETWORK = "https://stat.ripe.net/data/network-info/data.json"
RIPESTAT_AS = "https://stat.ripe.net/data/as-overview/data.json"

#: Provider-published range lists: name -> (URL, kind). Kind "cloud" or "cdn".
RANGE_LISTS: dict[str, tuple[str, str]] = {
    "aws": ("https://ip-ranges.amazonaws.com/ip-ranges.json", "cloud"),
    "gcp": ("https://www.gstatic.com/ipranges/cloud.json", "cloud"),
    "oracle": ("https://docs.oracle.com/iaas/tools/public_ip_ranges.json", "cloud"),
    "cloudflare": ("https://api.cloudflare.com/client/v4/ips", "cdn"),
    "fastly": ("https://api.fastly.com/public-ip-list", "cdn"),
}
#: Vendor root domain per CDN, for PROTECTED_BY edges.
CDN_VENDORS = {"cloudflare": "cloudflare.com", "fastly": "fastly.com"}

CONF_RDAP = 0.90
CONF_ROUTING = 0.90
CONF_RANGES = 0.95

_REDACTED = re.compile(r"redacted|privacy|data protected|not disclosed|withheld|gdpr", re.I)


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


class _JsonSource:
    def __init__(self, sub: str, mode: SourceMode, folder: Path | None, client: httpx.Client | None,
                 sleep: Callable[[float], None] | None, follow_redirects: bool = False) -> None:
        self._recorder = Recorder(folder / sub if folder else None, mode)
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=30.0, headers={"User-Agent": USER_AGENT, "Accept": "application/json, application/rdap+json"},
            follow_redirects=follow_redirects, trust_env=False,
        )
        self._sleep = sleep

    def _fetch_text(self, name: str, url: str, params: dict[str, str] | None = None) -> str:
        kwargs = {"sleep": self._sleep} if self._sleep else {}
        return self._recorder.get(name, lambda: http_get_text(self._client, url, params, **kwargs))

    def _fetch(self, name: str, url: str, params: dict[str, str] | None = None) -> Any:
        return json.loads(self._fetch_text(name, url, params))


    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class RdapSource(_JsonSource):
    def __init__(self, mode: SourceMode = SourceMode.LIVE, folder: Path | None = None, *,
                 client: httpx.Client | None = None, sleep: Callable[[float], None] | None = None) -> None:
        # rdap.org answers with a redirect to the registry's RDAP server.
        super().__init__("rdap", mode, folder, client, sleep, follow_redirects=True)

    def domain(self, domain: str) -> dict[str, Any]:
        return self._fetch(f"domain_{domain}.json", RDAP_URL.format(domain=domain))


class RipeStatSource(_JsonSource):
    def __init__(self, mode: SourceMode = SourceMode.LIVE, folder: Path | None = None, *,
                 client: httpx.Client | None = None, sleep: Callable[[float], None] | None = None) -> None:
        super().__init__("ripestat", mode, folder, client, sleep)

    def network_info(self, ip: str) -> dict[str, Any]:
        return self._fetch(f"network_{ip}.json", RIPESTAT_NETWORK, {"resource": ip, "sourceapp": "au-vigilgraph"})

    def as_overview(self, asn: str) -> dict[str, Any]:
        return self._fetch(f"as_{asn}.json", RIPESTAT_AS, {"resource": asn, "sourceapp": "au-vigilgraph"})


@dataclass(frozen=True)
class RangeEntry:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    provider: str
    kind: str  # "cloud" | "cdn"
    service: str | None = None
    region: str | None = None
    #: The provider's own entry that produced this range, as published.
    record: Any = None


#: Version fields providers put at the top of their range lists.
_SNAPSHOT_FIELDS = ("syncToken", "createDate", "creationTime", "last_updated_timestamp", "changeNumber", "cloud")


@dataclass(frozen=True)
class RangeSnapshot:
    """Which copy of a provider list was used: where from, its SHA-256 and the provider's version fields."""

    source: str
    sha256: str
    version: dict[str, Any]

    def as_evidence(self) -> dict[str, Any]:
        return {"source": self.source, "sha256": self.sha256, **({"version": self.version} if self.version else {})}


def _snapshot(source: str, text: str, data: Any) -> RangeSnapshot:
    version = {k: data[k] for k in _SNAPSHOT_FIELDS if isinstance(data, dict) and k in data}
    return RangeSnapshot(source, hashlib.sha256(text.encode("utf-8")).hexdigest(), version)


class CloudRangeSource(_JsonSource):
    """Loads provider range lists once and answers longest-prefix matches."""

    def __init__(self, mode: SourceMode = SourceMode.LIVE, folder: Path | None = None, *,
                 client: httpx.Client | None = None, sleep: Callable[[float], None] | None = None,
                 providers: Iterable[str] | None = None, azure_file: Path | None = None) -> None:
        super().__init__("cloud", mode, folder, client, sleep)
        self._providers = list(providers) if providers is not None else list(RANGE_LISTS)
        self._azure_file = azure_file
        self._entries: list[RangeEntry] | None = None
        self.loaded: dict[str, RangeSnapshot] = {}  # provider -> list snapshot, for evidence
        self.skipped: list[str] = []

    def _load(self) -> list[RangeEntry]:
        entries: list[RangeEntry] = []
        for provider in self._providers:
            url, kind = RANGE_LISTS[provider]
            try:
                text = self._fetch_text(f"{provider}.json", url)
                data = json.loads(text)
            except (ReplayMissError, RuntimeError, json.JSONDecodeError) as exc:
                self.skipped.append(f"{provider}: {exc}")
                continue
            entries += [RangeEntry(ipaddress.ip_network(p, strict=False), provider, kind, s, r, rec)
                        for p, s, r, rec in _parse_ranges(provider, data)]
            self.loaded[provider] = _snapshot(url, text, data)
        azure = self._azure_file or (self._recorder.folder / "azure.json" if self._recorder.folder else None)
        if azure is not None and azure.is_file():
            text = azure.read_text(encoding="utf-8")
            data = json.loads(text)
            entries += [RangeEntry(ipaddress.ip_network(p, strict=False), "azure", "cloud", s, r, rec)
                        for p, s, r, rec in _parse_ranges("azure", data)]
            self.loaded["azure"] = _snapshot(azure.name, text, data)
        return entries

    def match(self, ip: str) -> RangeEntry | None:
        if self._entries is None:
            self._entries = self._load()
        addr = ipaddress.ip_address(ip)
        hits = [e for e in self._entries if e.network.version == addr.version and addr in e.network]
        return max(hits, key=lambda e: e.network.prefixlen) if hits else None


RangeRow = tuple[str, str | None, str | None, Any]


def _parse_ranges(provider: str, data: Any) -> list[RangeRow]:
    """Normalise each provider's JSON to (prefix, service, region, original record) rows.

    The record is the provider's entry as published, so a reviewer can find it in the
    list snapshot. For list-of-prefix formats it names the list field the prefix came from;
    for Azure it is the service tag without its (very long) prefix list.
    """
    out: list[RangeRow] = []
    if provider == "aws":
        for p in data.get("prefixes", []):
            out.append((p["ip_prefix"], p.get("service"), p.get("region"), p))
        for p in data.get("ipv6_prefixes", []):
            out.append((p["ipv6_prefix"], p.get("service"), p.get("region"), p))
    elif provider == "gcp":
        for p in data.get("prefixes", []):
            prefix = p.get("ipv4Prefix") or p.get("ipv6Prefix")
            if prefix:
                out.append((prefix, p.get("service"), p.get("scope"), p))
    elif provider == "oracle":
        for region in data.get("regions", []):
            for c in region.get("cidrs", []):
                out.append((c["cidr"], ",".join(c.get("tags", [])) or None, region.get("region"),
                            {"region": region.get("region"), "cidr": c}))
    elif provider == "cloudflare":
        result = data.get("result", data)
        for list_name in ("ipv4_cidrs", "ipv6_cidrs"):
            for prefix in result.get(list_name, []):
                out.append((prefix, "CDN", None, {"list": f"result.{list_name}", "value": prefix}))
    elif provider == "fastly":
        for list_name in ("addresses", "ipv6_addresses"):
            for prefix in data.get(list_name, []):
                out.append((prefix, "CDN", None, {"list": list_name, "value": prefix}))
    elif provider == "azure":
        for value in data.get("values", []):
            props = value.get("properties", {})
            tag = {**value, "properties": {k: v for k, v in props.items() if k != "addressPrefixes"}}
            for prefix in props.get("addressPrefixes", []):
                out.append((prefix, props.get("systemService") or value.get("name"), props.get("region") or None,
                            {**tag, "addressPrefix": prefix}))
    return out


# ---------------------------------------------------------------------------
# RDAP parsing
# ---------------------------------------------------------------------------


def _vcard(entity: dict[str, Any], field_name: str) -> str | None:
    card = entity.get("vcardArray")
    if not (isinstance(card, list) and len(card) == 2 and isinstance(card[1], list)):
        return None
    for item in card[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == field_name:
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(v) for v in value if v)
            return str(value).strip() or None
    return None


def _entities(data: dict[str, Any]) -> Iterable[dict[str, Any]]:
    for entity in data.get("entities", []) or []:
        yield entity
        yield from _entities(entity)


def parse_rdap_domain(data: dict[str, Any]) -> dict[str, Any]:
    """RDAP domain response -> RootDomain properties (only the fields present)."""
    props: dict[str, Any] = {}
    attributes: dict[str, Any] = {}
    for entity in _entities(data):
        roles = set(entity.get("roles", []))
        if "registrar" in roles and "registrar" not in props:
            name = _vcard(entity, "fn")
            if name:
                props["registrar"] = name
        if "registrant" in roles and "registrant_org" not in props:
            org = _vcard(entity, "org") or _vcard(entity, "fn")
            if org:
                props["registrant_org"] = org
                attributes["registrant_redacted"] = bool(_REDACTED.search(org))
    for event in data.get("events", []) or []:
        action, date = event.get("eventAction"), event.get("eventDate")
        if action == "registration" and date:
            props["registered_at"] = date
        elif action == "expiration" and date:
            props["expires_at"] = date
    nameservers = sorted({str(ns.get("ldhName", "")).lower().rstrip(".") for ns in data.get("nameservers", []) or []
                          if ns.get("ldhName")})
    if nameservers:
        props["nameservers"] = nameservers
    if data.get("status"):
        attributes["rdap_status"] = sorted(data["status"])
    if attributes:
        props["attributes"] = attributes
    return props


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


@dataclass
class EnrichmentStats:
    domains: int = 0
    ips: int = 0
    asns: int = 0
    cloud_matches: int = 0
    skipped: list[str] = field(default_factory=list)


def _norm_asn(value: str | int) -> str:
    return f"AS{int(str(value).upper().removeprefix('AS'))}"


class RegistryRoutingCollector:
    def __init__(
        self,
        scope: Scope,
        rdap: RdapSource,
        ripestat: RipeStatSource,
        ranges: CloudRangeSource,
        *,
        room: ControlRoom = control_room,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.scope, self.rdap, self.ripestat, self.ranges = scope, rdap, ripestat, ranges
        self.room, self.now = room, now
        self.stats = EnrichmentStats()
        self.progress: Progress = NO_PROGRESS

    def close(self) -> None:
        for source in (self.rdap, self.ripestat, self.ranges):
            source.close()

    def enrich(self, batch: ObservationBatch) -> ObservationBatch:
        """Return ``batch`` plus registration, routing and hosting observations for its domains and IPs."""
        f = ObservationFactory(batch.scan_id, self.now())
        out: list[Observation] = []
        ips = sorted({o.key for o in batch.observations
                      if o.kind == "node" and o.label is NodeLabel.IP_ADDRESS and o.key})
        self.progress.begin("enrichment", total=len(self.scope.manifest.root_domains) + len(ips))
        for domain in self.scope.manifest.root_domains:
            self.room.check()
            self._domain(domain, f, out)
            self.progress.step("enrichment", detail=f"registration of {domain}")
        as_names: dict[str, dict[str, Any]] = {}
        for ip in ips:
            self.room.check()
            self._ip(ip, f, out, as_names)
            self.progress.step("enrichment", detail=f"routing and hosting of {ip}")
        self.progress.end("enrichment")
        self.stats.skipped += self.ranges.skipped
        merged = {o.observation_id: o for o in [*batch.observations, *out]}
        return batch.model_copy(update={"observations": list(merged.values())})

    def _domain(self, domain: str, f: ObservationFactory, out: list[Observation]) -> None:
        try:
            data = self.rdap.domain(domain)
        except (ReplayMissError, RuntimeError, json.JSONDecodeError) as exc:
            self.stats.skipped.append(f"rdap {domain}: {exc}")
            return
        props = parse_rdap_domain(data)
        if not props:
            return
        self.stats.domains += 1
        evidence = {"type": "rdap_record", "payload": data, "source_url": RDAP_URL.format(domain=domain)}
        out.append(f.node(Source.RDAP, NodeLabel.ROOT_DOMAIN, domain, props, evidence, CONF_RDAP))

    def _ip(self, ip: str, f: ObservationFactory, out: list[Observation], as_names: dict[str, dict[str, Any]]) -> None:
        self.stats.ips += 1
        try:
            info = self.ripestat.network_info(ip).get("data", {})
        except (ReplayMissError, RuntimeError, json.JSONDecodeError) as exc:
            # No routing record was obtained: report it and emit nothing for routing.
            # Cloud ranges are an independent source and still apply.
            self.stats.skipped.append(f"ripestat {ip}: {exc}")
        else:
            self._routing(ip, info, f, out, as_names)
        self._hosting(ip, f, out)

    def _routing(self, ip: str, info: dict[str, Any], f: ObservationFactory, out: list[Observation],
                 as_names: dict[str, dict[str, Any]]) -> None:
        asns = [_norm_asn(a) for a in info.get("asns", []) if str(a).strip()]
        prefix = info.get("prefix")
        ip_props: dict[str, Any] = {"version": ipaddress.ip_address(ip).version}
        routing_evidence = {"type": "bgp_record", "payload": {"ip": ip, "network_info": info},
                            "source_url": f"{RIPESTAT_NETWORK}?resource={ip}"}
        if asns:
            ip_props["asn"] = asns[0]  # multi-origin prefixes: first origin as the current attribute
            if len(asns) > 1:
                ip_props["attributes"] = {"origin_asns": asns}
        for asn in asns:
            if asn not in as_names:
                self.stats.asns += 1
                try:
                    as_names[asn] = self.ripestat.as_overview(asn).get("data", {})
                except (ReplayMissError, RuntimeError, json.JSONDecodeError) as exc:
                    # The ASN itself is known from network-info; only its holder name is missing.
                    self.stats.skipped.append(f"ripestat {asn}: {exc}")
                    as_names[asn] = {}
                    out.append(f.node(Source.BGP_ASN, NodeLabel.ASN, asn, {}, routing_evidence, CONF_ROUTING))
                else:
                    overview = as_names[asn]
                    as_props: dict[str, Any] = {"name": overview["holder"]} if overview.get("holder") else {}
                    out.append(f.node(Source.BGP_ASN, NodeLabel.ASN, asn, as_props,
                                      {"type": "bgp_record", "payload": {"asn": asn, "as_overview": overview},
                                       "source_url": f"{RIPESTAT_AS}?resource={asn}"}, CONF_ROUTING))
            out.append(f.edge(Source.BGP_ASN, EdgeType.ANNOUNCED_BY, NodeLabel.IP_ADDRESS, ip, NodeLabel.ASN, asn,
                              {"attributes": {"prefix": prefix}} if prefix else {}, routing_evidence,
                              CONF_ROUTING if len(asns) == 1 else CONF_ROUTING * 0.8))
        out.append(f.node(Source.BGP_ASN, NodeLabel.IP_ADDRESS, ip, ip_props, routing_evidence, CONF_ROUTING))

    def _hosting(self, ip: str, f: ObservationFactory, out: list[Observation]) -> None:
        hit = self.ranges.match(ip)
        if hit is None:
            return
        self.stats.cloud_matches += 1
        snapshot = self.ranges.loaded[hit.provider]
        evidence = {"type": "cloud_prefix",
                    "source_url": snapshot.source if snapshot.source.startswith("https://") else None,
                    "payload": {"ip": ip, "provider": hit.provider, "matched_prefix": str(hit.network),
                                "record": hit.record, "snapshot": snapshot.as_evidence()}}
        if hit.kind == "cdn":
            props = {"cdn_provider": hit.provider}
            out.append(f.node(Source.CLOUD_PREFIX, NodeLabel.IP_ADDRESS, ip, props, evidence, CONF_RANGES))
            vendor = CDN_VENDORS.get(hit.provider)
            if vendor:
                out.append(f.node(Source.CLOUD_PREFIX, NodeLabel.THIRD_PARTY_VENDOR, vendor,
                                  {"name": hit.provider.title(), "category": "cdn"}, evidence, CONF_RANGES))
                out.append(f.edge(Source.CLOUD_PREFIX, EdgeType.PROTECTED_BY, NodeLabel.IP_ADDRESS, ip,
                                  NodeLabel.THIRD_PARTY_VENDOR, vendor, {"protection_type": "cdn"}, evidence,
                                  CONF_RANGES))
        else:
            props = {"cloud_provider": hit.provider}
            if hit.region:
                props["cloud_region"] = hit.region
            if hit.service:
                props["attributes"] = {"cloud_service": hit.service}
            out.append(f.node(Source.CLOUD_PREFIX, NodeLabel.IP_ADDRESS, ip, props, evidence, CONF_RANGES))


def build_enricher(
    scope: Scope, mode: SourceMode = SourceMode.LIVE, folder: Path | None = None, **kwargs: Any
) -> RegistryRoutingCollector:
    """Same time rules as the CT + DNS collector: replay reuses the recorded collection time."""
    if mode is SourceMode.REPLAY or (mode is SourceMode.RECORD and folder and (folder / RECORDING_META).is_file()):
        assert folder is not None
        recorded = read_recording_time(folder)  # share the CT + DNS recording's collection time
        kwargs.setdefault("now", lambda: recorded)
    return RegistryRoutingCollector(
        scope, RdapSource(mode, folder), RipeStatSource(mode, folder), CloudRangeSource(mode, folder), **kwargs
    )
