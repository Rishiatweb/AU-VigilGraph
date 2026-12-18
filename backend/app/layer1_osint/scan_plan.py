"""Dry run of a seed scan: what would be queried and contacted, with upper bounds, sending nothing.

The per-host and per-scan limits are read from the collectors' own constants, so the plan cannot
drift from what a scan really does. For the recorded source the hosts that active checks would
reach are listed by replaying the recording offline. For live sources they are only known after
passive discovery, so the plan gives the limits instead and says so.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field

from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.manifest import Scope
from app.layer1_osint import api_extractor as api
from app.layer1_osint.active_verify import DEFAULT_MAX_HOSTS
from app.layer1_osint.base import ReplayMissError, SourceMode
from app.layer1_osint.passive_ct_dns import build_collector
from app.schemas.common import Contract

CERTIFICATES_PER_SEED = 100  # PassiveCtDnsCollector(max_certificates=100)
TLS_CONNECTIONS_PER_HOST = 3  # tls_pqc_auditor: verified handshake, unverified retry, ML-KEM probe
HTTP_REQUESTS_PER_HOST = 3    # http_fingerprint: GET https://host/, http:// retry on connection failure, favicon


class PlanStep(Contract):
    source: str
    contacts: str
    requests: str


class ScanPlan(Contract):
    seeds: list[str]
    organisation: str
    source: str
    verify: bool
    passive: list[PlanStep]
    active: list[PlanStep] = Field(default_factory=list)
    active_hosts: list[str] | None = Field(default=None, description="Hosts active checks would contact (recorded source).")
    active_hosts_known: bool = False
    max_requests_per_host: int | None = None
    max_active_requests: int | None = None
    rate_limit_per_host_per_minute: int
    min_minutes_per_host: float | None = None
    notes: list[str] = Field(default_factory=list)


def plan_seed_scan(scope: Scope, *, source: str, verify: bool, recording: Path | None,
                   max_hosts: int = DEFAULT_MAX_HOSTS) -> ScanPlan:
    seeds = scope.manifest.root_domains
    rate = scope.manifest.max_requests_per_host_per_minute
    passive = [
        PlanStep(source="crt.sh (certificate-transparency index)", contacts="crt.sh only",
                 requests=f"1 search per seed ({len(seeds)}), up to 3 attempts each, then up to "
                          f"{CERTIFICATES_PER_SEED} certificate downloads per seed"),
        PlanStep(source="DNS", contacts="your resolver (which asks the domain's own DNS servers, as any lookup does)",
                 requests="NS, MX and TXT per seed; A, AAAA and CNAME per discovered name"),
        PlanStep(source="RDAP, RIPEstat and cloud range lists", contacts="public registries",
                 requests="1 registration lookup per seed, routing and hosting lookups per discovered IP address"),
    ]
    notes = ["Passive collection never connects to the domain's web servers."]
    if source == "recorded":
        notes = ["Recorded source: everything is replayed from saved answers; nothing is sent anywhere."]
    plan = ScanPlan(seeds=seeds, organisation=scope.manifest.organisation, source=source, verify=verify,
                    passive=passive, rate_limit_per_host_per_minute=rate, notes=notes)
    if not verify:
        plan.notes.append("Active checks are off: no request goes to the domain's hosts.")
        return plan

    per_host = (TLS_CONNECTIONS_PER_HOST + HTTP_REQUESTS_PER_HOST + api.MAX_BUNDLES_PER_PAGE + len(api.SPEC_PATHS)
                + api.MAX_WSDL_PER_HOST)
    plan.active = [
        PlanStep(source="TLS", contacts="each authorised host, port 443",
                 requests=f"up to {TLS_CONNECTIONS_PER_HOST} handshakes, no application data"),
        PlanStep(source="Web page", contacts="each authorised host",
                 requests=f"up to {HTTP_REQUESTS_PER_HOST} GET requests: home page (https, http only if https fails), favicon"),
        PlanStep(source="Scripts and API documents", contacts="each authorised host",
                 requests=f"up to {api.MAX_BUNDLES_PER_PAGE} linked scripts per page ({api.MAX_BUNDLES} per scan), "
                          f"{len(api.SPEC_PATHS)} API-document paths per origin ({', '.join(api.SPEC_PATHS)}), "
                          f"up to {api.MAX_WSDL_PER_HOST} WSDL files per host ({api.MAX_WSDL} per scan)"),
    ]
    plan.max_requests_per_host = per_host
    plan.min_minutes_per_host = round(per_host / rate, 1)
    plan.notes.append(f"GET and HEAD only. Redirects to other domains are recorded, not followed. "
                      f"At most {rate} requests per host per minute, one host at a time, up to {max_hosts} hosts.")

    if source == "recorded" and recording is not None:
        try:
            batch = build_collector(scope, SourceMode.REPLAY, recording, room=ControlRoom()).collect("dry-run")
        except ReplayMissError as exc:
            plan.notes.append(f"The recording does not cover these seeds ({exc}); a scan would fail.")
            return plan
        hosts = sorted({o.key for o in batch.observations if o.kind == "node" and o.key
                        and str(o.label) in ("RootDomain", "Subdomain") and scope.allows_verification(o.key)})
        plan.active_hosts, plan.active_hosts_known = hosts[:max_hosts], True
        plan.max_active_requests = min(len(plan.active_hosts) * (TLS_CONNECTIONS_PER_HOST + HTTP_REQUESTS_PER_HOST)
                                       + min(api.MAX_BUNDLES, len(plan.active_hosts) * api.MAX_BUNDLES_PER_PAGE)
                                       + min(api.MAX_SPEC_ORIGINS, len(plan.active_hosts)) * len(api.SPEC_PATHS)
                                       + min(api.MAX_WSDL, len(plan.active_hosts) * api.MAX_WSDL_PER_HOST),
                                       len(plan.active_hosts) * per_host)
    else:
        plan.max_active_requests = (max_hosts * (TLS_CONNECTIONS_PER_HOST + HTTP_REQUESTS_PER_HOST) + api.MAX_BUNDLES
                                    + api.MAX_SPEC_ORIGINS * len(api.SPEC_PATHS) + api.MAX_WSDL)
        plan.notes.append("Live source: the hosts are only known after passive discovery, so the totals are "
                          "upper bounds for the maximum of "
                          f"{max_hosts} hosts.")
    return plan
