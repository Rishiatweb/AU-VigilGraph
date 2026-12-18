"""Manifest-gated active verification of discovered hosts (#8, part 3).

Runs after passive discovery, on the same batch: picks the hosts the manifest
authorises for contact, runs the TLS / PQC audit and the HTTP fingerprint on each,
then the API extractor on the pages fetched (#12), and returns the batch with the new
observations added. Hosts that passive DNS saw
not resolving are skipped without contact; hosts listed in ``verification_hosts``
are always considered.

Modes follow the passive collectors: ``live`` contacts hosts, ``record`` contacts
them and saves the raw outcomes under ``<folder>/tls``, ``<folder>/http`` and ``<folder>/api``,
``replay`` reads those files and contacts nothing (no DNS, no sockets, no OpenSSL).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from app.layer1_osint.progress import NO_PROGRESS, Progress
from app.layer0_governance.control_room import ControlRoom, control_room
from app.layer0_governance.http_guard import AddressPolicy, GuardEvent, HostRateLimiter, HttpGuard, Resolver, \
    system_resolver
from app.layer0_governance.manifest import Scope
from app.schemas import NodeLabel, Observation, ObservationBatch, utcnow

from .api_extractor import ApiExtractor, ApiObservationBuilder, ApiStats
from .base import RECORDING_META, ObservationFactory, ReplayMissError, SourceMode, read_recording_time
from .http_fingerprint import HttpFingerprinter, HttpObservationBuilder, HttpStats
from .passive_ct_dns import parse_certificate
from .tls_pqc_auditor import OpenSslProbe, TlsAuditor, TlsStats, tls_observations

DEFAULT_MAX_HOSTS = 100


@dataclass
class VerificationStats:
    hosts_selected: int = 0
    tls: TlsStats = field(default_factory=TlsStats)
    http: HttpStats = field(default_factory=HttpStats)
    api: ApiStats = field(default_factory=ApiStats)
    skipped: list[str] = field(default_factory=list)



def select_verification_hosts(scope: Scope, batch: ObservationBatch, max_hosts: int) -> tuple[list[str], list[str]]:
    """The hosts active checks contact, and why others are left out. Shared with the dry run, so a
    preview lists exactly the hosts a scan would contact."""
    answers: dict[str, set[bool]] = {}
    for o in batch.observations:
        if o.kind == "node" and o.label in (NodeLabel.ROOT_DOMAIN, NodeLabel.SUBDOMAIN) and o.key:
            answers.setdefault(o.key, set())
            if isinstance(o.properties.get("resolves"), bool):
                answers[o.key].add(o.properties["resolves"])
    # Seen resolving by any observation: contact. Seen only failing: skip. No DNS answer
    # at all (CT-only names, twin data, root domains): contact, and let the TLS and HTTP
    # steps report an unresolvable name without touching anything.
    unresolved = {h for h, seen in answers.items() if seen == {False}}
    hosts = (set(answers) - unresolved) | set(scope.manifest.verification_hosts)
    allowed = sorted(h for h in hosts if not h.startswith("*.") and scope.allows_verification(h))
    skipped = [f"{h}: does not resolve (passive DNS); not contacted"
               for h in sorted(unresolved) if scope.allows_verification(h)]
    if len(allowed) > max_hosts:
        skipped.append(f"{len(allowed) - max_hosts} hosts over the limit of {max_hosts}")
        allowed = allowed[:max_hosts]
    return allowed, skipped

class ActiveVerifier:
    def __init__(self, scope: Scope, tls: TlsAuditor, http: HttpFingerprinter, *,
                 api: ApiExtractor | None = None, guard: HttpGuard | None = None,
                 now: Callable[[], datetime] = utcnow, max_hosts: int = DEFAULT_MAX_HOSTS) -> None:
        self.scope, self.tls, self.http, self.api, self.guard = scope, tls, http, api, guard
        self.now, self.max_hosts = now, max_hosts
        self.progress: Progress = NO_PROGRESS
        self.stats = VerificationStats(tls=tls.stats, http=http.stats, api=api.stats if api else ApiStats())

    async def aclose(self) -> None:
        if self.guard is not None:
            await self.guard.aclose()

    async def __aenter__(self) -> ActiveVerifier:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def host_label(self, host: str) -> NodeLabel:
        return NodeLabel.ROOT_DOMAIN if host in self.scope.manifest.root_domains else NodeLabel.SUBDOMAIN

    def select_hosts(self, batch: ObservationBatch) -> list[str]:
        allowed, skipped = select_verification_hosts(self.scope, batch, self.max_hosts)
        self.stats.skipped += skipped
        self.stats.hosts_selected = len(allowed)
        return allowed

    async def verify(self, batch: ObservationBatch) -> ObservationBatch:
        f = ObservationFactory(batch.scan_id, self.now())
        tls_records: dict[str, dict[str, Any]] = {}
        http_records: list[dict[str, Any]] = []
        hosts = self.select_hosts(batch)
        self.progress.begin("active_checks", total=len(hosts))
        for host in hosts:
            self.progress.step("active_checks", detail=host, count=0)
            try:
                if (record := await self.tls.audit(host)) is not None:
                    tls_records[host] = record
            except ReplayMissError as exc:
                self.stats.skipped.append(f"tls {host}: {exc}")
            try:
                if (record := await self.http.fingerprint(host)) is not None:
                    http_records.append(record)
            except ReplayMissError as exc:
                self.stats.skipped.append(f"http {host}: {exc}")
            self.progress.step("active_checks", detail=host)
        self.progress.end("active_checks")

        out: list[Observation] = tls_observations(f, tls_records, self.host_label, parse_certificate)
        builder = HttpObservationBuilder(f, self.scope, self.host_label)
        for record in http_records:
            observations, techs, vendors = builder.build(record)
            out += observations
            self.http.stats.technologies += techs
            self.http.stats.vendors += vendors
        if self.api is not None:
            collection = await self.api.collect(http_records)
            out += ApiObservationBuilder(f, self.scope, self.host_label).build(collection, self.api.stats)
        merged = {o.observation_id: o for o in [*batch.observations, *out]}
        return batch.model_copy(update={"observations": list(merged.values())})


def build_verifier(
    scope: Scope,
    mode: SourceMode = SourceMode.LIVE,
    folder: Path | None = None,
    *,
    room: ControlRoom = control_room,
    on_event: Callable[[GuardEvent], None] | None = None,
    openssl: str | None = None,
    resolver: Resolver = system_resolver,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    now: Callable[[], datetime] | None = None,
) -> ActiveVerifier:
    """Wire the TLS auditor and HTTP fingerprinter to one shared rate limiter and address policy.

    Replay (and record into a folder that already has a recording time) reuses the
    recording's collection time, like the passive collectors.
    """
    if now is None:
        if mode is SourceMode.REPLAY or (mode is SourceMode.RECORD and folder and (folder / RECORDING_META).is_file()):
            assert folder is not None
            recorded = read_recording_time(folder)
            now = lambda: recorded  # noqa: E731
        else:
            now = utcnow
    limiter = HostRateLimiter(scope.manifest.max_requests_per_host_per_minute)
    policy = AddressPolicy(scope, resolver)
    guard = None
    if mode is not SourceMode.REPLAY:
        guard = HttpGuard(scope, room, rate_limiter=limiter, on_event=on_event, address_policy=policy,
                          verify_tls=False)
    tls = TlsAuditor(scope, room, limiter, policy, mode, folder, probe=OpenSslProbe(openssl), on_event=on_event)
    http = HttpFingerprinter(scope, guard, mode, folder)
    api = ApiExtractor(scope, guard, mode, folder)
    return ActiveVerifier(scope, tls, http, api=api, guard=guard, now=now, max_hosts=max_hosts)
