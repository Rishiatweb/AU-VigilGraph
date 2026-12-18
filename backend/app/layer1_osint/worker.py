"""Scan worker: loads observation batches into the evidence store and the graph.

    python -m app.layer1_osint.worker seed demo_twin/snapshot_t1_baseline.json
    python -m app.layer1_osint.worker scan                      # passive CT + DNS, live
    python -m app.layer1_osint.worker scan --record DIR         # live, and save raw answers
    python -m app.layer1_osint.worker scan --replay DIR         # offline, from saved answers
    python -m app.layer1_osint.worker scan --verify [...]       # plus TLS/PQC + HTTP checks on authorised hosts
    python -m app.layer1_osint.worker reset

Every scan first verifies the signed manifest (default: <twin dir>/signed_manifest.json).
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

import anyio

from app.config import Settings, get_settings
from app.layer0_governance.control_room import ControlRoom, HaltedError, control_room
from app.layer0_governance.http_guard import GuardEvent
from app.layer0_governance.manifest import ManifestError, Scope, manifest_sha256, verify_manifest
from app.layer1_osint.progress import NO_PROGRESS, Progress
from app.layer1_osint.passive_ct_dns import CollectorStats, SourceMode, build_collector
from app.layer1_osint.active_verify import VerificationStats, build_verifier
from app.layer1_osint.whois_asn import EnrichmentStats, build_enricher
from app.layer2_graph.evidence_store import EvidenceStore
from app.layer2_graph.neo4j_client import GraphClient
from app.schemas import ObservationBatch, ScanMode, ScanRecord, ScanStatus, SignedManifest, utcnow


@dataclass
class PassiveScanStats:
    ct_dns: CollectorStats
    enrichment: EnrichmentStats
    verification: VerificationStats | None = None


@dataclass
class LoadResult:
    scan_id: str
    observations: int
    new_evidence: int
    new_observations: int
    graph: dict[str, int]


def read_snapshot(path: Path) -> ObservationBatch:
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError(f"{path} is empty; the twin snapshot has not been written yet")
    return ObservationBatch.model_validate_json(text)


def register_manifest(path: Path, store: EvidenceStore, trusted_keys: list[str]) -> str:
    """Verify a signed manifest file against the trusted keys, store it, and return its ID.

    Raises ManifestError when the manifest is untrusted, tampered with or expired.
    """
    signed = SignedManifest.model_validate_json(path.read_text(encoding="utf-8"))
    manifest = verify_manifest(signed, trusted_keys)
    store.save_manifest(signed, manifest_sha256(signed))
    store.audit("worker", "manifest.accepted", manifest.manifest_id, {"source": path.name})
    return manifest.manifest_id


def load_batch(
    batch: ObservationBatch,
    graph: GraphClient,
    store: EvidenceStore,
    *,
    manifest_id: str,
    mode: ScanMode = ScanMode.TWIN,
    room: ControlRoom = control_room,
) -> LoadResult:
    """Store evidence and observations, then merge them into the graph. Idempotent per batch.

    ``manifest_id`` must name a manifest already verified and stored (see ``register_manifest``).
    """
    room.check()
    scan = ScanRecord(
        scan_id=batch.scan_id, manifest_id=manifest_id, mode=mode, status=ScanStatus.RUNNING,
        started_at=utcnow(),
    )
    with room.track_scan(batch.scan_id) as ticket:
        store.upsert_scan(scan, batch=batch)
        try:
            new_evidence, new_obs = store.put_observations(batch.observations)
            ticket.check()  # an interrupted scan stays interrupted, even after a quick resume
            graph.ingest(batch)
            ticket.check()  # a halt during ingestion: never record the scan as completed
        except HaltedError as exc:
            record_halted(store, scan, exc, batch=batch)
            raise
        except Exception as exc:
            failed = scan.model_copy(update={"status": ScanStatus.FAILED, "finished_at": utcnow(), "error": str(exc)})
            store.upsert_scan(failed, batch=batch)
            raise
        done = scan.model_copy(update={"status": ScanStatus.COMPLETED, "finished_at": utcnow(),
                                       "observation_count": len(batch.observations)})
        store.upsert_scan(done, batch=batch)
    store.audit("worker", "scan.loaded", batch.scan_id,
                {"snapshot_id": batch.snapshot_id, "observations": len(batch.observations)})
    return LoadResult(batch.scan_id, len(batch.observations), new_evidence, new_obs, graph.counts())


def run_passive_scan(
    scope: Scope,
    graph: GraphClient,
    store: EvidenceStore,
    *,
    scan_id: str | None = None,
    source_mode: SourceMode = SourceMode.LIVE,
    folder: Path | None = None,
    verify: bool = False,
    room: ControlRoom = control_room,
    openssl: str | None = None,
    max_verify_hosts: int = 100,
    progress: Progress | None = None,
) -> tuple[LoadResult, PassiveScanStats]:
    """Passive scan under a verified scope: CT + DNS discovery, then RDAP, routing and
    cloud-range enrichment of what was found. With ``verify``, the manifest-authorised
    hosts then get the TLS / PQC audit and HTTP fingerprint. Loaded as one batch; every
    contact (allowed, throttled or refused) goes to the audit log."""
    scan_id = scan_id or f"scan-passive-{uuid.uuid4()}"
    mode = ScanMode.PASSIVE_AND_VERIFY if verify else ScanMode.PASSIVE
    started = ScanRecord(scan_id=scan_id, manifest_id=scope.manifest.manifest_id, mode=mode,
                         status=ScanStatus.RUNNING, started_at=utcnow())
    progress = progress or NO_PROGRESS
    collector = enricher = None
    try:
        with room.track_scan(scan_id) as ticket:
            collector = build_collector(scope, source_mode, folder, room=room)
            collector.progress = progress
            batch = collector.collect(scan_id)
            ticket.check()
            enricher = build_enricher(scope, source_mode, folder, room=room)
            enricher.progress = progress
            batch = enricher.enrich(batch)
            ticket.check()
            verification = None
            if verify:
                verifier = build_verifier(scope, source_mode, folder, room=room, on_event=_audit_contact(store),
                                          openssl=openssl, max_hosts=max_verify_hosts)
                verifier.progress = progress

                async def run() -> ObservationBatch:
                    async with verifier:
                        # A halt cancels verification in flight, not only before the next request.
                        return await room.run_revocable(verifier.verify(batch), kind="scan")

                batch = anyio.run(run)
                verification = verifier.stats
                ticket.check()
            progress.begin("storing", total=len(batch.observations))
            result = load_batch(batch, graph, store, manifest_id=scope.manifest.manifest_id, mode=mode, room=room)
            progress.step("storing", count=len(batch.observations))
            progress.end("storing")
    except HaltedError as exc:
        if store.scan_status(scan_id) != ScanStatus.HALTED:  # load_batch records its own halts
            record_halted(store, started, exc)
        raise
    finally:
        # Close the public-source connections whether the scan finished, failed or was halted.
        for source in (collector, enricher):
            if source is not None:
                source.close()
    return result, PassiveScanStats(collector.stats, enricher.stats, verification)


def record_halted(store: EvidenceStore, scan: ScanRecord, exc: HaltedError, *,
                  batch: ObservationBatch | None = None) -> None:
    """Mark a scan stopped by the Control Room (not failed) and audit the cancellation."""
    halted = scan.model_copy(update={"status": ScanStatus.HALTED, "finished_at": utcnow(), "error": str(exc)})
    store.upsert_scan(halted, batch=batch)
    store.audit("worker", "scan.halted", scan.scan_id, {"mode": str(scan.mode), "reason": str(exc)})


def _audit_contact(store: EvidenceStore) -> Callable[[GuardEvent], None]:
    def record(event: GuardEvent) -> None:
        store.audit("verifier", f"contact.{event.action}", event.url, {"method": event.method, "reason": event.reason})
    return record


def clients(settings: Settings) -> tuple[GraphClient, EvidenceStore]:
    graph = GraphClient(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)
    graph.apply_constraints(settings.constraints_file)
    store = EvidenceStore(settings.database_url)
    store.ensure_schema()
    return graph, store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AU-VigilGraph scan worker")
    sub = parser.add_subparsers(dest="command", required=True)
    seed = sub.add_parser("seed", help="load a twin snapshot (ObservationBatch JSON)")
    seed.add_argument("snapshot", type=Path)
    seed.add_argument("--manifest", type=Path, default=None,
                      help="signed manifest to verify and use (default: <twin dir>/signed_manifest.json)")
    scan = sub.add_parser("scan", help="passive CT + DNS discovery under the signed manifest")
    scan.add_argument("--manifest", type=Path, default=None)
    scan.add_argument("--scan-id", default=None, help="reuse an ID to make a replay idempotent")
    group = scan.add_mutually_exclusive_group()
    group.add_argument("--record", type=Path, metavar="DIR", help="save raw crt.sh and DNS answers to DIR")
    group.add_argument("--replay", type=Path, metavar="DIR", help="read answers from DIR; no network")
    scan.add_argument("--verify", action="store_true",
                      help="also run the TLS/PQC audit and HTTP fingerprint on hosts the manifest authorises")
    sub.add_parser("reset", help="wipe the graph and the evidence store")
    args = parser.parse_args(argv)

    settings = get_settings()
    graph, store = clients(settings)
    # Obey the halt shared through PostgreSQL: one issued before or during this run stops it.
    control_room.attach(store)
    try:
        return _run_command(args, settings, graph, store)
    except HaltedError as exc:
        print(f"halted: {exc}", file=sys.stderr)
        return 3
    finally:
        control_room.detach()
        graph.close()


def _run_command(args: argparse.Namespace, settings: Settings, graph: GraphClient, store: EvidenceStore) -> int:
    if args.command == "reset":
        graph.wipe()
        store.wipe(keep_audit=True)  # the audit log, and any halt in it, survives a reset
        print("graph and evidence store wiped; audit log kept")
        return 0
    if args.command == "scan":
        try:
            manifest_id = register_manifest(
                args.manifest or settings.twin_dir / "signed_manifest.json", store, settings.trusted_keys
            )
        except (ValueError, ManifestError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        signed = store.get_manifest(manifest_id)
        assert signed is not None
        source_mode, folder = (
            (SourceMode.REPLAY, args.replay) if args.replay
            else (SourceMode.RECORD, args.record) if args.record
            else (SourceMode.LIVE, None)
        )
        result, stats = run_passive_scan(Scope(signed.manifest), graph, store, scan_id=args.scan_id,
                                         source_mode=source_mode, folder=folder, verify=args.verify,
                                         openssl=settings.openssl_bin, max_verify_hosts=settings.verify_max_hosts)
        print(json.dumps({**result.__dict__, **asdict(stats)}, indent=2))
        return 0
    try:
        batch = read_snapshot(args.snapshot)
        manifest_id = register_manifest(
            args.manifest or settings.twin_dir / "signed_manifest.json", store, settings.trusted_keys
        )
    except (ValueError, ManifestError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    result = load_batch(batch, graph, store, manifest_id=manifest_id)
    print(json.dumps(result.__dict__, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
