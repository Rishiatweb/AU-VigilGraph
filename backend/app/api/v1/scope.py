"""Scope routes: upload a signed manifest, or authorise seed domains and start a passive scan.

    POST /api/v1/scope/manifest   a manifest signed elsewhere (offline signing ceremony)
    POST /api/v1/scope/seed/plan  dry run: what a seed scan would query and contact; sends nothing
    POST /api/v1/scope/seed       seed domains + an explicit attestation -> a short-lived scope signed with
                                  the operator key, recorded in the audit log, then a passive scan

Seed scans follow the roadmap's guardrails: only domains someone has attested they are authorised to
assess, passive collection first, active (TLS/HTTP) checks only when asked for and then rate-limited
by the manifest, and every step audited. The Control Room halt applies as to any scan.
"""

from __future__ import annotations

import ipaddress
import threading
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError

from app.api.v1.scans import room_of
from app.layer0_governance.access import Principal, require_operator
from app.layer0_governance.control_room import HaltedError
from app.layer0_governance.manifest import (
    ManifestError,
    Scope,
    manifest_sha256,
    sign_manifest,
    verify_manifest,
)
from app.layer1_osint.base import SourceMode, is_public_suffix, safe_text
from app.layer1_osint.progress import ProgressRegistry
from app.layer1_osint.scan_plan import ScanPlan, plan_seed_scan
from app.layer1_osint.worker import run_passive_scan
from app.schemas import (
    ManifestUploadResponse,
    ScanMode,
    ScanRecord,
    ScanStatus,
    ScopeManifest,
    SeedScanRequest,
    SeedScanResponse,
    SignedManifest,
    utcnow,
)

router = APIRouter(prefix="/scope", tags=["scope"])

SEED_SCOPE_HOURS = 24
DEMO_RECORDING = ("recordings", "passive-finbank-demo")


@router.post("/manifest", response_model=ManifestUploadResponse)
def upload_manifest(
    signed: SignedManifest, request: Request, principal: Principal = Depends(require_operator)
) -> ManifestUploadResponse:
    settings, store = request.app.state.settings, request.app.state.store
    try:
        manifest = verify_manifest(signed, settings.trusted_keys)
    except ManifestError as exc:
        store.audit(principal.audit_actor, "manifest.rejected", signed.manifest.manifest_id, {"reason": str(exc)})
        raise HTTPException(status_code=422, detail=f"manifest rejected: {exc}") from exc
    sha = manifest_sha256(signed)
    store.save_manifest(signed, sha)
    store.audit(principal.audit_actor, "manifest.accepted", manifest.manifest_id, {"sha256": sha})
    return ManifestUploadResponse(
        manifest_id=manifest.manifest_id, verified=True, organisation=manifest.organisation,
        expires_at=manifest.expires_at,
    )


def _check_seeds(seeds: list[str]) -> None:
    for seed in seeds:
        try:
            ipaddress.ip_address(seed)
        except ValueError:
            pass
        else:
            raise HTTPException(status_code=422, detail=f"{seed} is an IP address; seed scans take domain names")
        if "." not in seed or len(seed) > 253:
            raise HTTPException(status_code=422, detail=f"{seed} is not a domain name")
        if is_public_suffix(seed):
            raise HTTPException(status_code=422, detail=f"{seed} is a public suffix; seed a domain below it")


def progress_registry(state: Any) -> ProgressRegistry:
    """Progress of the scans this API process runs (created on first use)."""
    if getattr(state, "progress", None) is None:
        state.progress = ProgressRegistry()
    return state.progress


def _background(state: Any) -> Callable[[Callable[[], None]], None]:
    """How work leaves the request: a daemon thread, or ``app.state.run_background`` (tests run it inline)."""
    custom = getattr(state, "run_background", None)
    if custom is not None:
        return custom
    return lambda job: threading.Thread(target=job, daemon=True, name="seed-scan").start()


def _seed_manifest(body: SeedScanRequest) -> ScopeManifest:
    now = utcnow()
    try:
        manifest = ScopeManifest(
            manifest_id=f"seed-{uuid.uuid4()}", organisation=body.organisation.strip(), root_domains=body.seeds,
            verification_domains=body.seeds if body.verify else [], authorised_by=body.authorised_by.strip(),
            authorisation_reference=(body.authorisation_reference or "").strip() or None,
            issued_at=now, expires_at=now + timedelta(hours=SEED_SCOPE_HOURS),
        )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()[0]["msg"]) from exc
    _check_seeds(manifest.root_domains)
    return manifest


def _recording(settings: Any):
    return settings.passive_replay_dir or settings.twin_dir.joinpath(*DEMO_RECORDING)


@router.post("/seed/plan", response_model=ScanPlan)
def seed_plan(body: SeedScanRequest, request: Request) -> ScanPlan:
    """Dry run: what a seed scan with these settings would query and contact, with upper bounds.
    Sends nothing, signs nothing and records nothing; the attestation is not needed to preview."""
    settings = request.app.state.settings
    manifest = _seed_manifest(body)
    return plan_seed_scan(Scope(manifest), source=body.source, verify=body.verify,
                          recording=_recording(settings) if body.source == "recorded" else None,
                          max_hosts=settings.verify_max_hosts)


@router.post("/seed", response_model=SeedScanResponse, status_code=202)
def seed_scan(
    body: SeedScanRequest, request: Request, principal: Principal = Depends(require_operator)
) -> SeedScanResponse:
    """Authorise seed domains and start a passive scan of them. Returns at once; follow the scan in the
    scan list (status running, then completed, failed with its reason, or halted) and its progress at
    GET /api/v1/scans/{scan_id}/progress."""
    state = request.app.state
    settings, store, room = state.settings, state.store, room_of(state)
    if not body.attest:
        raise HTTPException(status_code=422, detail="confirm that the organisation has authorised these domains")
    key_file = settings.operator_signing_key_file
    if key_file is None or not key_file.is_file():
        raise HTTPException(status_code=503, detail="seed scans are disabled: no operator signing key is configured")
    room.refresh()
    if room.halted:
        raise HTTPException(status_code=409, detail=f"Control Room halt active: {room.state().reason}")

    manifest = _seed_manifest(body)
    now = manifest.issued_at
    signed = sign_manifest(manifest, key_file.read_text(encoding="utf-8").strip())
    try:
        verify_manifest(signed, settings.trusted_keys)  # the operator key must itself be trusted
    except ManifestError as exc:
        raise HTTPException(status_code=503, detail=f"operator signing key is not usable: {exc}") from exc
    store.save_manifest(signed, manifest_sha256(signed))
    # The actor stays the attested authoriser, which is the claim that matters for scope.
    # api_principal records who actually drove the API, so the two are not conflated.
    store.audit(manifest.authorised_by, "scope.seed_authorised", manifest.manifest_id, {
        "api_principal": principal.audit_actor,
        "organisation": manifest.organisation, "seeds": manifest.root_domains, "verify": body.verify,
        "source": body.source, "reference": manifest.authorisation_reference, "expires_at": manifest.expires_at,
        "attestation": f"{manifest.authorised_by} confirmed that {manifest.organisation} authorised assessment "
                       f"of {', '.join(manifest.root_domains)}",
    })

    if body.source == "recorded":
        folder, source_mode = _recording(settings), SourceMode.REPLAY
    else:
        folder, source_mode = None, SourceMode.LIVE
    mode = ScanMode.PASSIVE_AND_VERIFY if body.verify else ScanMode.PASSIVE
    scan_id = f"scan-seed-{uuid.uuid4()}"
    running = ScanRecord(scan_id=scan_id, manifest_id=manifest.manifest_id, mode=mode, status=ScanStatus.RUNNING,
                         started_at=now)
    store.upsert_scan(running)  # visible in the scan list while it collects
    progress = progress_registry(state).start(scan_id, verify=body.verify)

    def job() -> None:
        try:
            run_passive_scan(Scope(manifest), state.graph, store, scan_id=scan_id, source_mode=source_mode,
                             folder=folder, verify=body.verify, room=room, openssl=settings.openssl_bin,
                             max_verify_hosts=settings.verify_max_hosts, progress=progress)
            progress.finish("completed")
        except HaltedError:
            progress.finish("halted")  # recorded as halted by the worker
        except Exception as exc:  # the request has returned: record the reason on the scan
            progress.finish("failed")
            reason = safe_text(f"{type(exc).__name__}: {exc}")[:500]
            store.upsert_scan(running.model_copy(update={"status": ScanStatus.FAILED, "finished_at": utcnow(),
                                                          "error": reason}))
            store.audit("worker", "scan.failed", scan_id, {"reason": reason})

    _background(state)(job)
    return SeedScanResponse(scan_id=scan_id, manifest_id=manifest.manifest_id, seeds=manifest.root_domains,
                            source=body.source, verify=body.verify, expires_at=manifest.expires_at)
