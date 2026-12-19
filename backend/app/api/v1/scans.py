"""POST /api/v1/scans/trigger — start a scan (modes: twin, passive, passive_and_verify).
GET /api/v1/scans/schedule — the scheduled scan's state (#18)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.layer0_governance.access import require_operator
from app.layer0_governance.control_room import ControlRoom, HaltedError, control_room
from app.layer0_governance.http_guard import ManifestExpiredError
from app.layer0_governance.manifest import ManifestError, Scope, verify_manifest
from app.layer1_osint.passive_ct_dns import ReplayMissError, SourceMode
from app.layer1_osint.scheduler import ScanScheduler, ScheduleState
from app.layer1_osint.worker import load_batch, read_snapshot, register_manifest, run_passive_scan
from app.schemas import ScanMode, ScanRecord, ScanStatus, ScanTriggerRequest

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanRequestError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


def room_of(state: Any) -> ControlRoom:
    return getattr(state, "room", None) or control_room


def execute_scan(state: Any, body: ScanTriggerRequest) -> ScanRecord:
    """Run one scan under the stored manifest; shared by the trigger route and the scheduler.
    A Control Room halt raises ``HaltedError``; request problems raise ``ScanRequestError``."""
    room = room_of(state)
    signed = state.store.get_manifest(body.manifest_id)
    if signed is None:
        raise ScanRequestError(404, "unknown manifest_id; upload it first")
    try:
        manifest = verify_manifest(signed, state.settings.trusted_keys)  # re-check: keys rotate, manifests expire
    except ManifestError as exc:
        raise ScanRequestError(422, f"manifest no longer valid: {exc}") from exc
    if body.mode in (ScanMode.PASSIVE, ScanMode.PASSIVE_AND_VERIFY):
        settings = state.settings
        replay = settings.passive_replay_dir
        verify = body.mode is ScanMode.PASSIVE_AND_VERIFY
        if verify and not (manifest.verification_domains or manifest.verification_hosts
                           or manifest.verification_cidrs):
            raise ScanRequestError(422, "the manifest authorises no host for verification")
        try:
            result, _stats = run_passive_scan(
                Scope(manifest), state.graph, state.store,
                source_mode=SourceMode.REPLAY if replay else SourceMode.LIVE, folder=replay, verify=verify,
                room=room, openssl=settings.openssl_bin, max_verify_hosts=settings.verify_max_hosts,
            )
        except ManifestExpiredError as exc:
            raise ScanRequestError(422, f"manifest expired during the scan: {exc}") from exc
        except (ReplayMissError, RuntimeError) as exc:
            if isinstance(exc, HaltedError):
                raise
            raise ScanRequestError(502, f"passive source failed: {exc}") from exc
        return ScanRecord(scan_id=result.scan_id, manifest_id=body.manifest_id, mode=body.mode,
                          status=ScanStatus.COMPLETED, observation_count=result.observations)

    twin_dir = state.settings.twin_dir.resolve()
    path = (twin_dir / body.twin_snapshot).resolve()
    if path.parent != twin_dir or path.suffix != ".json" or not path.is_file():
        raise ScanRequestError(400, "twin_snapshot must be a .json file in the twin folder")
    try:
        batch = read_snapshot(path)
        result = load_batch(batch, state.graph, state.store, manifest_id=body.manifest_id, room=room)
    except ValueError as exc:
        raise ScanRequestError(422, str(exc)) from exc
    return ScanRecord(
        scan_id=result.scan_id, manifest_id=body.manifest_id, mode=ScanMode.TWIN, status=ScanStatus.COMPLETED,
        observation_count=result.observations,
    )


@router.post("/trigger", response_model=ScanRecord, dependencies=[Depends(require_operator)])
def trigger_scan(body: ScanTriggerRequest, request: Request) -> ScanRecord:
    try:
        return execute_scan(request.app.state, body)
    except HaltedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ScanRequestError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/schedule", response_model=ScheduleState)
def get_schedule(request: Request) -> ScheduleState:
    scheduler = getattr(request.app.state, "scheduler", None)
    return scheduler.state() if scheduler is not None else ScheduleState(enabled=False)


def build_scheduler(state: Any) -> ScanScheduler | None:
    """The configured scheduled scan, or None when ``scan_schedule_minutes`` is 0."""
    settings = state.settings
    if not settings.scan_schedule_minutes:
        return None
    manifest_id = settings.scan_schedule_manifest_id or register_manifest(
        settings.twin_dir / "signed_manifest.json", state.store, settings.trusted_keys)
    mode = ScanMode(settings.scan_schedule_mode)
    body = ScanTriggerRequest(manifest_id=manifest_id, mode=mode,
                              twin_snapshot=settings.scan_schedule_snapshot if mode is ScanMode.TWIN else None)

    def job() -> ScanRecord:
        try:
            return execute_scan(state, body)
        except ScanRequestError as exc:
            raise RuntimeError(f"HTTP {exc.status_code}: {exc.detail}") from exc

    return ScanScheduler(job, timedelta(minutes=settings.scan_schedule_minutes), room=room_of(state),
                         audit=state.store.audit, mode=mode.value)


@router.get("/{scan_id}/progress")
def get_progress(scan_id: str, request: Request) -> dict:
    """Live progress of a scan this API process is running or ran recently: each phase with its
    status, done/total counts and current item, the outcome once it is over, and ``stopping`` while
    a halt waits for the request in flight. 404 when this process has no progress for it
    (scans run elsewhere, or before the API restarted); the scan list still has its status."""
    from app.api.v1.scope import progress_registry

    progress = progress_registry(request.app.state).get(scan_id)
    if progress is None:
        raise HTTPException(status_code=404, detail=f"no progress recorded for scan {scan_id} in this process")
    snapshot = progress.snapshot()
    # A halt stops the scan at its next check, after the request in flight returns (up to the source's
    # timeout). Until then the scan is still running, but it is stopping: say so.
    snapshot["stopping"] = snapshot["outcome"] is None and room_of(request.app.state).halted
    return snapshot
