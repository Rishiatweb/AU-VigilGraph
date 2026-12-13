"""POST /api/v1/scans/trigger — start a scan. Day 1 supports mode "twin" only."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.layer0_governance.control_room import HaltedError, control_room
from app.layer0_governance.manifest import ManifestError, verify_manifest
from app.layer1_osint.worker import load_batch, read_snapshot
from app.schemas import ScanMode, ScanRecord, ScanStatus, ScanTriggerRequest

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("/trigger", response_model=ScanRecord)
def trigger_scan(body: ScanTriggerRequest, request: Request) -> ScanRecord:
    state = request.app.state
    signed = state.store.get_manifest(body.manifest_id)
    if signed is None:
        raise HTTPException(status_code=404, detail="unknown manifest_id; upload it first")
    try:
        verify_manifest(signed, state.settings.trusted_keys)  # re-check: keys may rotate, manifests expire
    except ManifestError as exc:
        raise HTTPException(status_code=422, detail=f"manifest no longer valid: {exc}") from exc
    if body.mode is not ScanMode.TWIN:
        raise HTTPException(status_code=501, detail="live collection arrives with #8 and #12; use mode 'twin'")

    twin_dir = state.settings.twin_dir.resolve()
    path = (twin_dir / body.twin_snapshot).resolve()
    if path.parent != twin_dir or path.suffix != ".json" or not path.is_file():
        raise HTTPException(status_code=400, detail="twin_snapshot must be a .json file in the twin folder")
    try:
        batch = read_snapshot(path)
        result = load_batch(batch, state.graph, state.store, manifest_id=body.manifest_id, room=control_room)
    except HaltedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return ScanRecord(
        scan_id=result.scan_id, manifest_id=body.manifest_id, mode=ScanMode.TWIN, status=ScanStatus.COMPLETED,
        observation_count=result.observations,
    )
