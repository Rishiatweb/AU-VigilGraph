"""POST /api/v1/scans/trigger — start a scan (modes: twin, passive, passive_and_verify)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.layer0_governance.control_room import HaltedError, control_room
from app.layer0_governance.http_guard import ManifestExpiredError
from app.layer0_governance.manifest import ManifestError, Scope, verify_manifest
from app.layer1_osint.passive_ct_dns import ReplayMissError, SourceMode
from app.layer1_osint.worker import load_batch, read_snapshot, run_passive_scan
from app.schemas import ScanMode, ScanRecord, ScanStatus, ScanTriggerRequest

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("/trigger", response_model=ScanRecord)
def trigger_scan(body: ScanTriggerRequest, request: Request) -> ScanRecord:
    state = request.app.state
    signed = state.store.get_manifest(body.manifest_id)
    if signed is None:
        raise HTTPException(status_code=404, detail="unknown manifest_id; upload it first")
    try:
        manifest = verify_manifest(signed, state.settings.trusted_keys)  # re-check: keys rotate, manifests expire
    except ManifestError as exc:
        raise HTTPException(status_code=422, detail=f"manifest no longer valid: {exc}") from exc
    if body.mode in (ScanMode.PASSIVE, ScanMode.PASSIVE_AND_VERIFY):
        settings = state.settings
        replay = settings.passive_replay_dir
        verify = body.mode is ScanMode.PASSIVE_AND_VERIFY
        if verify and not (manifest.verification_domains or manifest.verification_hosts
                           or manifest.verification_cidrs):
            raise HTTPException(status_code=422, detail="the manifest authorises no host for verification")
        try:
            result, _stats = run_passive_scan(
                Scope(manifest), state.graph, state.store,
                source_mode=SourceMode.REPLAY if replay else SourceMode.LIVE, folder=replay, verify=verify,
                openssl=settings.openssl_bin, max_verify_hosts=settings.verify_max_hosts,
            )
        except HaltedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ManifestExpiredError as exc:
            raise HTTPException(status_code=422, detail=f"manifest expired during the scan: {exc}") from exc
        except (ReplayMissError, RuntimeError) as exc:
            raise HTTPException(status_code=502, detail=f"passive source failed: {exc}") from exc
        return ScanRecord(scan_id=result.scan_id, manifest_id=body.manifest_id, mode=body.mode,
                          status=ScanStatus.COMPLETED, observation_count=result.observations)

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
