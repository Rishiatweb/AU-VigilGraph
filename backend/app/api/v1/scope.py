"""POST /api/v1/scope/manifest — upload a signed target manifest."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from app.layer0_governance.access import Principal, require_operator
from app.layer0_governance.manifest import ManifestError, manifest_sha256, verify_manifest
from app.schemas import ManifestUploadResponse, SignedManifest

router = APIRouter(prefix="/scope", tags=["scope"])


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
