"""Read-only candidate findings for a completed, hash-verified synthetic scan."""

from fastapi import APIRouter, HTTPException, Query, Request

from app.layer2_graph.evidence_store import EvidenceIntegrityError, EvidenceStore
from app.layer2_graph.graph_view import GraphView
from app.layer3_risk.review_findings import evidence_for, is_demo, review_findings
from app.schemas import (
    Finding,
    FindingEvidenceResponse,
    ObservationBatch,
    Page,
    ScanStatus,
)

router = APIRouter(prefix="/findings", tags=["findings"])


def completed_batch(store: EvidenceStore, scan_id: str) -> ObservationBatch:
    status = store.scan_status(scan_id)
    if status is None:
        raise HTTPException(404, f"unknown scan: {scan_id}")
    if status != ScanStatus.COMPLETED:
        raise HTTPException(409, f"scan not completed: {scan_id} ({status})")
    try:
        batch = store.scan_batch(scan_id)
    except EvidenceIntegrityError as exc:
        raise HTTPException(409, "stored scan evidence failed integrity verification") from exc
    if batch is None:
        raise HTTPException(404, "scan has no stored snapshot")
    if batch.scan_id != scan_id:
        raise HTTPException(409, "stored scan identity mismatch")
    return batch


def review_batch(store: EvidenceStore, scan_id: str) -> ObservationBatch:
    batch = completed_batch(store, scan_id)
    if not is_demo(batch):
        raise HTTPException(409, "demo scoring is unavailable for this scan")
    return batch


@router.get("", response_model=Page[Finding])
def list_findings(request: Request, scan_id: str = Query(min_length=1), offset: int = Query(0, ge=0),
                  limit: int = Query(50, ge=1, le=100)) -> Page[Finding]:
    batch = review_batch(request.app.state.store, scan_id)
    rows = review_findings(batch, GraphView.from_batch(batch))
    return Page[Finding](items=rows[offset:offset + limit], total=len(rows), offset=offset, limit=limit)


@router.get("/{finding_id}/evidence", response_model=FindingEvidenceResponse)
def finding_evidence(request: Request, finding_id: str, scan_id: str = Query(min_length=1)) -> FindingEvidenceResponse:
    batch = review_batch(request.app.state.store, scan_id)
    candidates = review_findings(batch, GraphView.from_batch(batch))
    selected = next((item for item in candidates if item.finding_id == finding_id), None)
    if not selected:
        raise HTTPException(404, "no such finding in this scan")
    try:
        return evidence_for(batch, selected)
    except ValueError as exc:
        raise HTTPException(409, "could not verify all cited evidence") from exc
