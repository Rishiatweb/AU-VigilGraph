"""GET /api/v1/drift/diff — factual changes between two stored scans (#14)."""

from __future__ import annotations

import csv
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request

from app.layer3_risk.drift_engine import EXPIRY_WINDOW_DAYS, diff_batches
from app.schemas import ChangeCategory, DriftDiffResponse
from app.schemas.findings import Severity

router = APIRouter(prefix="/drift", tags=["drift"])

_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def load_cmdb(path: Path) -> set[str] | None:
    """Canonical host keys from the CMDB export, or None when there is no inventory to compare with."""
    if not path.is_file():
        return None
    with path.open(encoding="utf-8", newline="") as stream:
        return {row["key"].strip().lower().rstrip(".") for row in csv.DictReader(stream) if row.get("key")}


@router.get("/diff", response_model=DriftDiffResponse)
def drift_diff(
    request: Request,
    t1: str = Query(description="Earlier scan ID."),
    t2: str = Query(description="Later scan ID."),
    category: list[ChangeCategory] | None = Query(default=None, description="Only these categories."),
    min_severity: Severity = Query(default=Severity.INFO, description="Drop changes below this severity."),
    expiry_window_days: int = Query(default=EXPIRY_WINDOW_DAYS, ge=1, le=365),
) -> DriftDiffResponse:
    if t1 == t2:
        raise HTTPException(status_code=422, detail="t1 and t2 must be different scans")
    state = request.app.state
    before, after = state.store.scan_batch(t1), state.store.scan_batch(t2)
    missing = [scan for scan, batch in ((t1, before), (t2, after)) if batch is None]
    if missing:
        raise HTTPException(status_code=404, detail=f"unknown scan: {', '.join(missing)}")
    if before.taken_at > after.taken_at:
        raise HTTPException(status_code=422, detail="t1 must not be later than t2; swap the scan IDs")
    cmdb = load_cmdb(state.settings.twin_dir / "cmdb_inventory.csv")
    diff = diff_batches(before, after, cmdb=cmdb, expiry_window_days=expiry_window_days)
    wanted = set(category or [])
    floor = _ORDER.index(min_severity)
    changes = [c for c in diff.changes if (not wanted or c.category in wanted) and _ORDER.index(c.severity) >= floor]
    if len(changes) == len(diff.changes):
        return diff
    summary: dict[ChangeCategory, int] = {}
    for c in changes:
        summary[c.category] = summary.get(c.category, 0) + 1
    return diff.model_copy(update={"changes": changes, "summary": dict(sorted(summary.items()))})
