"""GET /api/v1/drift/diff — factual changes between two stored scans (#14)."""

from __future__ import annotations

import csv
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request

from app.layer2_graph.evidence_store import EvidenceIntegrityError
from app.layer3_risk.drift_engine import EXPIRY_WINDOW_DAYS, diff_batches
from app.schemas import ChangeCategory, DriftDiffResponse
from app.schemas.findings import Severity
from app.schemas.scope import ScanStatus

router = APIRouter(prefix="/drift", tags=["drift"])

_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def organisation_key(name: str | None) -> str:
    return " ".join((name or "").split()).casefold()


def load_cmdb(path: Path) -> dict[str, set[str]] | None:
    """Canonical host keys from the CMDB export, per organisation, or None when there is no inventory
    to compare with. Rows without an organisation belong to none and are never applied."""
    if not path.is_file():
        return None
    inventory: dict[str, set[str]] = {}
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row.get("key") and organisation_key(row.get("organisation")):
                inventory.setdefault(organisation_key(row["organisation"]), set()).add(
                    row["key"].strip().lower().rstrip("."))
    return inventory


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
    statuses = {scan: state.store.scan_status(scan) for scan in (t1, t2)}
    missing = [scan for scan, status in statuses.items() if status is None]
    if missing:
        raise HTTPException(status_code=404, detail=f"unknown scan: {', '.join(missing)}")
    # A running, failed or halted scan holds only part of what it would have observed: every record it
    # never reached would show as removed.
    incomplete = [f"{scan} ({status})" for scan, status in statuses.items() if status != ScanStatus.COMPLETED]
    if incomplete:
        raise HTTPException(status_code=409, detail=f"scan not completed: {', '.join(incomplete)}")
    try:
        before, after = state.store.scan_batch(t1), state.store.scan_batch(t2)
    except EvidenceIntegrityError as exc:
        raise HTTPException(status_code=409, detail="stored scan evidence failed integrity verification") from exc
    if before is None or after is None:
        raise HTTPException(status_code=404, detail="scan has no stored snapshot")
    org = organisation_key(before.organisation)
    if not org or org != organisation_key(after.organisation):
        raise HTTPException(status_code=422, detail="t1 and t2 must be scans of the same organisation")
    if before.taken_at > after.taken_at:
        raise HTTPException(status_code=422, detail="t1 must not be later than t2; swap the scan IDs")
    inventory = load_cmdb(state.settings.twin_dir / "cmdb_inventory.csv")
    # The inventory only describes its own organisation; another organisation gets no shadow classification.
    cmdb = inventory.get(org) if inventory is not None else None
    diff = diff_batches(before, after, cmdb=cmdb, expiry_window_days=expiry_window_days)
    return filter_changes(diff, category, min_severity)


def filter_changes(diff: DriftDiffResponse, category: list[ChangeCategory] | None,
                   min_severity: Severity) -> DriftDiffResponse:
    """Keep the changes in ``category`` (all when empty) at or above ``min_severity``; recount the summary."""
    wanted = set(category or [])
    floor = _ORDER.index(min_severity)
    changes = [c for c in diff.changes if (not wanted or c.category in wanted) and _ORDER.index(c.severity) >= floor]
    if len(changes) == len(diff.changes):
        return diff
    summary: dict[ChangeCategory, int] = {}
    for c in changes:
        summary[c.category] = summary.get(c.category, 0) + 1
    return diff.model_copy(update={"changes": changes, "summary": dict(sorted(summary.items()))})
