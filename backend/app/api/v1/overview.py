"""Dashboard read models (#21, #23): the scan list, one scan's executive overview and evidence lookup.

    GET /api/v1/scans/list               stored scans, newest first
    GET /api/v1/overview?scan_id=        the agreed ExecutiveOverview for one completed scan
    GET /api/v1/evidence/{id}?scan_id=   the original artifact behind a graph element, in that scan

Everything is computed from the scan's own verified snapshot (``completed_batch``), like the
graph and findings routes, so an earlier scan never shows a later scan's state.
"""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import TypeAdapter

from app.api.v1.drift import load_cmdb, organisation_key
from app.api.v1.findings import completed_batch
from app.layer2_graph.evidence_store import EvidenceIntegrityError
from app.layer2_graph.graph_view import GraphView
from app.layer3_ai.lead_review import Notice
from app.layer3_ai.threat_review import ThreatActivity, build_threat_activity
from app.layer3_risk.drift_engine import diff_batches
from app.layer3_risk.review_findings import is_demo, review_findings
from app.schemas import EdgeType, EvidenceRecord, ExecutiveOverview, Finding, NodeLabel, ScanListItem, ScanStatus, utcnow
from app.schemas.findings import FindingStatus, Severity

router = APIRouter(tags=["overview"])

_HOSTS = {NodeLabel.ROOT_DOMAIN.value, NodeLabel.SUBDOMAIN.value}
#: Certificates whose handshake negotiated a hybrid post-quantum key exchange.
_PQC_READY = {"hybrid_pqc", "pqc_only"}


def _pqc_endpoint_summary(view: GraphView) -> tuple[int, float]:
    """Return assessed TLS endpoint count and the hybrid-PQC share from handshake edges."""
    handshakes = [
        edge for edge in view.edges
        if edge.type == EdgeType.PROTECTED_BY.value
        and edge.source[0] in _HOSTS
        and edge.target[0] == NodeLabel.TLS_CERTIFICATE.value
        and edge.props.get("protection_type") == "tls"
        and (edge.props.get("attributes") or {}).get("basis") == "tls_handshake"
    ]
    if not handshakes:
        return 0, 0.0
    ready = sum((edge.props.get("attributes") or {}).get("pqc_status") in _PQC_READY for edge in handshakes)
    return len(handshakes), ready / len(handshakes)


@router.get("/scans/list", response_model=list[ScanListItem])
def list_scans(request: Request) -> list[ScanListItem]:
    """Stored scans, newest snapshot first, so the dashboard can offer a scan picker."""
    return request.app.state.store.list_scans()


def _previous_scan(request: Request, scan_id: str, organisation: str, taken_at) -> str | None:
    """The organisation's latest completed scan taken before this one."""
    org = organisation_key(organisation)
    earlier = [s for s in request.app.state.store.list_scans()
               if s.scan_id != scan_id and s.status == ScanStatus.COMPLETED and s.taken_at is not None
               and s.taken_at < taken_at and organisation_key(s.organisation) == org]
    return max(earlier, key=lambda s: s.taken_at).scan_id if earlier else None


@router.get("/overview", response_model=ExecutiveOverview)
def overview(request: Request, scan_id: str = Query(min_length=1)) -> ExecutiveOverview:
    """Aggregate risk, top findings, PQC coverage, shadow candidates and changes for one scan.

    * ``aggregate_risk_score`` is the highest open finding's score (0 without findings).
    * ``shadow_asset_count`` counts hosts the organisation's CMDB does not list. These are candidates;
      the drift feed only raises a shadow alert with an Owned attribution decision as well.
    * ``changes_last_24h`` counts drift against the previous completed scan when that scan was taken
      within 24 hours; ``changes_since_previous`` counts it whatever the gap.
    """
    state = request.app.state
    batch = completed_batch(state.store, scan_id)
    view = GraphView.from_batch(batch)
    source = getattr(state, "findings", None)
    findings: list[Finding] = list(source(scan_id)) if source is not None else (
        review_findings(batch, view) if is_demo(batch) else [])
    open_findings = sorted((f for f in findings if f.status == FindingStatus.OPEN),
                           key=lambda f: (-f.risk_score, f.finding_id))

    counts: dict[NodeLabel, int] = {}
    for label, _key in view.nodes:
        counts[NodeLabel(label)] = counts.get(NodeLabel(label), 0) + 1
    hosts = [n for ref, n in view.nodes.items() if ref[0] in _HOSTS]
    inventory = load_cmdb(state.settings.twin_dir / "cmdb_inventory.csv") or {}
    cmdb = inventory.get(organisation_key(batch.organisation))
    shadow = sorted(n.key for n in hosts if cmdb is not None and n.key not in cmdb)
    apis = [n for n in view.nodes.values() if n.label == NodeLabel.API_ENDPOINT.value]
    certs = [n for n in view.nodes.values() if n.label == NodeLabel.TLS_CERTIFICATE.value]
    pqc: dict[str, int] = {}
    for cert in certs:
        status = str(cert.props.get("pqc_status") or "not_assessed")
        pqc[status] = pqc.get(status, 0) + 1
    pqc_endpoint_count, pqc_ready_ratio = _pqc_endpoint_summary(view)
    by_severity: dict[Severity, int] = {}
    for f in open_findings:
        severity = f.severity or Severity.INFO
        by_severity[severity] = by_severity.get(severity, 0) + 1

    previous = _previous_scan(request, scan_id, batch.organisation, batch.taken_at)
    changes, changes_by_severity, recent = None, {}, 0
    if previous is not None:
        try:
            before = state.store.scan_batch(previous)
        except EvidenceIntegrityError:
            before = None
        if before is not None:
            diff = diff_batches(before, batch, cmdb=cmdb)
            changes = len(diff.changes)
            for c in diff.changes:
                changes_by_severity[c.severity] = changes_by_severity.get(c.severity, 0) + 1
            recent = changes if batch.taken_at - before.taken_at <= timedelta(hours=24) else 0

    return ExecutiveOverview(
        scan_id=scan_id, generated_at=utcnow(), organisation=batch.organisation, taken_at=batch.taken_at,
        aggregate_risk_score=open_findings[0].risk_score if open_findings else 0,
        asset_counts=dict(sorted(counts.items())), shadow_asset_count=len(shadow), shadow_hosts=shadow,
        cmdb_checked=cmdb is not None,
        exposed_non_production_count=sum(1 for n in hosts if n.props.get("environment")
                                         and n.props.get("environment") != "Production"),
        api_count=len(apis), undocumented_api_count=sum(1 for n in apis if n.props.get("documented") is False),
        third_party_count=counts.get(NodeLabel.THIRD_PARTY_VENDOR, 0),
        open_findings_by_severity=dict(sorted(by_severity.items())),
        kev_finding_count=sum(1 for f in open_findings if f.risk_inputs.kev_listed),
        pqc_ready_ratio=pqc_ready_ratio, pqc_endpoint_count=pqc_endpoint_count,
        pqc_status_counts=dict(sorted(pqc.items())),
        top_finding_ids=[f.finding_id for f in open_findings[:10]], top_findings=open_findings[:5],
        changes_last_24h=recent, previous_scan_id=previous, changes_since_previous=changes,
        changes_by_severity=dict(sorted(changes_by_severity.items())),
    )


@router.get("/threat-activity", response_model=ThreatActivity)
def threat_activity(request: Request, scan_id: str = Query(min_length=1)) -> ThreatActivity:
    """Return synthetic lead review cues for this scan without changing finding scores."""
    state = request.app.state
    batch = completed_batch(state.store, scan_id)
    if not is_demo(batch):
        return build_threat_activity(batch, [], [])
    source = getattr(state, "findings", None)
    findings: list[Finding] = list(source(scan_id)) if source is not None else review_findings(
        batch, GraphView.from_batch(batch))
    open_findings = [finding for finding in findings if finding.status == FindingStatus.OPEN]
    notices = TypeAdapter(list[Notice]).validate_json(
        (state.settings.twin_dir / "demo_notices.json").read_bytes())
    return build_threat_activity(batch, open_findings, notices)


@router.get("/evidence/{evidence_id}", response_model=list[EvidenceRecord])
def evidence(request: Request, evidence_id: str, scan_id: str = Query(min_length=1)) -> list[EvidenceRecord]:
    """The hash-verified artifact behind an evidence ID, as cited in this scan only (one record per
    citing observation). 404 when this scan never cited it; 409 when the stored payload fails its hash."""
    try:
        rows = [r for r in request.app.state.store.get_evidence(evidence_id) if r.scan_id == scan_id]
    except EvidenceIntegrityError as exc:
        raise HTTPException(status_code=409, detail="stored evidence failed integrity verification") from exc
    if not rows:
        raise HTTPException(status_code=404, detail=f"evidence {evidence_id} is not cited in scan {scan_id}")
    return rows
