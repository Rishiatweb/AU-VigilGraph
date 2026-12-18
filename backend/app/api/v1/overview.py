"""One reproducible inventory and executive summary per completed synthetic scan."""

from collections import Counter, defaultdict
from datetime import timedelta
from statistics import fmean

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import TypeAdapter

from app.api.v1.drift import load_cmdb, organisation_key
from app.api.v1.findings import review_batch
from app.layer2_graph.graph_view import GraphView, ViewNode
from app.layer3_ai.env_classifier import classify_environment
from app.layer3_ai.lead_review import Notice
from app.layer3_ai.threat_review import ThreatActivity, build_threat_activity
from app.layer3_risk.drift_engine import diff_batches
from app.layer3_risk.review_findings import is_demo, review_findings
from app.layer3_risk.risk_scorer import highest_by_asset
from app.schemas import (
    NON_PRODUCTION_ENVIRONMENTS,
    DriftDiffResponse,
    Environment,
    ExecutiveOverview,
    Finding,
    NodeLabel,
    NodeRef,
    ObservationBatch,
    node_id,
)
from app.schemas.common import Confidence, Contract, RiskScore

router = APIRouter(prefix="/overview", tags=["dashboard"])
HOSTS = {NodeLabel.ROOT_DOMAIN, NodeLabel.SUBDOMAIN}


class InventoryRow(Contract):
    id: str
    label: NodeLabel
    key: str
    display: str
    detail: str
    environment: Environment | None
    missing_cmdb: bool | None
    risk_score: RiskScore | None
    confidence: Confidence
    evidence_ids: list[str]


class Dashboard(Contract):
    overview: ExecutiveOverview
    inventory: list[InventoryRow]
    top_findings: list[Finding]
    threat_activity: ThreatActivity
    tls_hosts: int
    measured_hosts: int
    drift: DriftDiffResponse | None


def _display(node: ViewNode) -> tuple[str, str]:
    p = node.props
    if node.label == NodeLabel.TLS_CERTIFICATE:
        return p.get("subject_cn") or node.key, f'TLS certificate / {p.get("pqc_status") or "unknown"}'
    if node.label == NodeLabel.TECHNOLOGY:
        return p.get("product") or node.key, f'Software / {p.get("version") or "unknown version"}'
    if node.label == NodeLabel.THIRD_PARTY_VENDOR:
        return p.get("name") or node.key, str(p.get("category") or "Vendor").replace("_", " ")
    if node.label == NodeLabel.API_ENDPOINT:
        documented = {True: "Documented", False: "Undocumented"}.get(p.get("documented"), "Unknown")
        return node.key, f'{p.get("api_type", "API")} / {documented}'
    return node.key, p.get("page_title") or node.label


def _tls(view: GraphView) -> tuple[int, int, float | None]:
    # Count endpoint identities, not certificates. Conflicting observations stay unknown.
    statuses = defaultdict(set)
    for edge in view.edges:
        if edge.type == "PROTECTED_BY" and edge.source[0] in HOSTS and edge.target[0] == "TLSCertificate":
            statuses[edge.source].add(view.nodes[edge.target].props.get("pqc_status"))
    ready = sum(s == {"hybrid_pqc"} for s in statuses.values())
    measured = ready + sum(s == {"classical_only"} for s in statuses.values())
    return len(statuses), measured, ready / measured if measured else None


def dashboard(
    batch: ObservationBatch,
    cmdb: set[str] | None,
    previous: ObservationBatch | None = None,
    notices: list[Notice] | None = None,
) -> Dashboard:
    if not is_demo(batch):
        raise ValueError("The dashboard requires a synthetic FinBank snapshot")
    drift = None
    recent = None
    if previous is not None:
        if (not is_demo(previous) or previous.scan_id == batch.scan_id or previous.taken_at >= batch.taken_at
                or previous.organisation != batch.organisation):
            raise ValueError("Choose an earlier snapshot of the same organisation")
        drift = diff_batches(previous, batch, cmdb=cmdb)
        if batch.taken_at - previous.taken_at <= timedelta(hours=24):
            recent = len(drift.changes)

    view = GraphView.from_batch(batch)
    findings = [f for f in review_findings(batch, view) if f.status == "open"]
    activity = build_threat_activity(batch, findings, notices or [])
    scores = highest_by_asset(findings)
    by_asset = defaultdict(list)
    for obs in batch.observations:
        if obs.kind == "node":
            by_asset[(obs.label, obs.key)].append(obs)
    rows = []
    for ref, node in sorted(view.nodes.items()):
        if node.label in (NodeLabel.ORGANISATION, NodeLabel.VULNERABILITY):
            continue  # vulnerabilities are review candidates, not a second count of the same advisory
        host = node.label in HOSTS
        env = None
        if host or node.label == NodeLabel.API_ENDPOINT:
            env = classify_environment(NodeRef(label=node.label, key=node.key), by_asset[ref], in_scope=host).environment
        identifier = node_id(node.label, node.key)
        name, detail = _display(node)
        rows.append(InventoryRow(
            id=identifier, label=node.label, key=node.key, display=name, detail=detail, environment=env,
            missing_cmdb=(node.key.lower().rstrip(".") not in cmdb) if host and cmdb is not None else None,
            risk_score=scores[identifier].risk_score if identifier in scores else None,
            confidence=node.confidence, evidence_ids=node.evidence_ids,
        ))
    for finding in findings:
        # The inventory includes every scored advisory, even when the top-ten panel is capped.
        rows.append(InventoryRow(
            id=finding.finding_id, label=NodeLabel.VULNERABILITY, key=finding.cve_id or finding.finding_id,
            display=finding.cve_id or finding.title, detail=finding.asset.key,
            risk_score=finding.risk_score, confidence=finding.confidence, environment=None,
            missing_cmdb=None, evidence_ids=finding.evidence_ids,
        ))
    counts = Counter(row.label for row in rows)
    total, measured, ratio = _tls(view)
    summary = ExecutiveOverview(
        scan_id=batch.scan_id, generated_at=batch.taken_at,
        aggregate_risk_score=fmean(f.risk_score for f in scores.values()) if scores else None,
        asset_counts=counts, shadow_asset_count=sum(r.missing_cmdb is True for r in rows) if cmdb is not None else None,
        exposed_non_production_count=sum(r.label in HOSTS and r.environment in NON_PRODUCTION_ENVIRONMENTS for r in rows),
        api_count=counts[NodeLabel.API_ENDPOINT],
        undocumented_api_count=sum(n.label == NodeLabel.API_ENDPOINT and n.props.get("documented") is False
                                   for n in view.nodes.values()),
        third_party_count=counts[NodeLabel.THIRD_PARTY_VENDOR],
        open_findings_by_severity=Counter(f.severity for f in findings),
        kev_finding_count=sum(f.risk_inputs.kev_listed for f in findings), pqc_ready_ratio=ratio,
        top_finding_ids=[f.finding_id for f in findings[:10]], changes_last_24h=recent,
    )
    return Dashboard(overview=summary, inventory=rows, top_findings=findings[:10], threat_activity=activity,
                     tls_hosts=total, measured_hosts=measured, drift=drift)


@router.get("", response_model=Dashboard)
def overview(request: Request, scan_id: str = Query(min_length=1),
             previous_scan_id: str | None = Query(None, min_length=1)) -> Dashboard:
    state = request.app.state
    batch = review_batch(state.store, scan_id)
    previous = review_batch(state.store, previous_scan_id) if previous_scan_id else None
    twin = state.settings.twin_dir
    notices = TypeAdapter(list[Notice]).validate_json((twin / "demo_notices.json").read_bytes())
    cmdb = load_cmdb(twin / "cmdb_inventory.csv")
    inventory = cmdb.get(organisation_key(batch.organisation)) if cmdb else None
    try:
        return dashboard(batch, inventory, previous, notices)
    except ValueError as exc:
        raise HTTPException(422, "Use an earlier scan from the same organisation") from exc
