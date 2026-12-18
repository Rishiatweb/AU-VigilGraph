"""Read-only, deterministic review of the fictional FinBank component and its dependency paths."""

from app.layer2_graph.graph_view import GraphView
from app.layer2_graph.queries import supply_chain_paths
from app.layer3_risk.risk_scorer import score_risk
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import (
    EvidenceRecord,
    Finding,
    FindingEvidenceResponse,
    ObservationBatch,
    RiskInputs,
    content_hash,
)


def is_demo(batch: ObservationBatch) -> bool:
    """Never apply the demo's scoring assumptions or serve raw provider data for other scans."""
    if batch.organisation != "FinBank Demo":
        return False
    seen = False
    for obs in batch.observations:
        raw = obs.raw_evidence
        if obs.source == "rule" and raw.type == "model_output":
            continue  # T2 includes a derived attribution. It is never returned as a raw artifact.
        if (obs.source != "twin" or raw.type != "twin_fixture" or not isinstance(raw.payload, dict)
                or raw.payload.get("synthetic") is not True):
            return False
        seen = True
    return seen


def component_finding(batch: ObservationBatch) -> Finding | None:
    """The fictional UI candidate uses the same scenario assumptions as check_applicability."""
    match = match_t1_script(batch)
    if not match:
        return None
    ref = match.advisory
    confidence = min(o.confidence for o in batch.observations if o.evidence_id in match.evidence_ids)
    inputs = RiskInputs(
        exposure=.8, criticality=.6, blast_radius=0, confidence=confidence,
        cvss_score=ref.cvss_score, epss_percentile=ref.epss_percentile,
        kev_listed=ref.kev_listed, kev_floor=.9 if ref.kev_listed else 0,
        explanation={"exposure": "Synthetic public login", "criticality": "Demo assumption",
                     "blast_radius": "No downstream impact assumed"},
    )
    score = score_risk(inputs, evidence_ids=match.evidence_ids)
    return Finding(
        finding_id=content_hash([batch.scan_id, match.asset, ref.advisory_id]), scan_id=batch.scan_id,
        type="vulnerability", title="Review the fictional login component", cve_id=ref.advisory_id,
        asset={"label": "Subdomain", "key": match.asset}, technology_cpe=ref.technology_key,
        risk_score=score.risk_score, risk_inputs=score.inputs, confidence=confidence,
        evidence_ids=score.evidence_ids, evidence_status="Inferred",
        remediation="Confirm the installed version and patch prerequisites before deciding applicability.",
        first_seen=batch.taken_at, last_seen=batch.taken_at,
    )


def review_findings(batch: ObservationBatch, view: GraphView) -> list[Finding]:
    """Derive candidates in a stable order without writing observations or analyst decisions."""
    if not is_demo(batch):
        return []
    component = component_finding(batch)
    findings = [component] if component else []
    for path in supply_chain_paths(view):
        vuln = view.nodes[("Vulnerability", path.vulnerability)]
        tech = view.nodes[("Technology", path.technology)]
        ids = set(path.evidence_ids + vuln.evidence_ids + tech.evidence_ids)
        confidence = min(o.confidence for o in batch.observations if o.evidence_id in ids)
        # This scenario has explicit fictional advisory data. Do not impute missing metrics.
        if path.cvss_score is None or path.epss_percentile is None:
            continue
        inputs = RiskInputs(
            exposure=.8, criticality=.6 if path.is_login_portal else .4, blast_radius=0, confidence=confidence,
            cvss_score=path.cvss_score, epss_percentile=path.epss_percentile,
            kev_listed=path.kev, kev_floor=.9 if path.kev else 0,
            explanation={"exposure": "Synthetic public host", "criticality": "Demo login / other host assumption",
                         "blast_radius": "No downstream impact assumed"},
        )
        score = score_risk(inputs, evidence_ids=ids)
        findings.append(Finding(
            finding_id=content_hash([batch.scan_id, path.host, path.vendors, path.technology, path.vulnerability]),
            scan_id=batch.scan_id, type="vulnerability", title=f"Review the {path.product or 'script'} dependency",
            asset={"label": path.host_label, "key": path.host}, technology_cpe=path.technology,
            cve_id=path.vulnerability, risk_inputs=score.inputs, risk_score=score.risk_score,
            confidence=confidence, evidence_ids=score.evidence_ids, evidence_status="Inferred",
            remediation="Verify the synthetic dependency chain and patch status with the vendor owner.",
            first_seen=batch.taken_at, last_seen=batch.taken_at,
        ))
    return sorted(findings, key=lambda item: (-item.risk_score, item.finding_id))


def evidence_for(batch: ObservationBatch, finding: Finding) -> FindingEvidenceResponse:
    """Reuse the hash-verified snapshot. An artifact shared by two scans stays scoped to this scan."""
    if not is_demo(batch) or finding.scan_id != batch.scan_id:
        raise ValueError("Finding outside this demo scan")
    required = set(finding.evidence_ids)
    rows = [EvidenceRecord(evidence_id=o.evidence_id, source=o.source, collected_at=o.observed_at,
                           raw_evidence=o.raw_evidence, confidence=o.confidence, evidence_status=o.evidence_status,
                           scan_id=batch.scan_id, derived_from=o.derived_from)
            for o in batch.observations if o.evidence_id in required and o.source == "twin"]
    if {row.evidence_id for row in rows} != required:
        raise ValueError("Incomplete finding evidence")
    return FindingEvidenceResponse(finding_id=finding.finding_id, evidence=sorted(rows, key=lambda r: r.evidence_id))
