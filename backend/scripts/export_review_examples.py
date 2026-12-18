"""Generate the small, offline Dev A / Dev B handoff from the signed twin's snapshots."""

import json
from pathlib import Path

from app.layer2_graph.graph_view import GraphView
from app.layer2_graph.queries import subgraph
from app.layer3_risk.drift_engine import diff_batches
from app.layer3_risk.risk_scorer import score_risk
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import (
    EvidenceRecord,
    Finding,
    FindingEvidenceResponse,
    ObservationBatch,
    Page,
    RiskInputs,
    content_hash,
    node_id,
)
from app.schemas.api import ChangeCategory

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "frontend/tests/fixtures/review.json"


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


def examples() -> dict:
    t1, t2 = (ObservationBatch.model_validate_json((ROOT / "demo_twin" / name).read_bytes())
              for name in ("snapshot_t1_baseline.json", "snapshot_t2_drift.json"))
    if (any(obs.source != "twin" for obs in t1.observations)
            or any((obs.source, obs.raw_evidence.type) not in {("twin", "twin_fixture"), ("rule", "model_output")}
                   for obs in t2.observations)):
        raise ValueError("Only synthetic observations belong in the shared examples")
    finding = component_finding(t1)
    if finding is None:
        raise ValueError("Missing demo component")
    graph = subgraph(GraphView.from_batch(t1), findings=[finding])
    # Keep just the cited relationship and its endpoints for the contract walkthrough.
    graph.generated_at = t1.taken_at
    graph.truncated = True
    host = node_id(finding.asset.label, finding.asset.key)
    technology = node_id("Technology", finding.technology_cpe)
    graph.elements.nodes = [n for n in graph.elements.nodes if n.data.id in (host, technology)]
    graph.elements.edges = [e for e in graph.elements.edges if (e.data.source, e.data.target) == (host, technology)]
    evidence = FindingEvidenceResponse(finding_id=finding.finding_id, evidence=[
        EvidenceRecord(evidence_id=obs.evidence_id, source=obs.source, collected_at=obs.observed_at,
                       raw_evidence=obs.raw_evidence, confidence=obs.confidence, evidence_status=obs.evidence_status,
                       scan_id=t1.scan_id, derived_from=obs.derived_from)
        for obs in t1.observations if obs.evidence_id in finding.evidence_ids
    ])
    drift = diff_batches(t1, t2)
    drift.changes = [c for c in drift.changes if c.category == "kev"]
    drift.summary = {ChangeCategory.KEV: len(drift.changes)}
    models = {"graph": graph, "findings": Page[Finding](items=[finding], total=1),
              "evidence": evidence, "drift": drift}
    return {key: value.model_dump(mode="json") for key, value in models.items()}


if __name__ == "__main__":
    EXAMPLES.parent.mkdir(parents=True, exist_ok=True)
    EXAMPLES.write_text(json.dumps(examples(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
