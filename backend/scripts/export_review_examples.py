"""Generate the small, offline Dev A / Dev B handoff from the signed twin's snapshots."""

import json
from pathlib import Path

from app.layer2_graph.graph_view import GraphView
from app.layer2_graph.queries import subgraph
from app.layer3_risk.drift_engine import diff_batches
from app.layer3_risk.review_findings import component_finding, evidence_for
from app.schemas import (
    Finding,
    ObservationBatch,
    Page,
    node_id,
)
from app.schemas.api import ChangeCategory

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "frontend/tests/fixtures/review.json"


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
    evidence = evidence_for(t1, finding)
    drift = diff_batches(t1, t2)
    drift.changes = [c for c in drift.changes if c.category == "kev"]
    drift.summary = {ChangeCategory.KEV: len(drift.changes)}
    models = {"graph": graph, "findings": Page[Finding](items=[finding], total=1),
              "evidence": evidence, "drift": drift}
    return {key: value.model_dump(mode="json") for key, value in models.items()}


if __name__ == "__main__":
    EXAMPLES.parent.mkdir(parents=True, exist_ok=True)
    EXAMPLES.write_text(json.dumps(examples(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
