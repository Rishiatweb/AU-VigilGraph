"""The API and UI share a replayable trace, including drift and original evidence."""

import json

from app.schemas import (
    DriftDiffResponse,
    Finding,
    FindingEvidenceResponse,
    Page,
    SubgraphResponse,
    content_hash,
)
from scripts.export_review_examples import EXAMPLES, examples


def test_shared_examples_replay_from_twin_and_link_to_original_evidence():
    data = json.loads(EXAMPLES.read_text(encoding="utf-8"))
    assert data == examples()
    graph = SubgraphResponse.model_validate(data["graph"])
    finding, = Page[Finding].model_validate(data["findings"]).items
    response = FindingEvidenceResponse.model_validate(data["evidence"])
    drift = DriftDiffResponse.model_validate(data["drift"])
    assert finding.scan_id == graph.scan_id == drift.t1_scan_id
    assert drift.t1_scan_id != drift.t2_scan_id and drift.changes
    assert response.finding_id == finding.finding_id
    edge, = graph.elements.edges
    assert edge.data.source == f"{finding.asset.label}:{finding.asset.key}"
    assert set(edge.data.properties["evidence_ids"]) <= set(finding.evidence_ids)
    assert set(finding.evidence_ids) == {row.evidence_id for row in response.evidence}
    for row in response.evidence:
        assert row.scan_id == finding.scan_id
        assert row.evidence_id == row.raw_evidence.content_hash == content_hash(row.raw_evidence.payload)
