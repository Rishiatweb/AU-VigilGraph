from pathlib import Path

import pytest

from app.schemas import ObservationBatch, SubgraphResponse
from scripts import export_t1_ui
from scripts.export_t1_ui import export


def test_dashboard_fixture_matches_t1():
    path = Path(__file__).resolve().parents[2] / "frontend/public/t1.json"
    if not path.is_file():
        # The backend container only ships backend files and the mounted twin.
        pytest.skip("Frontend fixture unavailable in the backend container")
    saved = SubgraphResponse.model_validate_json(path.read_bytes())
    assert saved == export()
    ids = {node.data.id for node in saved.elements.nodes}
    assert len(ids) == len(saved.elements.nodes)
    for edge in saved.elements.edges:
        assert {edge.data.source, edge.data.target} <= ids
        assert edge.data.properties["evidence_id"]


def test_repeated_node_requires_multi_evidence_support(monkeypatch):
    path = export_t1_ui.TWIN / "snapshot_t1_baseline.json"
    batch = ObservationBatch.model_validate_json(path.read_bytes())
    node = next(o for o in batch.observations if not o.edge)
    repeated = batch.model_copy(update={"observations": [node, node]})
    monkeypatch.setattr(ObservationBatch, "model_validate_json", lambda data: repeated)
    with pytest.raises(ValueError, match="Multiple observations"):
        export()
