from pathlib import Path

from app.schemas import SubgraphResponse
from scripts.export_t1_ui import export


def test_dashboard_fixture_matches_t1():
    path = Path(__file__).resolve().parents[2] / "frontend/public/t1.json"
    if not path.is_file():
        # The backend container only ships backend files and the mounted twin.
        import pytest
        pytest.skip("Frontend fixture unavailable in the backend container")
    saved = SubgraphResponse.model_validate_json(path.read_bytes())
    assert saved == export()
    ids = {node.data.id for node in saved.elements.nodes}
    assert len(ids) == len(saved.elements.nodes)
    for edge in saved.elements.edges:
        assert {edge.data.source, edge.data.target} <= ids
        assert edge.data.properties["evidence_id"]
