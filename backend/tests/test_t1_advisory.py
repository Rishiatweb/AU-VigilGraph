import pytest

from app.config import get_settings
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import ObservationBatch


@pytest.fixture
def batch():
    path = get_settings().twin_dir / "snapshot_t1_baseline.json"
    return ObservationBatch.model_validate_json(path.read_bytes())


def test_demo_match_and_trace(batch):
    match = match_t1_script(batch)
    assert match.asset == "login.finbank-demo.internal"
    assert match.advisory.advisory_id == "DEMO-UI-001"
    assert match.advisory.cvss_score == 5
    assert match.cvss_severity == "Medium"
    assert match.advisory.epss_percentile == .4
    assert not match.advisory.kev_listed
    assert len(match.evidence_ids) == 2
    assert set(match.evidence_ids) == {
        o.evidence_id for o in batch.observations
        if o.label == "Technology" or (o.edge and o.edge.to_label == "Technology")
    }
    batch.observations.reverse()
    assert match_t1_script(batch) == match


@pytest.mark.parametrize("change", ["version", "key", "missing_link", "other_source"])
def test_no_partial_matches(batch, change):
    component = next(o for o in batch.observations if o.label == "Technology")
    if change == "version":
        component.properties["version"] = "1.1"
    elif change == "key":
        component.key = component.key.replace(":1.0:", ":1.1:")
    elif change == "missing_link":
        batch.observations[:] = [o for o in batch.observations if not o.edge]
    else:
        component.source = "http_fingerprint"
    assert match_t1_script(batch) is None
