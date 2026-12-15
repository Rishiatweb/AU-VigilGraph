from pathlib import Path

import pytest

from app.layer3_risk.dependency_simulation import CONTROL, LOGIN, SESSION, simulate
from app.schemas import ObservationBatch


@pytest.fixture
def batch():
    path = Path(__file__).resolve().parents[2] / "demo_twin" / "snapshot_t1_baseline.json"
    return ObservationBatch.model_validate_json(path.read_bytes())


def test_single_intervention_and_recovery(batch):
    original = batch.model_dump_json()
    result = simulate(batch)
    baseline, outage, fallback = result.outcomes
    assert result.kind == "simulated"
    assert baseline.unavailable == fallback.unavailable == []
    assert set(outage.unavailable) == {LOGIN, SESSION}
    assert all(CONTROL in case.available for case in result.outcomes)
    assert result.evidence_ids == [o.evidence_id for o in batch.observations
                                   if o.edge and o.edge.type == "AUTHENTICATES_VIA"]
    assert batch.model_dump_json() == original
    assert simulate(batch) == result


def test_refuse_missing_or_changed_dependency(batch):
    edge = next(o for o in batch.observations if o.edge and o.edge.type == "AUTHENTICATES_VIA")
    batch.observations.remove(edge)
    with pytest.raises(ValueError):
        simulate(batch)
    batch.observations.append(edge)
    extra = edge.model_copy(update={"edge": edge.edge.model_copy(update={"to_key": "other.example"})})
    batch.observations.append(extra)
    with pytest.raises(ValueError):
        simulate(batch)
