from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from app.layer3_ai.lead_review import Notice, correlate
from app.schemas import ObservationBatch

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
BATCH = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())
REPORTS = TypeAdapter(list[Notice]).validate_json((TWIN / "demo_notices.json").read_bytes())


def test_evidence_and_syndication():
    match, other = correlate(BATCH, REPORTS)
    assert match.disposition == "review"
    assert match.distinct_origins == 1 and len(match.notices) == 2
    edge = next(o for o in BATCH.observations if o.edge and o.edge.type == "AUTHENTICATES_VIA")
    assert match.asset_evidence == {"login.finbank-demo.internal": [edge.evidence_id]}
    assert other.disposition == "no_direct_match" and not other.asset_evidence
    assert correlate(BATCH, REPORTS[::-1] + REPORTS) == [match, other]


def test_conflicting_id_and_separate_events():
    changed = REPORTS[0].model_copy(update={"event": "scenario-3"})
    with pytest.raises(ValueError):
        correlate(BATCH, REPORTS + [changed])
    assert len(correlate(BATCH, REPORTS + [changed.model_copy(update={"evidence_id": "demo-new"})])) == 3


@pytest.mark.parametrize("extra", [{"raw_text": "discard"}, {"synthetic": False},
                                    {"confidence": 2}, {"source": "unapproved"}])
def test_fixture_boundary(extra):
    with pytest.raises(ValidationError):
        Notice.model_validate(REPORTS[0].model_dump() | extra)


@pytest.mark.parametrize("kind", ["collector", "script", "node"])
def test_vendor_outside_t1_scope_is_not_evaluated(kind):
    edge = next(o for o in BATCH.observations if o.edge and o.edge.type == "AUTHENTICATES_VIA")
    if kind == "collector":
        obs = edge.model_copy(update={"source": "http_fingerprint"})
    elif kind == "script":
        obs = edge.model_copy(update={"edge": edge.edge.model_copy(update={"type": "LOADS_SCRIPT"})})
    else:
        obs = next(o for o in BATCH.observations if o.key == REPORTS[0].vendor)
    batch = BATCH.model_copy(update={"observations": [obs]})
    lead, = correlate(batch, REPORTS[:1])
    assert lead.disposition == "not_evaluated"
    assert lead.asset_evidence == {}
    mixed = BATCH.model_copy(update={"observations": [obs, edge]})
    assert correlate(mixed, REPORTS[:1])[0].disposition == "review"
