import pytest

from app.config import get_settings
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import Observation, ObservationBatch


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


def script_edge(batch, *, origin=False, host="login.finbank-demo.internal", source="twin",
                status="Observed", confidence=1):
    component = next(o for o in batch.observations if o.label == "Technology")
    edge = dict(type="LOADS_SCRIPT" if origin else "RUNS_TECH", from_label="Subdomain", from_key=host,
                to_label="ThirdPartyVendor" if origin else "Technology",
                to_key="scripts.example" if origin else component.key)
    return Observation(scan_id=batch.scan_id, kind="edge", edge=edge, source=source,
                       evidence_status=status, confidence=confidence, observed_at=batch.taken_at,
                       raw_evidence={"type": "twin_fixture", "payload": {"synthetic": True, "edge": edge}})


@pytest.mark.parametrize("keep_legacy", [False, True])
def test_direct_technology_links_form_one_match_with_all_support(batch, keep_legacy):
    component = next(o for o in batch.observations if o.label == "Technology")
    legacy = next(o for o in batch.observations if o.edge and o.edge.to_label == "Technology")
    software = script_edge(batch)
    support = [component, software] + ([legacy] if keep_legacy else [])
    batch.observations = [*support, script_edge(batch, origin=True), software]
    match = match_t1_script(batch)
    assert match.evidence_ids == tuple(sorted(o.evidence_id for o in support))
    batch.observations.reverse()
    assert match_t1_script(batch) == match


@pytest.mark.parametrize("changes", [
    {"origin": True}, {"host": "other.finbank-demo.internal"}, {"source": "http_fingerprint"},
    {"status": "Inferred"}, {"confidence": 0},
])
def test_script_origin_or_unrelated_link_cannot_prove_technology(batch, changes):
    component = next(o for o in batch.observations if o.label == "Technology")
    batch.observations = [component, script_edge(batch, **changes)]
    assert match_t1_script(batch) is None
