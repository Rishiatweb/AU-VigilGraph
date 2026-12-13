import pytest

from app.layer3_ai.env_classifier import classify_environment
from app.schemas import Environment, EvidenceStatus, NodeRef, Observation


def fixture(host, **properties):
    asset = NodeRef(label="Subdomain", key=host)
    observation = Observation(
        scan_id="t1", source="twin", kind="node", label=asset.label, key=host,
        confidence=1, evidence_status="Observed", properties=properties,
        raw_evidence={"type": "twin_fixture", "payload": {"host": host, **properties}},
    )
    return asset, observation


@pytest.mark.parametrize("marker,expected", [
    ("prod", "Production"), ("uat", "UAT"), ("qa", "QA"), ("dev", "Development"),
    ("test", "Testing"), ("sandbox", "Sandbox"), ("stg", "UAT"),
])
def test_explicit_markers(marker, expected):
    asset, obs = fixture(f"{marker}-portal.example")
    result = classify_environment(asset, [obs])
    assert result.environment == expected
    assert result.evidence_status == EvidenceStatus.INFERRED
    assert result.confidence == pytest.approx(.9)
    assert result.evidence_ids == (obs.evidence_id,)
    assert result == classify_environment(asset, [obs, obs])


def test_label_and_unrelated_observations_are_ignored():
    asset, obs = fixture("contest.example", environment="Production")
    _, other = fixture("uat.example")
    result = classify_environment(asset, [obs, other])
    assert result.environment == Environment.UNKNOWN
    assert result.confidence == 0


def test_conflicting_sources_are_explained():
    asset, a = fixture("app.example", page_title="QA Portal")
    _, b = fixture("app.example", security_headers={"X-Environment": "testing"})
    assert classify_environment(asset, [a]).environment == Environment.QA
    result = classify_environment(asset, [b, a])
    assert result.environment == Environment.UNKNOWN
    assert "conflicting_markers" in result.matched_rules
    assert set(result.evidence_ids) == {a.evidence_id, b.evidence_id}
    assert result == classify_environment(asset, [a, b])
