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


@pytest.mark.parametrize("name,expected", [
    ("preview", "Development"), ("dev01", "Development"), ("uat2", "UAT"),
    ("qa3", "QA"), ("staging1", "UAT"), ("test7", "Testing"),
])
def test_additional_markers(name, expected):
    asset, obs = fixture(f"{name}.example")
    assert classify_environment(asset, [obs], in_scope=True).environment == expected


def test_production_fallback_requires_scope_and_direct_evidence():
    asset, obs = fixture("www.example")
    assert classify_environment(asset, [obs]).environment == Environment.UNKNOWN
    assert classify_environment(asset, [], in_scope=True).environment == Environment.UNKNOWN
    inferred = obs.model_copy(update={"evidence_status": EvidenceStatus.INFERRED})
    assert classify_environment(asset, [inferred], in_scope=True).environment == Environment.UNKNOWN
    result = classify_environment(asset, [obs], in_scope=True)
    assert result.environment == Environment.PRODUCTION
    assert result.confidence == pytest.approx(.3)
    assert result.evidence_ids == (obs.evidence_id,)
    assert result.matched_rules == ("in_scope_host_default",)


def test_default_never_overrides_conflicts():
    asset, obs = fixture("qa.example", page_title="Production")
    assert classify_environment(asset, [obs], in_scope=True).environment == Environment.UNKNOWN


@pytest.mark.parametrize("attributes,expected", [
    ({"security_headers": {"X-Environment": "UAT"}}, "UAT"),
    ({"page_title": "QA portal"}, "QA"),
    ({"page_title": "QA", "security_headers": {"x-app-environment": "UAT"}}, "Unknown"),
    ({"environment": "QA"}, "Production"),
    ({"page_title": 42, "security_headers": []}, "Production"),
])
def test_root_page_evidence(attributes, expected):
    asset = NodeRef(label="RootDomain", key="bank.example")
    obs = Observation(
        scan_id="t1", source="http_fingerprint", kind="node", label=asset.label, key=asset.key,
        confidence=1, evidence_status="Observed", properties={"attributes": attributes},
        raw_evidence={"type": "http_headers", "payload": attributes},
    )
    result = classify_environment(asset, [obs], in_scope=True)
    assert result.environment == expected
    assert result.evidence_ids == (obs.evidence_id,)
    if expected == "Production":
        assert classify_environment(asset, [obs]).environment == Environment.UNKNOWN
