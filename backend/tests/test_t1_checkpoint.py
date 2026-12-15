"""Dev B checkpoint on synthetic inputs, independent of the database."""

import csv
import json
from pathlib import Path

import pytest

from app.layer2_graph.attribution_connector import (
    CandidateProfile, CmdbStatus, build_request, result_to_observations,
)
from app.layer3_ai.attribution_ml import attribute_asset
from app.layer3_ai.env_classifier import classify_environment
from app.layer3_risk.risk_scorer import score_risk
from app.schemas import NodeRef, Observation, ObservationBatch, RiskInputs

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"


def load(name):
    return ObservationBatch.model_validate_json((TWIN / name).read_bytes())


def test_t1_environment_evidence_and_baseline_scores():
    batch = load("snapshot_t1_baseline.json")
    predictions = {}
    for obs in batch.observations:
        if obs.label not in {"RootDomain", "Subdomain"}:
            continue
        asset = NodeRef(label=obs.label, key=obs.key)
        # Scope applies only to this frozen synthetic inventory.
        result = classify_environment(asset, batch.observations, in_scope=True)
        assert result.evidence_ids == (obs.evidence_id,)
        predictions[asset.key] = result.environment
        # Fixed scenario inputs isolate the evidence handoff from graph topology.
        inputs = RiskInputs(exposure=.8, criticality=.6, blast_radius=0, confidence=obs.confidence)
        score = score_risk(inputs, evidence_ids=result.evidence_ids)
        assert score.risk_score == pytest.approx(35 * obs.confidence)
        assert score.evidence_ids == [obs.evidence_id]
    assert predictions == json.loads((TWIN / "labels_t1.json").read_bytes())


def test_apex_uat_header_reaches_baseline_score():
    # The apex has no environment marker in its name and serves the page directly.
    asset = NodeRef(label="RootDomain", key="finbank-demo.internal")
    url = f"https://{asset.key}/"
    headers = {"X-Environment": "UAT"}
    root = Observation(
        scan_id="apex-checkpoint", source="http_fingerprint", kind="node",
        label=asset.label, key=asset.key, confidence=1, evidence_status="Observed",
        properties={"attributes": {"http_status": 200, "security_headers": headers}},
        raw_evidence={"type": "http_headers", "source_url": url, "payload": {
            "requested_url": url, "final_url": url, "redirect_chain": [],
            "status": 200, "headers": headers,
        }},
    )
    evidence_id = root.evidence_id
    result = classify_environment(asset, [root], in_scope=True)
    assert result.environment == "UAT"
    assert result.matched_rules == ("x-environment=uat",)
    assert result.evidence_ids == (evidence_id,)

    inputs = RiskInputs(exposure=.8, criticality=.6, blast_radius=0, confidence=root.confidence)
    score = score_risk(inputs, evidence_ids=result.evidence_ids)
    assert score.evidence_ids == [evidence_id]
    assert score.risk_score == pytest.approx(35)


def test_synthetic_sample_with_unknown_inventory_and_evidence_round_trip():
    sample = load("smoke_batch.json")
    t1 = load("snapshot_t1_baseline.json")
    asset = NodeRef(label="Subdomain", key="uat-api.finbank-demo.internal")
    # This sample predates T1. Its host has no corresponding inventory lookup.
    assert asset.key not in {o.key for o in t1.observations}
    org = next(o for o in t1.observations if o.label == "Organisation")
    root = next(o for o in sample.observations if o.label == "RootDomain")
    candidate = CandidateProfile(org_key=org.key, name=org.properties["name"], root_domains=(root.key,))
    request = build_request(asset, candidate, sample.observations, cmdb=None)
    result = attribute_asset(request.payload)
    assert result["decision"] == "Owned"
    inferred = result_to_observations(result, asset=asset, scan_id=sample.scan_id, inferred_at=root.observed_at)
    assert len(inferred) == 1
    assert root.evidence_id in inferred[0].derived_from
    assert set(inferred[0].derived_from) <= set(request.evidence_by_observation.values())
    env = classify_environment(asset, sample.observations, in_scope=True)
    assert env.environment == "UAT"
    assert set(env.evidence_ids) == {
        o.evidence_id for o in sample.observations
        if o.label == asset.label and o.key == asset.key and o.evidence_status == "Observed"
    }


def test_t1_login_certificate_reaches_attribution():
    batch = load("snapshot_t1_baseline.json")
    asset = NodeRef(label="Subdomain", key="login.finbank-demo.internal")
    with (TWIN / "cmdb_inventory.csv").open(encoding="utf8") as stream:
        inventory = {row["key"] for row in csv.DictReader(stream)}
    assert asset.key in inventory
    org = next(o for o in batch.observations if o.label == "Organisation")
    root = next(o for o in batch.observations if o.label == "RootDomain")
    cert = next(o for o in batch.observations if o.label == "TLSCertificate" and
                asset.key in o.properties.get("sans", []))
    candidate = CandidateProfile(org_key=org.key, name=org.properties["name"], root_domains=(root.key,))
    request = build_request(asset, candidate, [cert], cmdb=CmdbStatus(True, batch.snapshot_id))
    result = attribute_asset(request.payload)
    assert cert.evidence_id in request.evidence_by_observation.values()
    assert result["decision"] == "Insufficient"
    assert not result["shadow_asset_candidate"]
