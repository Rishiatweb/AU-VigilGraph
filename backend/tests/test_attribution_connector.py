"""ADR-006: graph observations <-> attribution contract."""

from datetime import datetime, timedelta, timezone

import pytest

from app.layer2_graph.attribution_connector import (
    CandidateProfile,
    CmdbStatus,
    ScopeReference,
    build_request,
    result_to_observations,
)
from app.schemas import NodeLabel, NodeRef, Observation, ScopeManifest

NOW = datetime(2026, 12, 13, 2, 3, 14, tzinfo=timezone.utc)
SCAN = "scan-t1"
ASSET = NodeRef(label=NodeLabel.SUBDOMAIN, key="api.finbank-demo.example")
CANDIDATE = CandidateProfile(
    org_key="finbank demo",
    name="FinBank Demo Limited",
    aliases=("FinBank",),
    root_domains=("finbank-demo.example",),
    asns=("AS64500",),
)
RDAP_PAYLOAD = {"objectClassName": "domain", "ldhName": "finbank-demo.example",
                "entities": [{"roles": ["registrant"], "org": "FinBank Demo Limited"}]}


def obs(**kw):
    base = dict(scan_id=SCAN, confidence=0.9, evidence_status="Observed", observed_at=NOW)
    return Observation.model_validate({**base, **kw})


RDAP = obs(
    observation_id="11111111-1111-1111-1111-111111111111",
    source="rdap", kind="node", label="RootDomain", key="finbank-demo.example",
    properties={"registrant_org": "FinBank Demo Limited"}, confidence=0.95,
    raw_evidence={"type": "rdap_record", "payload": RDAP_PAYLOAD,
                  "source_url": "https://rdap.example-registry.test/domain/finbank-demo.example"},
)
CERT = obs(
    observation_id="22222222-2222-2222-2222-222222222222",
    source="crt_sh", kind="node", label="TLSCertificate", key="ab" * 32,
    properties={"sans": ["api.finbank-demo.example", "www.finbank-demo.example"],
                "subject_org": "FinBank Demo Limited", "issuer_tier": "OV"},
    raw_evidence={"type": "ct_log_entry", "payload": {"id": 42}},
)
ANNOUNCE = obs(
    observation_id="33333333-3333-3333-3333-333333333333",
    source="bgp_asn", kind="edge",
    edge={"type": "ANNOUNCED_BY", "from_label": "IPAddress", "from_key": "203.0.113.10",
          "to_label": "ASN", "to_key": "AS64500"},
    raw_evidence={"type": "bgp_record", "payload": "203.0.113.0/24 AS64500"},
)
CNAME_OTHER_ASSET = obs(
    observation_id="44444444-4444-4444-4444-444444444444",
    source="dns", kind="edge",
    edge={"type": "CNAME_DELEGATES", "from_label": "Subdomain", "from_key": "www.finbank-demo.example",
          "to_label": "ThirdPartyVendor", "to_key": "cdn.example"},
    raw_evidence={"type": "dns_record", "payload": "www CNAME cdn.example."},
)
LLM_GUESS = obs(
    observation_id="55555555-5555-5555-5555-555555555555",
    source="llm", kind="node", label="RootDomain", key="finbank-demo.example",
    properties={"registrant_org": "Someone Else"}, evidence_status="Inferred", derived_from=["x"],
    raw_evidence={"type": "model_output", "payload": {"guess": 1}},
)
RELATED = [CERT, LLM_GUESS, RDAP, ANNOUNCE, CNAME_OTHER_ASSET]


def request(cmdb=CmdbStatus(matched=False, snapshot_id="cmdb-1"), **kw):
    return build_request(ASSET, CANDIDATE, RELATED, cmdb=cmdb, collection_run_id=SCAN, **kw)


def by_type(payload):
    return {o["observation_type"]: o for o in payload["observations"]}


def test_request_maps_signals_and_keeps_evidence_ids():
    req = request()
    p = req.payload
    assert p["contract_version"] == "au-vigilgraph.osint-attribution-request/1.0"
    assert p["asset"] == {"asset_id": "Subdomain:api.finbank-demo.example", "asset_type": "Subdomain",
                          "value": "api.finbank-demo.example"}
    assert p["candidate_organisation"]["org_id"] == "Organisation:finbank demo"
    types = sorted(o["observation_type"] for o in p["observations"])
    assert types == ["asn", "tls_cert_subject_org", "tls_san", "tls_san", "whois_org"]
    whois = by_type(p)["whois_org"]
    assert whois["value"] == "FinBank Demo Limited"
    assert whois["source"] == "rdap:rdap.example-registry.test"
    assert whois["source_confidence"] == 0.95
    assert whois["collected_at"] == "2026-12-13T02:03:14Z"
    assert whois["evidence_ref"]["evidence_id"] == RDAP.evidence_id
    assert req.evidence_by_observation[whois["observation_id"]] == RDAP.evidence_id


def test_request_is_order_independent_and_ids_unique():
    a = request().payload
    b = build_request(ASSET, CANDIDATE, list(reversed(RELATED)), cmdb=CmdbStatus(False, "cmdb-1"),
                      collection_run_id=SCAN).payload
    assert a == b
    ids = [o["observation_id"] for o in a["observations"]]
    assert len(ids) == len(set(ids))


def test_reasoning_outputs_and_unrelated_cnames_are_not_sent():
    values = [o["value"] for o in request().payload["observations"]]
    assert "Someone Else" not in values
    assert "cdn.example" not in values


def test_dv_certificate_subject_org_not_sent():
    dv = CERT.model_copy(update={"properties": {**CERT.properties, "issuer_tier": "DV"}})
    req = build_request(ASSET, CANDIDATE, [dv], cmdb=None)
    assert "tls_cert_subject_org" not in by_type(req.payload)


def test_unknown_cmdb_status_is_omitted_not_false():
    assert CmdbStatus.from_in_cmdb(None) is None
    p = request(cmdb=None).payload
    assert "cmdb_lookup" not in p
    assert request().payload["cmdb_lookup"] == {"performed": True, "matched": False, "cmdb_snapshot_id": "cmdb-1"}


def test_scope_travels_as_reference_only():
    manifest = ScopeManifest(manifest_id="m-1", organisation="FinBank", root_domains=["finbank-demo.example"],
                             authorised_by="organisers", issued_at=NOW, expires_at=NOW + timedelta(days=5))
    p = request(scope=ScopeReference(manifest, "f" * 64, True)).payload
    assert p["scope_reference"] == {"manifest_id": "m-1", "manifest_sha256": "f" * 64, "in_manifest": True}
    assert all(o["observation_type"] != "scope_manifest_entry" for o in p["observations"])


def fake_result(decision="Owned", shadow=True, model_version=None):
    return {
        "contract_version": "au-vigilgraph.ml-attribution-result/1.0",
        "asset": {"asset_id": "Subdomain:api.finbank-demo.example"},
        "decision": decision,
        "evidence_status": "Inferred",
        "score_model": {"support_score": 0.96, "conflict_score": 0.0, "model_version": model_version},
        "reasons": [{"code": "c", "message": "3 independent signal types support the candidate.",
                     "observation_ids": []}],
        "supporting_evidence": [{"evidence_ref": {"evidence_id": RDAP.evidence_id}}],
        "conflicting_evidence": [],
        "ignored_observations": [],
        "shadow_asset_candidate": shadow,
    }


def test_result_becomes_inferred_observations_with_shadow_overlay():
    out = result_to_observations(fake_result(), asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    assert [o.label for o in out] == [NodeLabel.SUBDOMAIN, NodeLabel.SHADOW_ASSET]
    assert all(o.evidence_status == "Inferred" and o.source == "rule" for o in out)
    assert all(o.derived_from == [RDAP.evidence_id] for o in out)
    assert out[0].properties == {"attribution_decision": "Owned", "attribution_score": 0.96}
    assert out[1].properties["in_cmdb"] is False


def test_null_shadow_candidate_adds_no_overlay():
    out = result_to_observations(fake_result(shadow=None), asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    assert [o.label for o in out] == [NodeLabel.SUBDOMAIN]
    assert "in_cmdb" not in out[0].properties


def test_trained_model_results_are_tagged_ml():
    out = result_to_observations(fake_result(model_version="lgbm-1"), asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    assert out[0].source == "ml"


def test_result_for_other_asset_rejected():
    bad = fake_result()
    bad["asset"]["asset_id"] = "Subdomain:other.example"
    with pytest.raises(ValueError):
        result_to_observations(bad, asset=ASSET, scan_id=SCAN, inferred_at=NOW)


def test_rdap_record_traces_to_whois_org_result():
    """End-to-end trace through Dev B's attribution baseline, once it is on this branch."""
    attribution_ml = pytest.importorskip("app.layer3_ai.attribution_ml")
    if not hasattr(attribution_ml, "attribute_asset"):
        pytest.skip("attribution baseline not merged yet")
    req = request()
    result = attribution_ml.attribute_asset(req.payload)
    whois = [e for e in result["supporting_evidence"] if e["observation_type"] == "whois_org"]
    assert len(whois) == 1
    assert whois[0]["evidence_ref"]["evidence_id"] == RDAP.evidence_id
    assert req.evidence_by_observation[whois[0]["observation_id"]] == RDAP.evidence_id
    assert result["decision"] == "Owned"
    assert result["shadow_asset_candidate"] is True
    unknown = attribution_ml.attribute_asset(request(cmdb=None).payload)
    assert unknown["shadow_asset_candidate"] is None
    back = result_to_observations(result, asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    assert RDAP.evidence_id in back[0].derived_from


def test_replaying_a_result_reproduces_identical_observations():
    first = result_to_observations(fake_result(), asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    retry = result_to_observations(fake_result(), asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    assert first == retry
    assert all(o.observed_at == NOW for o in first)
    assert len({o.observation_id for o in first}) == 2


def test_output_ids_differ_by_scan_and_result():
    base = result_to_observations(fake_result(), asset=ASSET, scan_id=SCAN, inferred_at=NOW)
    other_scan = result_to_observations(fake_result(), asset=ASSET, scan_id="scan-t2", inferred_at=NOW)
    other_result = result_to_observations(fake_result(decision="Disputed"), asset=ASSET, scan_id=SCAN,
                                          inferred_at=NOW)
    ids = {o.observation_id for o in base}
    assert ids.isdisjoint(o.observation_id for o in other_scan)
    assert ids.isdisjoint(o.observation_id for o in other_result)
