from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.schemas import (
    AnalystSignoff,
    Applicability,
    ApplicabilityJudgement,
    AttackPath,
    EdgeRef,
    EdgeType,
    EvidenceStatus,
    Finding,
    NodeLabel,
    NodeRef,
    Observation,
    ObservationBatch,
    RiskInputs,
    ScanTriggerRequest,
    ScopeManifest,
    Severity,
    Source,
    canonical_key,
    content_hash,
)

NOW = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
EVIDENCE = {"type": "dns_record", "payload": "uat-api.finbank-demo.internal. 300 IN A 203.0.113.10"}


def node_obs(**overrides):
    data = dict(
        scan_id="scan-1",
        source="dns",
        kind="node",
        label="Subdomain",
        key="UAT-API.FinBank-Demo.internal.",
        properties={"resolves": True},
        raw_evidence=EVIDENCE,
        confidence=0.95,
        evidence_status="Observed",
        observed_at=NOW,
    )
    data.update(overrides)
    return Observation.model_validate(data)


def edge_obs(edge_type, from_label, from_key, to_label, to_key, properties=None):
    return Observation.model_validate(
        dict(
            scan_id="scan-1",
            source="dns",
            kind="edge",
            edge=dict(type=edge_type, from_label=from_label, from_key=from_key, to_label=to_label, to_key=to_key),
            properties=properties or {},
            raw_evidence=EVIDENCE,
            confidence=0.9,
            evidence_status="Observed",
            observed_at=NOW,
        )
    )


def risk_inputs(**overrides):
    data = dict(exposure=0.8, criticality=0.9, vulnerability=0.56, blast_radius=0.6, confidence=0.2)
    data.update(overrides)
    return RiskInputs.model_validate(data)


# --- canonical keys --------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "raw", "expected"),
    [
        (NodeLabel.SUBDOMAIN, "*.Login.FinBank-Demo.internal.", "login.finbank-demo.internal"),
        (NodeLabel.IP_ADDRESS, "2001:0db8:0000::0001", "2001:db8::1"),
        (NodeLabel.ASN, "as13335", "AS13335"),
        (NodeLabel.ASN, 13335, "AS13335"),
        (NodeLabel.TLS_CERTIFICATE, "AB:" * 31 + "AB", "ab" * 32),
        (NodeLabel.VULNERABILITY, "cve-2024-3400", "CVE-2024-3400"),
        (
            NodeLabel.TECHNOLOGY,
            "cpe:2.3:a:F5:nginx:1.18.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
        ),
        (
            NodeLabel.API_ENDPOINT,
            "HTTPS://Api.FinBank-Demo.internal:443/v1/accounts/?page=2#x",
            "https://api.finbank-demo.internal/v1/accounts",
        ),
        (NodeLabel.CLOUD_ASSET, "AWS:s3:FinBank-Statements", "aws:s3:finbank-statements"),
        (NodeLabel.ORGANISATION, "  FinBank   Demo ", "finbank demo"),
        (NodeLabel.SHADOW_ASSET, "203.0.113.10", "203.0.113.10"),
    ],
)
def test_canonical_keys(label, raw, expected):
    assert canonical_key(label, raw) == expected


@pytest.mark.parametrize(
    ("label", "raw"),
    [
        (NodeLabel.SUBDOMAIN, "localhost"),
        (NodeLabel.SUBDOMAIN, "bad host.example.com"),
        (NodeLabel.VULNERABILITY, "CVE-24-1"),
        (NodeLabel.TECHNOLOGY, "cpe:/a:nginx:nginx:1.18"),
        (NodeLabel.TLS_CERTIFICATE, "abc"),
        (NodeLabel.CLOUD_ASSET, "s3-bucket"),
    ],
)
def test_invalid_keys_rejected(label, raw):
    with pytest.raises(ValueError):
        canonical_key(label, raw)


# --- observations ----------------------------------------------------------


def test_node_observation_normalises_key_and_hashes_evidence():
    obs = node_obs()
    assert obs.key == "uat-api.finbank-demo.internal"
    assert obs.evidence_id == content_hash(EVIDENCE["payload"])


def test_unknown_property_rejected():
    with pytest.raises(ValidationError):
        node_obs(properties={"resolve": True})


def test_attributes_escape_hatch_allowed():
    assert node_obs(properties={"attributes": {"waf_vendor_guess": "akamai"}}).properties


def test_tampered_evidence_hash_rejected():
    with pytest.raises(ValidationError):
        node_obs(raw_evidence={**EVIDENCE, "content_hash": "0" * 64})


def test_llm_output_must_stay_inferred_and_cite_inputs():
    with pytest.raises(ValidationError):
        node_obs(source="llm", evidence_status="Verified", derived_from=["e1"])
    with pytest.raises(ValidationError):
        node_obs(source="llm", evidence_status="Inferred")
    obs = node_obs(
        source="llm",
        evidence_status="Inferred",
        derived_from=["e1"],
        properties={"environment": "UAT", "environment_confidence": 0.8},
        raw_evidence={"type": "model_output", "payload": {"environment": "UAT"}},
    )
    assert obs.evidence_status is EvidenceStatus.INFERRED


def test_passive_source_cannot_claim_verified():
    with pytest.raises(ValidationError):
        node_obs(source="crt_sh", evidence_status="Verified")


def test_allowed_edge_and_key_normalisation():
    obs = edge_obs("RESOLVES_TO", "Subdomain", "API.finbank-demo.internal", "IPAddress", "203.0.113.10",
                   {"record_type": "A"})
    assert obs.edge.from_key == "api.finbank-demo.internal"
    assert obs.edge.type is EdgeType.RESOLVES_TO


def test_node_properties_keep_validated_values():
    obs = node_obs(properties={"http_status": "200", "environment": "UAT"})
    assert obs.properties == {"http_status": 200, "environment": "UAT"}
    assert type(obs.properties["http_status"]) is int


def test_node_properties_round_trip_json():
    obs = node_obs(label="TLSCertificate", key="ab" * 32,
                   properties={"not_after": "2027-01-01T00:00:00Z", "pqc_status": "classical_only"})
    assert obs.properties == {"not_after": "2027-01-01T00:00:00Z", "pqc_status": "classical_only"}
    assert Observation.model_validate_json(obs.model_dump_json()) == obs


def test_edge_properties_keep_validated_values():
    obs = edge_obs("RESOLVES_TO", "Subdomain", "api.finbank-demo.internal", "IPAddress", "203.0.113.10",
                   {"record_type": "A", "ttl": "60"})
    assert obs.properties == {"record_type": "A", "ttl": 60}
    assert type(obs.properties["ttl"]) is int
    assert Observation.model_validate_json(obs.model_dump_json()) == obs


def test_disallowed_edge_rejected():
    with pytest.raises(ValidationError):
        edge_obs("RESOLVES_TO", "Vulnerability", "CVE-2024-3400", "IPAddress", "203.0.113.10")


def test_fourth_party_dependency_allowed():
    obs = edge_obs("DEPENDS_ON", "ThirdPartyVendor", "chatwidget.example", "ThirdPartyVendor", "cdn.example")
    assert obs.edge.to_key == "cdn.example"


def test_batch_rejects_foreign_scan_ids():
    with pytest.raises(ValidationError):
        ObservationBatch(scan_id="scan-2", organisation="FinBank", taken_at=NOW, observations=[node_obs()])


# --- risk inputs and findings ---------------------------------------------


def test_kev_floor_must_match_kev_flag():
    with pytest.raises(ValidationError):
        risk_inputs(kev_listed=True)
    with pytest.raises(ValidationError):
        risk_inputs(kev_floor=0.5)
    assert risk_inputs(kev_listed=True, kev_floor=0.9).kev_floor == 0.9


def finding(**overrides):
    data = dict(
        finding_id="f-1",
        scan_id="scan-1",
        type="vulnerability",
        title="PAN-OS GlobalProtect command injection",
        asset=NodeRef(label="Subdomain", key="vpn.finbank-demo.internal"),
        cve_id="CVE-2024-3400",
        risk_score=27.0,
        risk_inputs=risk_inputs(kev_listed=True, kev_floor=0.9),
        evidence_ids=["e1"],
        confidence=0.2,
        evidence_status="Inferred",
        first_seen=NOW,
        last_seen=NOW,
    )
    data.update(overrides)
    return Finding.model_validate(data)


def test_severity_derived_from_score():
    assert finding(risk_score=81.5).severity is Severity.CRITICAL
    assert finding().severity is Severity.LOW


def test_kev_finding_cannot_score_below_floor():
    with pytest.raises(ValidationError):
        finding(risk_score=16.3)


def test_finding_requires_evidence():
    with pytest.raises(ValidationError):
        finding(evidence_ids=[])


VERDICT = dict(verdict="not_applies", rationale="Host runs Linux; CVE requires PAN-OS.", confidence=0.9)


def signoff(**overrides):
    data = dict(signoff_id="s-1", finding_id="f-1", action="suppress", analyst_id="analyst-7",
                reason="Confirmed host is not PAN-OS.", signed_at=NOW, audit_event_id="audit-42")
    data.update(overrides)
    return AnalystSignoff.model_validate(data)


def test_llm_output_schema_cannot_carry_approval():
    props = ApplicabilityJudgement.model_json_schema()["properties"]
    assert set(props) == {"verdict", "rationale", "preconditions_checked", "confidence"}
    with pytest.raises(ValidationError):
        ApplicabilityJudgement.model_validate({**VERDICT, "analyst_signoff": "analyst-7"})
    with pytest.raises(ValidationError):
        Applicability.model_validate({**VERDICT, "analyst_signoff": "analyst-7"})


def test_kev_suppression_requires_separate_analyst_signoff():
    applicability = Applicability.model_validate(VERDICT)
    with pytest.raises(ValidationError):
        finding(status="suppressed", applicability=applicability)
    with pytest.raises(ValidationError):
        finding(status="suppressed", applicability=applicability, signoff=signoff(action="accept_risk"))
    with pytest.raises(ValidationError):
        finding(status="suppressed", applicability=applicability, signoff=signoff(finding_id="f-other"))
    ok = finding(status="suppressed", applicability=applicability, signoff=signoff())
    assert ok.status == "suppressed"


def test_non_kev_suppression_needs_only_verdict():
    plain = risk_inputs(confidence=0.9)
    assert finding(risk_inputs=plain, status="suppressed", applicability=Applicability.model_validate(VERDICT))


def test_risk_acceptance_requires_signoff():
    with pytest.raises(ValidationError):
        finding(status="accepted")
    assert finding(status="accepted", signoff=signoff(action="accept_risk"))


def test_attack_path_shape():
    vendor = NodeRef(label="ThirdPartyVendor", key="widgets.example")
    host = NodeRef(label="Subdomain", key="login.finbank-demo.internal")
    edge = EdgeRef(type="LOADS_SCRIPT", from_label="Subdomain", from_key=host.key,
                   to_label="ThirdPartyVendor", to_key=vendor.key)
    path = AttackPath(path_id="p1", scan_id="scan-1", entry=vendor, target=host, nodes=[vendor, host],
                      edges=[edge], pattern="fourth_party_script", risk_score=70)
    assert path.target == host
    with pytest.raises(ValidationError):
        AttackPath(path_id="p1", scan_id="scan-1", entry=vendor, target=host, nodes=[vendor, host],
                   edges=[], pattern="x", risk_score=70)


# --- scope -----------------------------------------------------------------


def manifest(**overrides):
    data = dict(
        manifest_id="m-1",
        organisation="FinBank Demo",
        root_domains=["FinBank-Demo.internal", "finbank-demo.internal"],
        cidrs=["203.0.113.0/24", "198.51.100.7/32"],
        asns=["as64500"],
        verification_domains=["finbank-demo.internal"],
        authorised_by="Hackathon organisers",
        issued_at=NOW,
        expires_at=NOW + timedelta(days=10),
    )
    data.update(overrides)
    return ScopeManifest.model_validate(data)


def test_manifest_normalises_scope():
    m = manifest()
    assert m.root_domains == ["finbank-demo.internal"]
    assert m.cidrs == ["198.51.100.7/32", "203.0.113.0/24"]
    assert m.asns == ["AS64500"]


def test_manifest_rejects_cidr_with_host_bits():
    with pytest.raises(ValidationError):
        manifest(cidrs=["192.0.2.17/24"])


@pytest.mark.parametrize("field", ["verification_hosts", "verification_domains", "root_domains"])
def test_manifest_rejects_wildcards(field):
    with pytest.raises(ValidationError):
        manifest(**{field: ["*.finbank-demo.internal"]})


def test_manifest_forbids_write_methods():
    with pytest.raises(ValidationError):
        manifest(allowed_methods=["GET", "POST"])


def test_manifest_signing_payload_is_deterministic():
    assert manifest().signing_payload() == manifest(root_domains=["finbank-demo.internal"]).signing_payload()


def test_scan_trigger_twin_rules():
    with pytest.raises(ValidationError):
        ScanTriggerRequest(manifest_id="m-1", mode="twin")
    assert ScanTriggerRequest(manifest_id="m-1", mode="twin", twin_snapshot="snapshot_t1_baseline.json")
    assert Source("twin") is Source.TWIN
