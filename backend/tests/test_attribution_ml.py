"""Tests for the deterministic attribution baseline.

Run from the ``backend`` directory:

    python -m pytest tests/test_attribution_ml.py -v
"""

from __future__ import annotations

import copy
import json
import pathlib

import pytest

from app.layer3_ai.attribution_ml import (
    AttributionContractError,
    DECISION_INSUFFICIENT,
    DECISION_NOT_OWNED,
    DECISION_OWNED,
    INPUT_CONTRACT,
    RESULT_CONTRACT,
    attribute_asset,
)

FIXTURE_DIR = pathlib.Path(__file__).parent / "golden_suite" / "attribution"

FIXTURE_CASES = [
    "corroborated_ownership",
    "insufficient_evidence",
    "conflicting_evidence",
    "duplicate_observations",
]


def load_fixture(name: str, kind: str) -> dict:
    path = FIXTURE_DIR / "{}.{}.json".format(name, kind)
    return json.loads(path.read_text(encoding="utf-8"))


def observation(
    observation_id: str,
    observation_type: str,
    value: str,
    source: str = "rdap.example-registry",
    source_confidence: float = 1.0,
    evidence_id: str = None,
    evidence_status: str = "Observed",
) -> dict:
    """Build a minimal contract-valid observation for unit-level tests."""
    return {
        "observation_id": observation_id,
        "observation_type": observation_type,
        "value": value,
        "source": source,
        "source_confidence": source_confidence,
        "collected_at": "2026-12-11T02:00:00Z",
        "evidence_ref": {
            "evidence_id": evidence_id or "ev-{}".format(observation_id),
            "artifact_sha256": "0" * 64,
            "artifact_uri": "s3://au-vigilgraph-evidence/test/{}.json".format(
                observation_id
            ),
        },
        "evidence_status": evidence_status,
    }


def request_with(observations: list, **overrides) -> dict:
    payload = {
        "contract_version": INPUT_CONTRACT,
        "request_id": "req-unit",
        "asset": {
            "asset_id": "subdomain:unit.aubank.example",
            "asset_type": "Subdomain",
            "value": "unit.aubank.example",
        },
        "candidate_organisation": {
            "org_id": "org:au-small-finance-bank",
            "name": "AU Small Finance Bank Limited",
            "aliases": ["AU Bank", "AU SFB"],
            "root_domains": ["aubank.example"],
            "asns": ["AS64500"],
            "favicon_mmh3": ["116323821"],
        },
        "observations": observations,
    }
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------------------
# Paired fixtures: the handoff contract itself
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_fixture_pair_matches_expected_output(name):
    """Each .input.json must produce exactly its .expected.json."""
    result = attribute_asset(load_fixture(name, "input"))
    assert result == load_fixture(name, "expected")


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_result_is_always_inferred_and_versioned(name):
    result = attribute_asset(load_fixture(name, "input"))
    assert result["evidence_status"] == "Inferred"
    assert result["contract_version"] == RESULT_CONTRACT
    assert result["score_model"]["rule_set_version"]
    assert result["score_model"]["calibration"] == "uncalibrated_heuristic"


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_function_is_deterministic(name):
    request = load_fixture(name, "input")
    assert attribute_asset(copy.deepcopy(request)) == attribute_asset(
        copy.deepcopy(request)
    )


# ---------------------------------------------------------------------------
# The three handoff scenarios
# ---------------------------------------------------------------------------


def test_corroborated_ownership_is_owned_and_flags_shadow_asset():
    result = attribute_asset(load_fixture("corroborated_ownership", "input"))
    assert result["decision"] == DECISION_OWNED
    assert result["score_model"]["support_score"] >= 0.75
    assert result["score_model"]["conflict_score"] == 0.0
    counted = {
        e["observation_type"] for e in result["supporting_evidence"] if e["counted"]
    }
    assert counted == {"whois_org", "tls_san", "asn"}
    # Attributed at >= 0.75 but absent from the CMDB (proposal 3.1).
    assert result["shadow_asset_candidate"] is True


def test_weak_signals_alone_are_insufficient_not_evidence_against():
    result = attribute_asset(load_fixture("insufficient_evidence", "input"))
    assert result["decision"] == DECISION_INSUFFICIENT
    assert result["conflicting_evidence"] == []
    assert result["score_model"]["conflict_score"] == 0.0
    codes = {r["code"] for r in result["reasons"]}
    assert "supporting_signals_all_weak" in codes
    assert "support_below_ownership_threshold" in codes


def test_conflicting_evidence_is_not_owned_and_distinct_from_insufficient():
    result = attribute_asset(load_fixture("conflicting_evidence", "input"))
    assert result["decision"] == DECISION_NOT_OWNED
    assert result["decision"] != DECISION_INSUFFICIENT
    assert result["score_model"]["conflict_score"] >= 0.6
    conflict_types = {e["observation_type"] for e in result["conflicting_evidence"]}
    assert conflict_types == {"whois_org", "tls_cert_subject_org"}
    assert any(
        r["code"] == "decisive_conflicting_evidence" for r in result["reasons"]
    )


# ---------------------------------------------------------------------------
# Duplicate and repeated observations
# ---------------------------------------------------------------------------


def test_repeated_identical_observations_do_not_raise_confidence():
    single = observation("obs-a", "whois_org", "AU Small Finance Bank Limited")
    copies = [
        dict(single, observation_id="obs-a{}".format(i),
             evidence_ref=dict(single["evidence_ref"], evidence_id="ev-a{}".format(i)))
        for i in range(5)
    ]
    one = attribute_asset(request_with([single]))
    many = attribute_asset(request_with(copies))
    assert (
        one["score_model"]["support_score"] == many["score_model"]["support_score"]
    )
    assert one["decision"] == many["decision"]
    assert len(many["ignored_observations"]) == 4
    assert all(
        i["reason_code"] == "duplicate_observation" and i["duplicate_of"] == "obs-a0"
        for i in many["ignored_observations"]
    )


def test_distinct_observations_of_one_type_count_once():
    """Fifty SAN entries are still one certificate-SAN signal."""
    sans = [
        observation(
            "obs-san-{}".format(i),
            "tls_san",
            "host{}.aubank.example".format(i),
            source="ct.example-log",
        )
        for i in range(5)
    ]
    many = attribute_asset(request_with(sans))
    one = attribute_asset(request_with(sans[:1]))
    assert (
        many["score_model"]["support_score"] == one["score_model"]["support_score"]
    )
    counted = [e for e in many["supporting_evidence"] if e["counted"]]
    assert len(counted) == 1
    assert all(e["weight_contributed"] == 0.0 for e in many["supporting_evidence"] if not e["counted"])


def test_duplicate_fixture_stays_below_threshold():
    result = attribute_asset(load_fixture("duplicate_observations", "input"))
    assert result["decision"] == DECISION_INSUFFICIENT
    assert result["score_model"]["support_score"] == 0.6
    assert any(
        r["code"] == "duplicate_observations_collapsed" for r in result["reasons"]
    )


def test_corroboration_across_distinct_types_does_raise_confidence():
    base = [observation("obs-w", "whois_org", "AU Small Finance Bank Limited")]
    corroborated = base + [
        observation("obs-s", "tls_san", "unit.aubank.example", source="ct.example-log")
    ]
    assert (
        attribute_asset(request_with(corroborated))["score_model"]["support_score"]
        > attribute_asset(request_with(base))["score_model"]["support_score"]
    )


# ---------------------------------------------------------------------------
# Evidence references and traceability
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_every_observation_is_accounted_for_exactly_once(name):
    """No observation may vanish silently: each is supporting, conflicting or ignored."""
    request = load_fixture(name, "input")
    result = attribute_asset(request)
    accounted = (
        [e["observation_id"] for e in result["supporting_evidence"]]
        + [e["observation_id"] for e in result["conflicting_evidence"]]
        + [e["observation_id"] for e in result["ignored_observations"]]
    )
    assert sorted(accounted) == sorted(
        o["observation_id"] for o in request["observations"]
    )


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_evidence_entries_preserve_reference_source_and_confidence(name):
    request = load_fixture(name, "input")
    result = attribute_asset(request)
    by_id = {o["observation_id"]: o for o in request["observations"]}
    for entry in result["supporting_evidence"] + result["conflicting_evidence"]:
        original = by_id[entry["observation_id"]]
        assert entry["evidence_ref"] == original["evidence_ref"]
        assert entry["evidence_ref"]["evidence_id"]
        assert entry["source"] == original["source"]
        assert entry["source_confidence"] == original.get("source_confidence")
        assert entry["collected_at"] == original["collected_at"]
        assert entry["evidence_status"] == original["evidence_status"]


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_reasons_only_cite_real_observations(name):
    request = load_fixture(name, "input")
    result = attribute_asset(request)
    known = {o["observation_id"] for o in request["observations"]}
    for reason in result["reasons"]:
        assert reason["code"]
        assert reason["message"]
        assert set(reason["observation_ids"]) <= known


def test_missing_evidence_reference_is_a_contract_violation():
    bad = observation("obs-x", "whois_org", "AU Small Finance Bank Limited")
    bad["evidence_ref"] = {"artifact_uri": "s3://bucket/thing.json"}
    with pytest.raises(AttributionContractError, match="evidence_id"):
        attribute_asset(request_with([bad]))


def test_unsupported_contract_version_is_rejected():
    with pytest.raises(AttributionContractError, match="major version"):
        attribute_asset(
            request_with([], contract_version="au-vigilgraph.osint-attribution-request/2.0")
        )


# ---------------------------------------------------------------------------
# Scope is not ownership
# ---------------------------------------------------------------------------


def test_scope_membership_alone_never_establishes_ownership():
    request = request_with(
        [observation("obs-m", "scope_manifest_entry", "aubank.example",
                     source="layer0.scope-manifest", evidence_status="Verified")],
        scope_reference={"manifest_id": "manifest-2026-12-10", "in_manifest": True},
    )
    result = attribute_asset(request)
    assert result["decision"] == DECISION_INSUFFICIENT
    assert result["score_model"]["support_score"] == 0.0
    assert result["scope_reference"]["ownership_implication"] == "none"
    assert result["ignored_observations"][0]["reason_code"] == (
        "scope_membership_is_not_ownership"
    )


def test_scope_reference_is_preserved_when_supplied():
    result = attribute_asset(load_fixture("conflicting_evidence", "input"))
    assert result["scope_reference"]["manifest_id"] == "manifest-2026-12-10"
    assert result["scope_reference"]["in_manifest"] is False
    # Out of scope and not owned are independent facts.
    assert result["decision"] == DECISION_NOT_OWNED


def test_shadow_flag_is_unknown_when_cmdb_was_not_consulted():
    result = attribute_asset(load_fixture("duplicate_observations", "input"))
    assert result["shadow_asset_candidate"] is None
