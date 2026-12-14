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
    "duplicate_mixed_confidence",
    "vendor_hosted_asset",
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


def test_vendor_operated_endpoint_stays_owned_and_keeps_the_vendor_evidence():
    """A vendor's certificate subject must not override the bank's registrant."""
    result = attribute_asset(load_fixture("vendor_hosted_asset", "input"))
    assert result["decision"] == DECISION_OWNED
    assert result["score_model"]["conflict_score"] < 0.6
    # The vendor observation is kept, not discarded.
    vendor = [
        e
        for e in result["conflicting_evidence"]
        if e["observation_type"] == "tls_cert_subject_org"
    ]
    assert len(vendor) == 1
    assert vendor[0]["value"] == "Fabrikam Payment Services Private Limited"
    assert any(
        r["code"] == "non_decisive_conflicting_evidence" for r in result["reasons"]
    )


def test_certificate_subject_alone_cannot_reject_ownership():
    result = attribute_asset(
        request_with(
            [
                observation(
                    "obs-cert",
                    "tls_cert_subject_org",
                    "Fabrikam Payment Services Private Limited",
                    source="ct.example-log",
                )
            ]
        )
    )
    assert result["decision"] == DECISION_INSUFFICIENT
    assert result["decision"] != DECISION_NOT_OWNED
    assert result["score_model"]["conflict_score"] == 0.3
    assert len(result["conflicting_evidence"]) == 1


def test_certificate_subject_plus_registrant_mismatch_does_reject():
    result = attribute_asset(
        request_with(
            [
                observation("obs-cert", "tls_cert_subject_org",
                            "Fabrikam Payment Services Private Limited",
                            source="ct.example-log"),
                observation("obs-whois", "whois_org", "Fabrikam Payment Services"),
            ]
        )
    )
    assert result["decision"] == DECISION_NOT_OWNED
    assert result["score_model"]["conflict_score"] >= 0.6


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


def test_strongest_duplicate_wins_in_either_order():
    """Reordering duplicates of differing confidence must not flip the decision."""
    weak = observation("obs-weak", "whois_org", "AU Small Finance Bank Limited",
                       source_confidence=0.2)
    strong = observation("obs-strong", "whois_org", "AU Small Finance Bank Limited",
                         source_confidence=1.0)
    san = observation("obs-san", "tls_san", "unit.aubank.example",
                      source="ct.example-log")

    weak_first = attribute_asset(request_with([weak, strong, san]))
    strong_first = attribute_asset(request_with([strong, weak, san]))

    assert weak_first["decision"] == strong_first["decision"] == DECISION_OWNED
    assert weak_first["score_model"]["support_score"] == pytest.approx(0.9)
    assert (
        weak_first["score_model"]["support_score"]
        == strong_first["score_model"]["support_score"]
    )
    for result in (weak_first, strong_first):
        counted = {
            e["observation_id"] for e in result["supporting_evidence"] if e["counted"]
        }
        assert counted == {"obs-strong", "obs-san"}
        assert [
            i["duplicate_of"]
            for i in result["ignored_observations"]
            if i["reason_code"] == "duplicate_observation"
        ] == ["obs-strong"]


def test_verified_duplicate_outranks_observed_at_equal_weight():
    observed = observation("obs-zzz", "whois_org", "AU Small Finance Bank Limited")
    verified = observation("obs-aaa", "whois_org", "AU Small Finance Bank Limited",
                           evidence_status="Verified")
    for order in ([observed, verified], [verified, observed]):
        result = attribute_asset(request_with(order))
        counted = [
            e["observation_id"] for e in result["supporting_evidence"] if e["counted"]
        ]
        assert counted == ["obs-aaa"]


@pytest.mark.parametrize("name", FIXTURE_CASES)
def test_reversing_observation_order_changes_nothing(name):
    request = load_fixture(name, "input")
    reversed_request = copy.deepcopy(request)
    reversed_request["observations"] = list(reversed(request["observations"]))

    original = attribute_asset(request)
    flipped = attribute_asset(reversed_request)

    assert original["decision"] == flipped["decision"]
    assert original["score_model"] == flipped["score_model"]
    assert original["shadow_asset_candidate"] == flipped["shadow_asset_candidate"]
    counted = lambda r: sorted(  # noqa: E731
        e["observation_id"]
        for e in r["supporting_evidence"] + r["conflicting_evidence"]
        if e["counted"]
    )
    assert counted(original) == counted(flipped)


def test_mixed_confidence_fixture_counts_the_verified_copy():
    result = attribute_asset(load_fixture("duplicate_mixed_confidence", "input"))
    assert result["decision"] == DECISION_OWNED
    counted = [e["observation_id"] for e in result["supporting_evidence"] if e["counted"]]
    assert counted == ["obs-0603", "obs-0604"]
    assert all(
        i["duplicate_of"] == "obs-0603"
        for i in result["ignored_observations"]
        if i["reason_code"] == "duplicate_observation"
    )


def test_repeated_observation_id_with_different_content_is_rejected():
    first = observation("obs-dup", "whois_org", "AU Small Finance Bank Limited")
    second = observation("obs-dup", "whois_org", "Contoso Hosting Limited")
    with pytest.raises(AttributionContractError, match="reuses observation_id"):
        attribute_asset(request_with([first, second]))


def test_reused_id_carrying_a_different_evidence_reference_is_rejected():
    """One id must mean one record, evidence_ref included.

    Type, value and source all agree here, so a dedup-key-only check would
    pass these and then let input order decide which evidence_ref the result
    cites.
    """
    first = observation("obs-dup", "whois_org", "AU Small Finance Bank Limited",
                        evidence_id="ev-A")
    second = observation("obs-dup", "whois_org", "AU Small Finance Bank Limited",
                         evidence_id="ev-B")
    with pytest.raises(AttributionContractError, match="reuses observation_id"):
        attribute_asset(request_with([first, second]))
    with pytest.raises(AttributionContractError, match="reuses observation_id"):
        attribute_asset(request_with([second, first]))


def test_reused_id_is_rejected_even_for_an_unknown_observation_type():
    """Identity is policed before the type is dispatched on."""
    unknown = observation("obs-dup", "crystal_ball", "something new")
    known = observation("obs-dup", "whois_org", "Contoso Hosting Limited")
    with pytest.raises(AttributionContractError, match="reuses observation_id"):
        attribute_asset(request_with([unknown, known]))


def test_reused_id_is_rejected_when_only_the_timestamp_differs():
    first = observation("obs-dup", "whois_org", "AU Small Finance Bank Limited")
    second = dict(first, collected_at="2026-12-11T09:00:00Z")
    with pytest.raises(AttributionContractError, match="reuses observation_id"):
        attribute_asset(request_with([first, second]))


def test_byte_identical_replay_of_an_id_is_accepted_and_collapsed():
    replayed = observation("obs-dup", "whois_org", "AU Small Finance Bank Limited")
    result = attribute_asset(request_with([replayed, copy.deepcopy(replayed)]))
    assert result["score_model"]["support_score"] == 0.6
    assert [i["reason_code"] for i in result["ignored_observations"]] == [
        "duplicate_observation"
    ]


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


@pytest.mark.parametrize(
    "bad_confidence",
    [True, False, "0.9", "abc", "", [], {}, float("nan"), float("inf"), 1.5, -0.1],
    ids=[
        "true", "false", "numeric-string", "non-numeric-string", "empty-string",
        "list", "dict", "nan", "inf", "above-one", "below-zero",
    ],
)
def test_source_confidence_must_be_a_json_number_in_range(bad_confidence):
    """Malformed values must surface as contract errors, never TypeError.

    ``True`` would otherwise read as 1.0 and ``"0.9"`` as 0.9, so a producer
    emitting the wrong JSON type would be silently scored instead of caught.
    """
    bad = dict(
        observation("obs-c", "whois_org", "AU Small Finance Bank Limited"),
        source_confidence=bad_confidence,
    )
    with pytest.raises(AttributionContractError, match="source_confidence"):
        attribute_asset(request_with([bad]))


@pytest.mark.parametrize("good_confidence", [0, 1, 0.0, 1.0, 0.75, None])
def test_source_confidence_accepts_json_numbers_and_absence(good_confidence):
    good = dict(
        observation("obs-c", "whois_org", "AU Small Finance Bank Limited"),
        source_confidence=good_confidence,
    )
    result = attribute_asset(request_with([good]))
    expected = 0.6 if good_confidence is None else round(0.6 * good_confidence, 6)
    assert result["score_model"]["support_score"] == pytest.approx(expected)


@pytest.mark.parametrize(
    "field", ["observation_id", "observation_type", "value", "source", "collected_at"]
)
def test_string_typed_observation_fields_reject_other_json_types(field):
    bad = dict(
        observation("obs-t", "whois_org", "AU Small Finance Bank Limited"),
        **{field: {"nested": "object"}},
    )
    with pytest.raises(AttributionContractError, match="must be a string"):
        attribute_asset(request_with([bad]))


@pytest.mark.parametrize(
    "org_overrides, expected",
    [
        ({"org_id": 17}, "org_id must be a string"),
        ({"name": ["AU Bank"]}, "name must be a string"),
        ({"aliases": ["AU Bank", 7]}, r"aliases\[1\] must be a string"),
        ({"root_domains": "aubank.example"}, "root_domains must be a list"),
    ],
)
def test_candidate_organisation_fields_are_type_checked(org_overrides, expected):
    request = request_with([])
    request["candidate_organisation"].update(org_overrides)
    with pytest.raises(AttributionContractError, match=expected):
        attribute_asset(request)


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


def test_incomplete_cmdb_lookup_is_rejected_not_read_as_a_miss():
    """A missing 'matched' must never manufacture a shadow-asset finding."""
    owning = [
        observation("obs-w", "whois_org", "AU Small Finance Bank Limited"),
        observation("obs-s", "tls_san", "unit.aubank.example", source="ct.example-log"),
    ]
    with pytest.raises(AttributionContractError, match="explicit boolean"):
        attribute_asset(request_with(owning, cmdb_lookup={"performed": True}))


def test_cmdb_lookup_requires_boolean_performed():
    with pytest.raises(AttributionContractError, match="boolean 'performed'"):
        attribute_asset(request_with([], cmdb_lookup={"matched": False}))


def test_shadow_flag_requires_an_explicit_inventory_miss():
    owning = [
        observation("obs-w", "whois_org", "AU Small Finance Bank Limited"),
        observation("obs-s", "tls_san", "unit.aubank.example", source="ct.example-log"),
    ]
    matched = attribute_asset(
        request_with(owning, cmdb_lookup={"performed": True, "matched": True})
    )
    missed = attribute_asset(
        request_with(owning, cmdb_lookup={"performed": True, "matched": False})
    )
    not_attempted = attribute_asset(
        request_with(owning, cmdb_lookup={"performed": False})
    )
    assert matched["decision"] == DECISION_OWNED
    assert matched["shadow_asset_candidate"] is False
    assert missed["shadow_asset_candidate"] is True
    assert not_attempted["shadow_asset_candidate"] is None


def test_related_company_is_not_an_alias():
    result = attribute_asset(request_with([observation("o1", "cmdb_entry", "AU Bank Foundation")]))
    assert result["decision"] == "NotOwned"
    assert attribute_asset(request_with([observation("o2", "cmdb_entry", "AU Bank")]))["decision"] == "Owned"


@pytest.mark.parametrize("field", ["asns", "favicon_mmh3"])
@pytest.mark.parametrize("bad", ["64500", 64500, [64500]])
def test_scalar_profile_fields_rejected(field, bad):
    req = request_with([])
    req["candidate_organisation"][field] = bad
    with pytest.raises(AttributionContractError, match=field):
        attribute_asset(req)


@pytest.mark.parametrize("candidate,observed,expected", [
    ("Caf\u00e9 Bank", "Cafe\u0301 Bank Limited", "Owned"),
    ("\u0915\u093e Bank", "\u0915\u093f Bank", "NotOwned"),
    ("\u6771\u4eac Bank", "\u5927\u962a Bank", "NotOwned"),
    ("\u6771\u4eac", "\u6771\u4eac", "Owned"),
])
def test_multilingual_identity(candidate, observed, expected):
    req = request_with([observation("o1", "cmdb_entry", observed)])
    req["candidate_organisation"] = {"org_id": "org:fixture", "name": candidate}
    assert attribute_asset(req)["decision"] == expected
