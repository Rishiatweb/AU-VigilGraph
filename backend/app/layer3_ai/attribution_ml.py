"""Deterministic ownership-attribution baseline (UC4 Task 1, proposal 3.1).

This module is the ML-side half of the OSINT -> ML contract. It takes a single
candidate asset, a single candidate organisation, and a list of OSINT
observations, and returns an ownership inference with a traceable evidence
chain.

Scope of this module
--------------------
Evidence processing only. It performs no network access, no collection, no
model training, no graph persistence and no risk scoring. It is pure and
offline: the same request always produces the same result, and no wall-clock
value is read, so results can be compared byte-for-byte against fixtures.

Epistemic provenance (proposal 2.2)
-----------------------------------
Input observations carry their own ``evidence_status`` (``Observed``,
``Inferred`` or ``Verified``). The conclusion this module produces is a
deterministic rule output, so its ``evidence_status`` is always ``Inferred``.

Collection scope is not ownership
---------------------------------
Presence in the signed target manifest means the operator is authorised to
look at an asset. It says nothing about who owns it. The manifest reference is
echoed into the result for traceability, and any observation of type
``scope_manifest_entry`` is discarded from scoring with an explicit reason.

Replacing the baseline with a model
-----------------------------------
``attribute_asset`` is the only entry point and it is contract-in /
contract-out. A trained model (proposal 4.1 names LightGBM plus
sentence-transformer embeddings) can replace :func:`_score_observations`
without changing either contract; it would populate
``score_model.model_version`` and leave ``rule_set_version`` as the
feature-extraction version.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------
# Contract identifiers
# --------------------------------------------------------------------------

INPUT_CONTRACT = "au-vigilgraph.osint-attribution-request/1.0"
RESULT_CONTRACT = "au-vigilgraph.ml-attribution-result/1.0"
RULE_SET_VERSION = "attribution-rules/1.1.1"
MODEL_VERSION: Optional[str] = None  # no trained model in the baseline

SUPPORTED_INPUT_MAJOR = 1

# --------------------------------------------------------------------------
# Decision thresholds
# --------------------------------------------------------------------------

#: Proposal 3.1 gates automatic attribution (and shadow-asset tagging) at 0.75.
OWNERSHIP_THRESHOLD = 0.75

#: A conflict at or above this value is treated as evidence *against* ownership
#: rather than as mere absence of evidence. 0.60 is the weight of a single
#: strong contradicting signal, so one authoritative mismatch is decisive.
CONFLICT_THRESHOLD = 0.60

DECISION_OWNED = "Owned"
DECISION_NOT_OWNED = "NotOwned"
DECISION_INSUFFICIENT = "Insufficient"
DECISION_DISPUTED = "Disputed"

EVIDENCE_STATUSES = ("Observed", "Inferred", "Verified")

#: An observation that is itself an inference is trusted less than a captured
#: artifact. Verified and Observed records are taken at face value.
STATUS_MULTIPLIER = {"Observed": 1.0, "Verified": 1.0, "Inferred": 0.5}

#: Tie-break order when two records describe the same observation. Verified
#: beats Observed beats Inferred; see :func:`_preferred`.
STATUS_RANK = {"Verified": 2, "Observed": 1, "Inferred": 0}

# Matcher outcomes.
SUPPORT = "support"
CONFLICT = "conflict"
NEUTRAL = "neutral"
UNINFORMATIVE = "uninformative"

TIER_STRONG = "strong"
TIER_MODERATE = "moderate"
TIER_WEAK = "weak"
TIER_NONE = "none"


class AttributionContractError(ValueError):
    """The request does not satisfy the OSINT -> ML input contract."""


# --------------------------------------------------------------------------
# Normalisation helpers
# --------------------------------------------------------------------------

#: Corporate suffixes dropped before comparing organisation names. "bank" and
#: other business words are deliberately kept: they carry identity here.
_ORG_SUFFIXES = frozenset(
    """ltd ltda limited inc incorporated llc llp lp plc pvt private corp
    corporation co company sa nv bv gmbh ag srl spa pte holdings holding
    group international intl""".split()
)

#: Values a registry returns instead of a registrant. These neither support nor
#: contradict ownership; treating them as a mismatch would manufacture conflict.
_REDACTION_MARKERS = (
    "redacted",
    "privacy",
    "whoisguard",
    "domains by proxy",
    "data protected",
    "not disclosed",
    "withheld",
    "gdpr",
    "statutory masking",
    "contact privacy",
)

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def _normalise_org(value: str) -> str:
    """Lowercase, strip punctuation and corporate suffixes, collapse spaces."""
    tokens = [t for t in _NON_ALNUM.sub(" ", value.lower()).split() if t]
    kept = [t for t in tokens if t not in _ORG_SUFFIXES]
    return " ".join(kept or tokens)


def _is_redacted(value: str) -> bool:
    low = value.lower()
    return any(marker in low for marker in _REDACTION_MARKERS)


def _normalise_domain(value: str) -> str:
    out = value.strip().lower().rstrip(".")
    if out.startswith("*."):
        out = out[2:]
    return out


def _domain_matches(value: str, roots: Sequence[str]) -> bool:
    host = _normalise_domain(value)
    if not host:
        return False
    for root in roots:
        root = _normalise_domain(root)
        if root and (host == root or host.endswith("." + root)):
            return True
    return False


def _normalise_asn(value: Any) -> Optional[int]:
    digits = re.sub(r"[^0-9]", "", str(value))
    return int(digits) if digits else None


# --------------------------------------------------------------------------
# Candidate organisation identity
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class OrgIdentity:
    """The reference profile an observation is matched against.

    Everything here is supplied by the caller in the request. The baseline
    never reaches out for reference data, which is what keeps it offline.
    """

    org_id: str
    name: str
    aliases: Tuple[str, ...] = ()
    root_domains: Tuple[str, ...] = ()
    asns: Tuple[int, ...] = ()
    favicon_mmh3: Tuple[str, ...] = ()

    @property
    def name_forms(self) -> Tuple[str, ...]:
        forms: List[str] = []
        for raw in (self.name, *self.aliases):
            norm = _normalise_org(raw)
            if norm and norm not in forms:
                forms.append(norm)
        return tuple(forms)


def _string_list(payload: Dict[str, Any], field_name: str) -> Tuple[str, ...]:
    """Read an optional list-of-strings field, rejecting anything else.

    Same reasoning as the observation field checks: these values are
    lowercased and stripped downstream, so a stray number would surface as an
    ``AttributeError`` with no indication of which field was wrong.
    """
    values = payload.get(field_name)
    if values is None:
        return ()
    if not isinstance(values, (list, tuple)):
        raise AttributionContractError(
            "candidate_organisation.{} must be a list of strings".format(field_name)
        )
    for position, item in enumerate(values):
        if not isinstance(item, str):
            raise AttributionContractError(
                "candidate_organisation.{}[{}] must be a string, got {}".format(
                    field_name, position, type(item).__name__
                )
            )
    return tuple(values)


def _build_identity(payload: Dict[str, Any]) -> OrgIdentity:
    name = payload.get("name")
    org_id = payload.get("org_id")
    if not org_id or not name:
        raise AttributionContractError(
            "candidate_organisation requires 'org_id' and 'name'"
        )
    for field_name, value in (("org_id", org_id), ("name", name)):
        if not isinstance(value, str):
            raise AttributionContractError(
                "candidate_organisation.{} must be a string, got {}".format(
                    field_name, type(value).__name__
                )
            )
    return OrgIdentity(
        org_id=org_id,
        name=name,
        aliases=_string_list(payload, "aliases"),
        root_domains=_string_list(payload, "root_domains"),
        asns=tuple(
            asn
            for asn in (_normalise_asn(a) for a in payload.get("asns") or ())
            if asn is not None
        ),
        favicon_mmh3=tuple(str(h) for h in payload.get("favicon_mmh3") or ()),
    )


# --------------------------------------------------------------------------
# Signal matchers
#
# A matcher answers one question: does this observed value point at the
# candidate organisation, away from it, or nowhere in particular?
# --------------------------------------------------------------------------


def _match_org_name(value: str, org: OrgIdentity) -> str:
    """Compare a registrant / subject organisation string to the candidate.

    An alias of two tokens or more matches by token containment, so
    "AU Small Finance Bank Ltd." matches the alias "AU Bank". A single-token
    alias must match the whole normalised value, otherwise a common word would
    attribute half the internet to the candidate.
    """
    if _is_redacted(value):
        return UNINFORMATIVE
    observed = _normalise_org(value)
    if not observed:
        return UNINFORMATIVE
    observed_tokens = frozenset(observed.split())
    for form in org.name_forms:
        form_tokens = frozenset(form.split())
        if len(form_tokens) >= 2:
            if form_tokens <= observed_tokens:
                return SUPPORT
        elif observed == form:
            return SUPPORT
    # A legible organisation string that is not the candidate names somebody
    # else. For conflict-capable signal types that is evidence against.
    return CONFLICT


def _match_domain(value: str, org: OrgIdentity) -> str:
    """A hostname under a known root domain supports ownership.

    A hostname elsewhere is NEUTRAL, never a conflict: shared CDNs, SaaS
    vendors and certificate SAN bundles routinely mix unrelated domains.
    """
    return SUPPORT if _domain_matches(value, org.root_domains) else NEUTRAL


def _match_email_domain(value: str, org: OrgIdentity) -> str:
    if _is_redacted(value):
        return UNINFORMATIVE
    _, _, domain = value.strip().lower().partition("@")
    if not domain:
        return UNINFORMATIVE
    return SUPPORT if _domain_matches(domain, org.root_domains) else NEUTRAL


def _match_asn(value: str, org: OrgIdentity) -> str:
    asn = _normalise_asn(value)
    return SUPPORT if asn is not None and asn in org.asns else NEUTRAL


def _match_favicon(value: str, org: OrgIdentity) -> str:
    return SUPPORT if str(value).strip() in org.favicon_mmh3 else NEUTRAL


def _match_brand_token(value: str, org: OrgIdentity) -> str:
    observed = _normalise_org(value)
    if not observed:
        return UNINFORMATIVE
    padded = " {} ".format(observed)
    for form in org.name_forms:
        if " {} ".format(form) in padded:
            return SUPPORT
    return NEUTRAL


def _match_never(_value: str, _org: OrgIdentity) -> str:
    """Scope membership is an authorisation fact, not an ownership signal."""
    return NEUTRAL


@dataclass(frozen=True)
class SignalRule:
    """How one observation type is scored.

    ``weight`` applies when the value points at the candidate organisation.
    ``conflict_weight`` applies when it names somebody else, and is a separate
    number because the two directions are not symmetric: a signal can be good
    evidence *for* ownership while being poor evidence *against* it. A
    ``conflict_weight`` of 0.0 means the type can never contradict.
    """

    weight: float
    tier: str
    matcher: Callable[[str, OrgIdentity], str]
    conflict_weight: float
    rationale: str


#: The whole rule set, v1. Weights are additive across *distinct* signal types
#: and saturate at 1.0. They are hand-set from how hard each signal is to
#: produce accidentally; they are not learned and not calibrated.
SIGNAL_RULES: Dict[str, SignalRule] = {
    "cmdb_entry": SignalRule(
        0.80,
        TIER_STRONG,
        _match_org_name,
        conflict_weight=0.80,
        rationale="The organisation's own inventory naming the asset.",
    ),
    "whois_org": SignalRule(
        0.60,
        TIER_STRONG,
        _match_org_name,
        # A registrant naming another company is decisive on its own: the
        # registrant *is* the ownership record for a registrable domain.
        conflict_weight=0.60,
        rationale="Registrant organisation from WHOIS/RDAP.",
    ),
    "tls_cert_subject_org": SignalRule(
        0.60,
        TIER_STRONG,
        _match_org_name,
        # Deliberately below CONFLICT_THRESHOLD. A vendor can legitimately
        # operate an endpoint for a hostname the bank owns and present its own
        # certificate, so a third-party subject O alone cannot settle
        # ownership. Corroborated by a second conflicting signal it still can.
        conflict_weight=0.30,
        rationale="Subject O of an OV/EV certificate served by the asset.",
    ),
    "registrant_email": SignalRule(
        0.30,
        TIER_MODERATE,
        _match_email_domain,
        conflict_weight=0.0,
        rationale="Registrant contact address under a known root domain.",
    ),
    "tls_san": SignalRule(
        0.30,
        TIER_MODERATE,
        _match_domain,
        conflict_weight=0.0,
        rationale="Certificate SAN entry under a known root domain.",
    ),
    "dns_cname_target": SignalRule(
        0.15,
        TIER_WEAK,
        _match_domain,
        conflict_weight=0.0,
        rationale="CNAME pointing into known infrastructure.",
    ),
    "asn": SignalRule(
        0.15,
        TIER_WEAK,
        _match_asn,
        conflict_weight=0.0,
        rationale="Announcing ASN is one the organisation uses. Weak: shared hosting.",
    ),
    "favicon_mmh3": SignalRule(
        0.15,
        TIER_WEAK,
        _match_favicon,
        conflict_weight=0.0,
        rationale="MurmurHash3 favicon match. Weak: templates and CDNs repeat icons.",
    ),
    "brand_token": SignalRule(
        0.10,
        TIER_WEAK,
        _match_brand_token,
        conflict_weight=0.0,
        rationale="Brand string in a public artifact. Weak: resellers and news pages.",
    ),
    "scope_manifest_entry": SignalRule(
        0.0,
        TIER_NONE,
        _match_never,
        conflict_weight=0.0,
        rationale="Authorisation to collect. Never evidence of ownership.",
    ),
}

#: Ignore reasons recorded against discarded observations.
IGNORED_DUPLICATE = "duplicate_observation"
IGNORED_UNKNOWN_TYPE = "unknown_observation_type"
IGNORED_UNINFORMATIVE = "uninformative_value"
IGNORED_SCOPE = "scope_membership_is_not_ownership"
IGNORED_NO_MATCH = "no_match_to_candidate_organisation"

_REQUIRED_OBSERVATION_FIELDS = (
    "observation_id",
    "observation_type",
    "value",
    "source",
    "collected_at",
    "evidence_ref",
    "evidence_status",
)

#: Required fields the contract types as strings. Checked before anything
#: coerces them, so a malformed payload fails as a contract error rather than
#: as a TypeError somewhere downstream.
_STRING_OBSERVATION_FIELDS = (
    "observation_id",
    "observation_type",
    "value",
    "source",
    "collected_at",
)


# --------------------------------------------------------------------------
# Internal evaluation records
# --------------------------------------------------------------------------


@dataclass
class _Evaluated:
    observation: Dict[str, Any]
    observation_id: str
    observation_type: str
    outcome: str
    tier: str
    effective_weight: float
    counted: bool = False
    ignore_reason: Optional[str] = None
    ignore_detail: Optional[str] = None
    duplicate_of: Optional[str] = None
    dedup_key: Optional[Tuple[str, str, str]] = None


@dataclass
class _Scoring:
    evaluated: List[_Evaluated] = field(default_factory=list)
    support_score: float = 0.0
    conflict_score: float = 0.0
    counted_support_types: List[str] = field(default_factory=list)
    counted_conflict_types: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------


def _check_contract_version(value: Any) -> None:
    if not isinstance(value, str) or "/" not in value:
        raise AttributionContractError(
            "contract_version must look like '{}', got {!r}".format(
                INPUT_CONTRACT, value
            )
        )
    name, _, version = value.partition("/")
    expected_name = INPUT_CONTRACT.partition("/")[0]
    if name != expected_name:
        raise AttributionContractError(
            "unsupported contract {!r}, expected {!r}".format(name, expected_name)
        )
    major = version.partition(".")[0]
    if major != str(SUPPORTED_INPUT_MAJOR):
        raise AttributionContractError(
            "unsupported contract major version {!r}; this baseline "
            "implements {}.x".format(major, SUPPORTED_INPUT_MAJOR)
        )


def _validate_observation(raw: Any, index: int) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise AttributionContractError(
            "observations[{}] must be an object".format(index)
        )
    missing = [f for f in _REQUIRED_OBSERVATION_FIELDS if not raw.get(f)]
    if missing:
        raise AttributionContractError(
            "observations[{}] is missing required field(s): {}".format(
                index, ", ".join(missing)
            )
        )
    for name in _STRING_OBSERVATION_FIELDS:
        if not isinstance(raw[name], str):
            raise AttributionContractError(
                "observations[{}].{} must be a string, got {}".format(
                    index, name, type(raw[name]).__name__
                )
            )
    status = raw["evidence_status"]
    if status not in EVIDENCE_STATUSES:
        raise AttributionContractError(
            "observations[{}].evidence_status must be one of {}, got {!r}".format(
                index, EVIDENCE_STATUSES, status
            )
        )
    evidence_ref = raw["evidence_ref"]
    if not isinstance(evidence_ref, dict) or not evidence_ref.get("evidence_id"):
        raise AttributionContractError(
            "observations[{}].evidence_ref requires an 'evidence_id'".format(index)
        )
    _validate_source_confidence(raw.get("source_confidence"), index)
    return raw


def _validate_source_confidence(confidence: Any, index: int) -> None:
    """``source_confidence`` must be a JSON number in [0, 1], or absent.

    Booleans are rejected even though Python makes ``bool`` a subclass of
    ``int``: ``true`` is not a confidence, and silently reading it as 1.0
    would let a collector bug through at full weight. Numeric strings are
    rejected for the same reason — ``"0.9"`` means the producer is not
    emitting the contract's type, and guessing on its behalf hides that.
    NaN and infinity fail the range check.
    """
    if confidence is None:
        return
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise AttributionContractError(
            "observations[{}].source_confidence must be a JSON number in "
            "[0, 1] or absent, got {} {!r}".format(
                index, type(confidence).__name__, confidence
            )
        )
    if not 0.0 <= float(confidence) <= 1.0:
        raise AttributionContractError(
            "observations[{}].source_confidence must be within [0, 1], "
            "got {!r}".format(index, confidence)
        )


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------


def _fingerprint(observation: Dict[str, Any]) -> str:
    """Canonical form of a whole observation, used to police `observation_id`.

    Two records sharing an id must be the same record in every field,
    ``evidence_ref`` included. Comparing only type, value and source would let
    one id carry two different evidence references, and then input order would
    decide which reference the result cites.
    """
    return json.dumps(observation, sort_keys=True, separators=(",", ":"), default=repr)


def _dedup_key(observation: Dict[str, Any]) -> Tuple[str, str, str]:
    """Two observations are the same observation if type, value and source agree.

    Re-delivery of an artifact, or two collectors replaying one upstream
    record, must not look like independent corroboration.
    """
    return (
        observation["observation_type"],
        str(observation["value"]).strip().lower(),
        str(observation["source"]).strip().lower(),
    )


def _preferred(members: Sequence["_Evaluated"]) -> "_Evaluated":
    """Pick one record out of a set of interchangeable ones.

    Input order must never decide a result, so the choice is made entirely
    from the records' own fields: strongest effective weight first, then the
    higher ``evidence_status`` (Verified > Observed > Inferred), then the
    lowest ``observation_id`` as a final total order. Taking the strongest
    copy rather than the first one also matches how a type's best signal is
    picked in :func:`_score_observations`, so the two collapse rules agree.
    """
    return sorted(
        members,
        key=lambda r: (
            -r.effective_weight,
            -STATUS_RANK[r.observation["evidence_status"]],
            r.observation_id,
        ),
    )[0]


def _score_observations(
    observations: Sequence[Dict[str, Any]], org: OrgIdentity
) -> _Scoring:
    """Classify every observation, then score distinct signal types.

    Two independent anti-inflation rules apply, both order-independent:

    1. Identical observations collapse to one representative, chosen by
       :func:`_preferred` (see :func:`_dedup_key` for what counts as
       identical).
    2. Each signal *type* contributes at most once, again via
       :func:`_preferred`. Fifty SAN entries are still one certificate-SAN
       signal.

    Permuting ``observations`` cannot change any score or the decision.
    """
    scoring = _Scoring()
    seen_ids: Dict[str, str] = {}

    for index, raw in enumerate(observations):
        observation = _validate_observation(raw, index)
        obs_id = observation["observation_id"]
        obs_type = observation["observation_type"]

        # Identity is policed before anything branches on the type, so an
        # unrecognised observation_type cannot smuggle a conflicting id past
        # the check.
        fingerprint = _fingerprint(observation)
        previous = seen_ids.get(obs_id)
        if previous is not None and previous != fingerprint:
            raise AttributionContractError(
                "observations[{}] reuses observation_id '{}' with different "
                "content; ids must be unique within a request, and a repeat "
                "is accepted only as an identical replay of every "
                "field".format(index, obs_id)
            )
        seen_ids[obs_id] = fingerprint

        rule = SIGNAL_RULES.get(obs_type)
        if rule is None:
            scoring.evaluated.append(
                _Evaluated(
                    observation,
                    obs_id,
                    obs_type,
                    NEUTRAL,
                    TIER_NONE,
                    0.0,
                    ignore_reason=IGNORED_UNKNOWN_TYPE,
                    ignore_detail="'{}' is not in rule set {}".format(
                        obs_type, RULE_SET_VERSION
                    ),
                )
            )
            continue

        key = _dedup_key(observation)
        outcome = rule.matcher(observation["value"], org)
        if outcome == CONFLICT and rule.conflict_weight <= 0.0:
            outcome = NEUTRAL

        base_weight = rule.conflict_weight if outcome == CONFLICT else rule.weight
        confidence = observation.get("source_confidence")
        confidence = 1.0 if confidence is None else float(confidence)
        multiplier = STATUS_MULTIPLIER[observation["evidence_status"]]
        effective = round(base_weight * confidence * multiplier, 6)

        record = _Evaluated(
            observation, obs_id, obs_type, outcome, rule.tier, effective
        )
        record.dedup_key = key
        if outcome == UNINFORMATIVE:
            record.ignore_reason = IGNORED_UNINFORMATIVE
            record.ignore_detail = "value carries no attributable identity"
            record.effective_weight = 0.0
        elif obs_type == "scope_manifest_entry":
            record.ignore_reason = IGNORED_SCOPE
            record.ignore_detail = (
                "manifest membership authorises collection, not attribution"
            )
            record.effective_weight = 0.0
        elif outcome == NEUTRAL:
            record.ignore_reason = IGNORED_NO_MATCH
            record.ignore_detail = (
                "value does not resolve to the candidate organisation"
            )
            record.effective_weight = 0.0
        scoring.evaluated.append(record)

    # Rule 1: collapse identical observations onto one representative.
    duplicate_groups: Dict[Tuple[str, str, str], List[_Evaluated]] = {}
    for record in scoring.evaluated:
        if record.ignore_reason or record.dedup_key is None:
            continue
        duplicate_groups.setdefault(record.dedup_key, []).append(record)
    for members in duplicate_groups.values():
        if len(members) == 1:
            continue
        representative = _preferred(members)
        for record in members:
            if record is representative:
                continue
            record.effective_weight = 0.0
            record.ignore_reason = IGNORED_DUPLICATE
            record.ignore_detail = "identical to observation '{}'".format(
                representative.observation_id
            )
            record.duplicate_of = representative.observation_id

    # Rule 2: one contribution per signal type, strongest representative wins.
    by_type: Dict[Tuple[str, str], List[_Evaluated]] = {}
    for record in scoring.evaluated:
        if record.outcome not in (SUPPORT, CONFLICT) or record.ignore_reason:
            continue
        by_type.setdefault((record.outcome, record.observation_type), []).append(
            record
        )

    for (outcome, obs_type), members in sorted(by_type.items()):
        record = _preferred(members)
        record.counted = True
        if outcome == SUPPORT:
            scoring.support_score += record.effective_weight
            scoring.counted_support_types.append(obs_type)
        else:
            scoring.conflict_score += record.effective_weight
            scoring.counted_conflict_types.append(obs_type)

    scoring.support_score = round(min(1.0, scoring.support_score), 6)
    scoring.conflict_score = round(min(1.0, scoring.conflict_score), 6)
    scoring.counted_support_types.sort()
    scoring.counted_conflict_types.sort()
    return scoring


def _decide(scoring: _Scoring) -> str:
    """Map scores onto a decision.

    ``Insufficient`` (we did not find enough) is kept strictly separate from
    ``NotOwned`` (we found evidence pointing elsewhere). ``Disputed`` is
    returned when both sides clear their thresholds, because silently picking
    a winner would hide a collection problem from the analyst.
    """
    decisive_conflict = scoring.conflict_score >= CONFLICT_THRESHOLD
    meets_support = scoring.support_score >= OWNERSHIP_THRESHOLD
    if decisive_conflict and meets_support:
        return DECISION_DISPUTED
    if decisive_conflict:
        return DECISION_NOT_OWNED
    if meets_support:
        return DECISION_OWNED
    return DECISION_INSUFFICIENT


# --------------------------------------------------------------------------
# Result assembly
# --------------------------------------------------------------------------


def _evidence_entry(record: _Evaluated) -> Dict[str, Any]:
    observation = record.observation
    entry = {
        "observation_id": record.observation_id,
        "observation_type": record.observation_type,
        "value": observation["value"],
        "source": observation["source"],
        "source_confidence": observation.get("source_confidence"),
        "collected_at": observation["collected_at"],
        "evidence_ref": observation["evidence_ref"],
        "evidence_status": observation["evidence_status"],
        "signal_tier": record.tier,
        "counted": record.counted,
        "weight_contributed": record.effective_weight if record.counted else 0.0,
    }
    if not record.counted:
        entry["not_counted_reason"] = (
            "another observation of this type already counted"
        )
    return entry


def _reason(code: str, message: str, observation_ids: Sequence[str]) -> Dict[str, Any]:
    return {
        "code": code,
        "message": message,
        "observation_ids": list(observation_ids),
    }


def _build_reasons(scoring: _Scoring, decision: str) -> List[Dict[str, Any]]:
    reasons: List[Dict[str, Any]] = []
    counted_support = [
        r for r in scoring.evaluated if r.counted and r.outcome == SUPPORT
    ]
    counted_conflict = [
        r for r in scoring.evaluated if r.counted and r.outcome == CONFLICT
    ]
    support_ids = [r.observation_id for r in counted_support]
    conflict_ids = [r.observation_id for r in counted_conflict]

    if len(counted_support) >= 2:
        reasons.append(
            _reason(
                "corroborated_by_independent_signals",
                "{} independent signal types support the candidate "
                "organisation: {}.".format(
                    len(counted_support), ", ".join(scoring.counted_support_types)
                ),
                support_ids,
            )
        )
    elif len(counted_support) == 1:
        reasons.append(
            _reason(
                "single_supporting_signal",
                "Only one signal type ({}) supports the candidate "
                "organisation.".format(scoring.counted_support_types[0]),
                support_ids,
            )
        )
    else:
        reasons.append(
            _reason(
                "no_contributing_observations",
                "No observation resolved to the candidate organisation.",
                [],
            )
        )

    if counted_support and all(r.tier == TIER_WEAK for r in counted_support):
        reasons.append(
            _reason(
                "supporting_signals_all_weak",
                "Every supporting signal is weak-tier; weak signals alone "
                "cannot reach the ownership threshold.",
                support_ids,
            )
        )

    if counted_conflict:
        code = (
            "decisive_conflicting_evidence"
            if scoring.conflict_score >= CONFLICT_THRESHOLD
            else "non_decisive_conflicting_evidence"
        )
        reasons.append(
            _reason(
                code,
                "Conflicting signal types name a different organisation: {} "
                "(conflict score {}).".format(
                    ", ".join(scoring.counted_conflict_types), scoring.conflict_score
                ),
                conflict_ids,
            )
        )

    threshold_code = (
        "support_meets_ownership_threshold"
        if scoring.support_score >= OWNERSHIP_THRESHOLD
        else "support_below_ownership_threshold"
    )
    reasons.append(
        _reason(
            threshold_code,
            "Support score {} against threshold {}.".format(
                scoring.support_score, OWNERSHIP_THRESHOLD
            ),
            support_ids,
        )
    )

    for ignore_reason, code, message in (
        (
            IGNORED_DUPLICATE,
            "duplicate_observations_collapsed",
            "Repeated copies of an observation were collapsed and did not add "
            "confidence.",
        ),
        (
            IGNORED_SCOPE,
            "scope_membership_is_not_ownership",
            "Scope manifest membership was discarded: it authorises "
            "collection, it does not attribute ownership.",
        ),
        (
            IGNORED_UNINFORMATIVE,
            "uninformative_values_discarded",
            "Redacted or empty values were discarded as neither supporting "
            "nor contradicting.",
        ),
        (
            IGNORED_UNKNOWN_TYPE,
            "unknown_observation_types_discarded",
            "Observation types outside rule set {} were discarded.".format(
                RULE_SET_VERSION
            ),
        ),
    ):
        ids = [
            r.observation_id
            for r in scoring.evaluated
            if r.ignore_reason == ignore_reason
        ]
        if ids:
            reasons.append(_reason(code, message, ids))

    if decision == DECISION_DISPUTED:
        reasons.append(
            _reason(
                "support_and_conflict_both_decisive",
                "Supporting and contradicting evidence both cleared their "
                "thresholds; analyst review required.",
                support_ids + conflict_ids,
            )
        )
    return reasons


def _validate_cmdb_lookup(lookup: Any) -> None:
    """A shadow-asset finding must rest on a completed lookup, never a gap.

    ``matched`` is therefore mandatory and must be an explicit boolean
    whenever ``performed`` is true: a field the OSINT pipeline failed to fill
    in must not read as a confirmed inventory miss.
    """
    if lookup is None:
        return
    if not isinstance(lookup, dict):
        raise AttributionContractError("cmdb_lookup must be an object")
    if not isinstance(lookup.get("performed"), bool):
        raise AttributionContractError(
            "cmdb_lookup requires a boolean 'performed'; omit the object "
            "entirely if no lookup was attempted"
        )
    if lookup["performed"] and not isinstance(lookup.get("matched"), bool):
        raise AttributionContractError(
            "cmdb_lookup.matched must be an explicit boolean when 'performed' "
            "is true; an incomplete lookup must not be reported as an "
            "inventory miss"
        )


def _shadow_asset_candidate(
    request: Dict[str, Any], decision: str
) -> Optional[bool]:
    """Proposal 3.1: attributed at >= 0.75 but absent from the CMDB.

    Returns ``None`` when the request does not say whether the CMDB was
    consulted. Absence of a CMDB observation is not absence from the CMDB,
    and neither is a lookup that did not report a result.
    """
    lookup = request.get("cmdb_lookup")
    if not isinstance(lookup, dict) or not lookup.get("performed"):
        return None
    if decision != DECISION_OWNED:
        return False
    return lookup["matched"] is False


def _scope_echo(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    scope = request.get("scope_reference")
    if scope is None:
        return None
    echo = dict(scope)
    echo["ownership_implication"] = "none"
    echo["note"] = (
        "Collection scope records authorisation to observe the asset. It is "
        "not an ownership signal and was excluded from scoring."
    )
    return echo


def attribute_asset(request: Dict[str, Any]) -> Dict[str, Any]:
    """Infer whether one asset is owned by one candidate organisation.

    Args:
        request: An ``au-vigilgraph.osint-attribution-request/1.x`` payload.
            See ``docs/contracts/osint-ml-attribution-v1.md``.

    Returns:
        An ``au-vigilgraph.ml-attribution-result/1.0`` payload. The result's
        ``evidence_status`` is always ``Inferred``: it is a rule conclusion,
        not a captured artifact.

    Raises:
        AttributionContractError: The request violates the input contract.

    The function is pure. It reads no clock, opens no socket and touches no
    database, so a given request always yields an identical result.
    """
    if not isinstance(request, dict):
        raise AttributionContractError("request must be a JSON object")
    _check_contract_version(request.get("contract_version"))

    asset = request.get("asset")
    if not isinstance(asset, dict) or not asset.get("asset_id"):
        raise AttributionContractError("asset requires an 'asset_id'")
    candidate = request.get("candidate_organisation")
    if not isinstance(candidate, dict):
        raise AttributionContractError("candidate_organisation is required")
    observations = request.get("observations")
    if not isinstance(observations, list):
        raise AttributionContractError("observations must be a list")
    _validate_cmdb_lookup(request.get("cmdb_lookup"))

    org = _build_identity(candidate)
    scoring = _score_observations(observations, org)
    decision = _decide(scoring)

    supporting = [
        _evidence_entry(r)
        for r in scoring.evaluated
        if r.outcome == SUPPORT and not r.ignore_reason
    ]
    conflicting = [
        _evidence_entry(r)
        for r in scoring.evaluated
        if r.outcome == CONFLICT and not r.ignore_reason
    ]
    ignored = [
        {
            "observation_id": r.observation_id,
            "observation_type": r.observation_type,
            "reason_code": r.ignore_reason,
            "detail": r.ignore_detail,
            **({"duplicate_of": r.duplicate_of} if r.duplicate_of else {}),
        }
        for r in scoring.evaluated
        if r.ignore_reason
    ]

    result: Dict[str, Any] = {
        "contract_version": RESULT_CONTRACT,
        "request_id": request.get("request_id"),
        "collection_run_id": request.get("collection_run_id"),
        "asset": {
            "asset_id": asset["asset_id"],
            "asset_type": asset.get("asset_type"),
            "value": asset.get("value"),
        },
        "candidate_organisation": {"org_id": org.org_id, "name": org.name},
        "decision": decision,
        "evidence_status": "Inferred",
        "score_model": {
            "rule_set_version": RULE_SET_VERSION,
            "model_version": MODEL_VERSION,
            "support_score": scoring.support_score,
            "conflict_score": scoring.conflict_score,
            "ownership_threshold": OWNERSHIP_THRESHOLD,
            "conflict_threshold": CONFLICT_THRESHOLD,
            "calibration": "uncalibrated_heuristic",
            "measures": (
                "Saturating sum of hand-set weights over distinct supporting "
                "(or contradicting) signal types, scaled by source confidence "
                "and evidence status. It orders candidates by how hard their "
                "evidence would be to produce by accident. It is NOT a "
                "probability of ownership and has not been calibrated against "
                "labelled data."
            ),
        },
        "reasons": _build_reasons(scoring, decision),
        "supporting_evidence": supporting,
        "conflicting_evidence": conflicting,
        "ignored_observations": ignored,
        "shadow_asset_candidate": _shadow_asset_candidate(request, decision),
    }
    scope = _scope_echo(request)
    if scope is not None:
        result["scope_reference"] = scope
    return result
