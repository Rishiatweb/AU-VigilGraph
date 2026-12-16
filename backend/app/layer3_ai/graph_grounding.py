"""Closed evidence vocabulary for the fictional DEMO-UI-001 review."""

from collections.abc import Iterable
from typing import Literal, get_args

from app.schemas import ApplicabilityJudgement, ApplicabilityVerdict, PreconditionCheck, PreconditionResult

# Each pair describes evidence for and against a required condition, respectively.
Signal = Literal["os_matches", "os_differs", "backport_absent", "backport_present",
                 "prerequisite_enabled", "prerequisite_disabled"]
SIGNALS = frozenset(get_args(Signal))
CONDITIONS = {
    "os": ("os_matches", "os_differs"),
    "backport": ("backport_absent", "backport_present"),
    "prerequisite": ("prerequisite_enabled", "prerequisite_disabled"),
}
RATIONALE = {
    ApplicabilityVerdict.APPLIES: "All three fictional conditions are supported.",
    ApplicabilityVerdict.NOT_APPLIES: "The evidence is complete and rules out at least one required condition.",
    ApplicabilityVerdict.UNCERTAIN: "A required condition is missing or disputed. Keep the finding open.",
}


def ground_conditions(facts: Iterable[tuple[str, str]]) -> ApplicabilityJudgement:
    """Each pair is (signal, local evidence ID). Missing or conflicting proof always takes priority."""
    by_signal: dict[str, set[str]] = {}
    for signal, ref in facts:
        if signal not in SIGNALS or not ref:
            raise ValueError("Unsupported prerequisite evidence")
        by_signal.setdefault(signal, set()).add(ref)

    checks = []
    for name, (positive, negative) in CONDITIONS.items():
        yes, no = by_signal.get(positive, set()), by_signal.get(negative, set())
        if bool(yes) == bool(no):
            result = PreconditionResult.UNKNOWN
        else:
            result = PreconditionResult.MET if yes else PreconditionResult.NOT_MET
        checks.append(PreconditionCheck(precondition=name, result=result, evidence_ids=sorted(yes | no)))

    outcomes = {c.result for c in checks}
    if PreconditionResult.UNKNOWN in outcomes:
        verdict = ApplicabilityVerdict.UNCERTAIN
    elif PreconditionResult.NOT_MET in outcomes:
        verdict = ApplicabilityVerdict.NOT_APPLIES
    else:
        verdict = ApplicabilityVerdict.APPLIES
    return ApplicabilityJudgement(verdict=verdict, rationale=RATIONALE[verdict], preconditions_checked=checks,
                                   confidence=0 if verdict == ApplicabilityVerdict.UNCERTAIN else 1)


def check_judgement(answer: ApplicabilityJudgement, facts: Iterable[tuple[str, str]]) -> ApplicabilityJudgement:
    """Reject invented conditions, swapped citations, extra prose and unsupported verdicts."""
    expected = ground_conditions(facts)
    supplied = {check.precondition: check for check in answer.preconditions_checked}
    if (answer.verdict != expected.verdict or answer.rationale != expected.verdict.value
            or len(answer.preconditions_checked) != len(CONDITIONS) or supplied.keys() != CONDITIONS.keys()):
        raise ValueError("Unsupported applicability claim")
    for check in expected.preconditions_checked:
        actual = supplied[check.precondition]
        if (actual.note is not None or actual.result != check.result
                or sorted(actual.evidence_ids) != check.evidence_ids):
            raise ValueError("Unsupported prerequisite or citation")
    # Only locally composed text is displayed. A provider cannot upgrade the evidence.
    expected.confidence = min(answer.confidence, expected.confidence)
    return expected
