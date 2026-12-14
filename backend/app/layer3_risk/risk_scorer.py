"""Offline scoring per proposal 3.5. All percentiles are fractions."""

from collections.abc import Iterable
from math import fsum, isclose

from pydantic import Field

from app.schemas import Finding, RiskInputs, RiskScore, Severity, node_id, severity_for
from app.schemas.common import Contract


class RiskResult(Contract):
    formula_version: str = "uc4/3.5-v1"
    inputs: RiskInputs
    evidence_ids: list[str] = Field(min_length=1)
    contributions: dict[str, float]
    effective_vulnerability: float
    pre_floor: float
    floor: float
    risk_score: RiskScore
    severity: Severity


def score_risk(inputs: RiskInputs, *, evidence_ids: Iterable[str]) -> RiskResult:
    """Return points after confidence weighting, with the KEV floor applied last."""
    # A full JSON dump materializes the schema default V=0. When both raw
    # metrics exist they take precedence over this default, even after replay.
    cvss, percentile = inputs.cvss_score, inputs.epss_percentile
    if cvss is not None and percentile is not None:
        v = cvss / 10 * percentile
        if inputs.vulnerability != 0 and not isclose(inputs.vulnerability, v):
            raise ValueError("vulnerability disagrees with CVSS and EPSS percentile")
        inputs = inputs.model_copy(update={"vulnerability": v})
    elif (cvss is not None or percentile is not None) and inputs.vulnerability == 0:
        raise ValueError("Provide both CVSS and EPSS percentile or a nonzero precomputed vulnerability")

    q = inputs.confidence
    effective = max(inputs.vulnerability, inputs.kev_floor)
    points = {
        "exposure": 25 * q * inputs.exposure,
        "criticality": 25 * q * inputs.criticality,
        "vulnerability": 30 * q * effective,
        "blast_radius": 20 * q * inputs.blast_radius,
    }
    pre_floor = fsum(points.values())
    floor = 27.0 if inputs.kev_listed else 0.0
    score = max(pre_floor, floor)
    return RiskResult(
        inputs=inputs, evidence_ids=sorted(set(evidence_ids)), contributions=points,
        effective_vulnerability=effective,
        pre_floor=pre_floor, floor=floor, risk_score=score, severity=severity_for(score),
    )


def highest_by_asset(findings: Iterable[Finding]) -> dict[str, Finding]:
    """Keep the highest scoring finding and its evidence, breaking ties by ID."""
    winners: dict[str, Finding] = {}
    for finding in findings:
        key = node_id(finding.asset.label, finding.asset.key)
        previous = winners.get(key)
        if previous is None or (-finding.risk_score, finding.finding_id) < (
            -previous.risk_score, previous.finding_id
        ):
            winners[key] = finding
    return winners
