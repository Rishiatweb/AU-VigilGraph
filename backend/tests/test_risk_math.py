import pytest

from app.layer3_risk.blast_radius import blast_radius
from app.layer3_risk.risk_scorer import highest_by_asset, score_risk
from app.schemas import CyElements, Finding, RiskInputs

AT = "2026-12-13T00:00:00Z"


def inputs(**changes):
    return RiskInputs(**({"exposure": .8, "criticality": .9, "blast_radius": .6,
                          "confidence": .2} | changes))


@pytest.mark.parametrize("confidence,expected", [(.2, 27), (0, 27), (1, 81.5)])
def test_kev_floor(confidence, expected):
    data = inputs(cvss_score=8, epss_percentile=.7, kev_listed=True, kev_floor=.9,
                  confidence=confidence)
    result = score_risk(data, evidence_ids=["ev"])
    assert result.inputs.vulnerability == pytest.approx(.56)
    assert result.pre_floor == pytest.approx(81.5 * confidence)
    assert result.risk_score == pytest.approx(expected)
    assert result.evidence_ids == ["ev"]


def test_no_cve_and_upper_bound():
    assert score_risk(inputs(confidence=1), evidence_ids=["ev"]).risk_score == 54.5
    full = inputs(exposure=1, criticality=1, vulnerability=1, blast_radius=1, confidence=1)
    assert score_risk(full, evidence_ids=["ev"]).risk_score == 100


def test_inconsistent_inputs():
    with pytest.raises(ValueError):
        score_risk(inputs(cvss_score=8, epss_percentile=.7, vulnerability=.9), evidence_ids=["ev"])
    with pytest.raises(ValueError):
        score_risk(inputs(cvss_score=8), evidence_ids=["ev"])


def test_highest_finding_and_evidence_per_asset():
    def finding(key, score):
        return Finding(finding_id=str(score), scan_id="t1", type="certificate_expiry", title="Expiry",
                       asset={"label": "Subdomain", "key": key}, risk_score=score,
                       risk_inputs=inputs(), evidence_ids=[f"ev-{score}"], confidence=.2,
                       evidence_status="Inferred", first_seen=AT, last_seen=AT)

    results = highest_by_asset([finding("a.example", 50), finding("b.example", 20), finding("a.example", 30)])
    assert results["Subdomain:a.example"].evidence_ids == ["ev-50"]
    assert results["Subdomain:b.example"].risk_score == 20


def test_distinct_degree():
    meta = dict(confidence=1, evidence_status="Observed")
    nodes = [dict(data=dict(meta, id=k, label="Subdomain", key=k, display=k,
                            first_seen=AT, last_seen=AT)) for k in "abc"]
    edges = [dict(data=dict(meta, id=str(i), type="CNAME_DELEGATES", source=a, target=b))
             for i, (a, b) in enumerate(["ab", "ba", "ab", "cc"])]
    assert blast_radius(CyElements(nodes=nodes, edges=edges)) == {"a": .5, "b": .5, "c": 0}
    assert blast_radius(CyElements(nodes=nodes[:1], edges=[])) == {"a": 0}
    with pytest.raises(ValueError):
        blast_radius(CyElements(nodes=nodes[:1], edges=edges))


def test_score_survives_full_json_round_trip():
    data = inputs(cvss_score=8, epss_percentile=.7, kev_listed=True, kev_floor=.9)
    replay = RiskInputs.model_validate_json(data.model_dump_json())
    result = score_risk(replay, evidence_ids=["e1"])
    assert result == score_risk(data, evidence_ids=["e1"])
    assert result.inputs.vulnerability == pytest.approx(.56)
    assert result.effective_vulnerability == .9
    assert result.contributions["vulnerability"] == pytest.approx(5.4)


def test_partial_metrics_stay_invalid_after_serialization():
    replay = RiskInputs.model_validate_json(inputs(cvss_score=8).model_dump_json())
    with pytest.raises(ValueError):
        score_risk(replay, evidence_ids=["e1"])
