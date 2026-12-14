import json
import re
from datetime import date, datetime

import pytest

from app.layer3_risk.demo_reference import load_scenario, public_example_bytes
from app.layer3_risk.risk_scorer import score_risk
from app.schemas import RiskInputs


def test_offline_scoring_examples_and_provenance():
    cache = json.loads(public_example_bytes())
    assert {row["kev_listed"] for row in cache["records"]} == {True, False}
    for row in cache["records"]:
        for key in ("first", "cisa", row["cve_id"]):
            source = cache["sources"][key]
            assert source["url"].startswith("https://")
            assert datetime.fromisoformat(source["retrieved_at"]).tzinfo
            assert re.fullmatch("[0-9a-f]{64}", source["response_sha256"])
        assert date.fromisoformat(row["epss_date"]) == date(2026, 12, 12)
        assert bool(row["kev_date_added"]) == row["kev_listed"]
        inputs = RiskInputs(exposure=0, criticality=0, blast_radius=0, confidence=1,
                            cvss_score=row["cvss_score"], epss_percentile=row["epss_percentile"],
                            kev_listed=row["kev_listed"], kev_floor=.9 if row["kev_listed"] else 0)
        result = score_risk(inputs, evidence_ids=[cache["sources"][row["cve_id"]]["response_sha256"]])
        assert result.inputs.vulnerability == pytest.approx(row["cvss_score"] / 10 * row["epss_percentile"])


def test_snapshot_change_is_detected(tmp_path):
    (tmp_path / "advisories.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="digest"):
        public_example_bytes(tmp_path)


def test_independent_scenario():
    scenario = load_scenario()
    assert scenario.synthetic and not scenario.kev_listed
    assert scenario.as_of == date(2026, 12, 12)
