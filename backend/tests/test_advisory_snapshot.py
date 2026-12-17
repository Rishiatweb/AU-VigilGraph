import json
import re
from datetime import date, datetime
from pathlib import Path

import pytest

from app.config import Settings, get_settings
from app.layer3_risk.demo_reference import load_scenario, public_example_bytes
from app.layer3_risk.risk_scorer import score_risk
from app.schemas import RiskInputs
from scripts.check_reference_coverage import coverage_report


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
        evidence_id = f"demo-score-{row['cve_id']}"
        result = score_risk(inputs, evidence_ids=[evidence_id])
        assert result.evidence_ids == [evidence_id]
        raw = row["cvss_score"] / 10 * row["epss_percentile"]
        assert result.inputs.vulnerability == pytest.approx(raw)
        expected = max(raw, .9) if row["kev_listed"] else raw
        assert result.effective_vulnerability == pytest.approx(expected)


@pytest.mark.parametrize("listed,effective,pre_floor,floor,score", [
    (False, .2, 3, 0, 3),
    (True, .9, 13.5, 27, 27),
])
def test_low_vulnerability_distinguishes_kev_floors(listed, effective, pre_floor, floor, score):
    # The listed snapshot example already exceeds .9. Use a low value and
    # partial confidence so the vulnerability and final score floors both matter.
    inputs = RiskInputs(exposure=0, criticality=0, blast_radius=0, confidence=.5,
                        cvss_score=4, epss_percentile=.5, kev_listed=listed,
                        kev_floor=.9 if listed else 0)
    result = score_risk(inputs, evidence_ids=["demo-low-vulnerability"])
    assert result.inputs.vulnerability == pytest.approx(.2)
    assert result.effective_vulnerability == pytest.approx(effective)
    assert result.pre_floor == pytest.approx(pre_floor)
    assert result.floor == floor
    assert result.risk_score == pytest.approx(score)


def test_snapshot_change_is_detected(tmp_path):
    (tmp_path / "advisories.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="digest"):
        public_example_bytes(tmp_path)
    with pytest.raises(ValueError, match="digest"):
        coverage_report(tmp_path)


def test_public_product_gaps_are_unknown_and_source_dates_are_preserved():
    report = coverage_report()
    public = report["public_scoring_only"]
    assert [(row["cve_id"], row["nvd_modified"]) for row in public["records"]] == [
        ("CVE-2021-44228", "2026-08-11T19:33:44.513"),
        ("CVE-2021-45105", "2026-08-25T16:28:27.310"),
    ]
    assert public["kev_catalog_version"] == "2026.12.11"
    assert public["kev_published"] == "2026-12-11T20:18:40.5654Z"
    for row in public["records"]:
        assert row["product_metadata"] == "missing" and row["product_match"] == "unknown"
        assert row["epss_date"] == "2026-12-12"
        for timestamp in (row["nvd_retrieved_at"], public["first_retrieved_at"], public["kev_retrieved_at"]):
            assert datetime.fromisoformat(timestamp).date() == date(2026, 12, 13)
    assert "finbank_demo" not in json.dumps(public)
    assert "evidence_ids" not in json.dumps(report)


def test_fictional_reference_covers_only_the_exact_example_version():
    example = coverage_report()["fictional_product_example"]
    assert example["synthetic"] is True and example["advisory_id"] == "DEMO-UI-001"
    assert example["as_of"] == "2026-12-12"
    assert [(item["technology_key"].split(":")[5], item["product_match"]) for item in example["examples"]] == [
        ("1.0", "match"), ("1.1", "no_match"),
    ]
    assert "CVE-" not in json.dumps(example)


def test_independent_scenario():
    scenario = load_scenario()
    assert scenario.synthetic and not scenario.kev_listed
    assert scenario.as_of == date(2026, 12, 12)


@pytest.mark.parametrize("use_env", [False, True], ids=["dotenv-only", "environment-over-dotenv"])
def test_reference_directory_precedence(tmp_path, monkeypatch, use_env):
    # Isolate both settings sources from the developer's checkout.
    env_file = tmp_path / ".env"
    dotenv_twin = tmp_path / "dotenv-twin"
    env_file.write_text(f"TWIN_DIR='{dotenv_twin.as_posix()}'\n", encoding="utf8")
    monkeypatch.setitem(Settings.model_config, "env_file", env_file)
    monkeypatch.delenv("TWIN_DIR", raising=False)
    twin = dotenv_twin
    if use_env:
        twin = tmp_path / "env-twin"
        monkeypatch.setenv("TWIN_DIR", str(twin))

    reference = twin / "reference"
    reference.mkdir(parents=True)
    fixture = Path(__file__).resolve().parents[2] / "demo_twin" / "reference"
    scenario = json.loads((fixture / "t1_scenario.json").read_bytes())
    scenario["cvss_score"] = 3.1
    (reference / "t1_scenario.json").write_text(json.dumps(scenario), encoding="utf8")
    (reference / "advisories.json").write_bytes(b"{}")

    get_settings.cache_clear()
    try:
        assert load_scenario().cvss_score == 3.1
        with pytest.raises(ValueError, match="digest"):
            public_example_bytes()
        # Explicit overrides already point at the reference folder.
        assert load_scenario(fixture).cvss_score == 5
        assert public_example_bytes(fixture) == (fixture / "advisories.json").read_bytes()
    finally:
        get_settings.cache_clear()
