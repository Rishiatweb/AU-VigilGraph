"""#26: the saved benchmark reproduces from the committed fixtures."""

import json
from pathlib import Path

from scripts.benchmark import report

SAVED = Path(__file__).resolve().parents[2] / "docs" / "benchmark-v1.json"


def test_saved_benchmark_reproduces():
    assert report() == json.loads(SAVED.read_text(encoding="utf-8")), \
        "fixtures or code changed: regenerate with python -m scripts.benchmark --output ../docs/benchmark-v1.json"


def test_truth_is_independent_of_the_pipeline():
    """Expected values come from what the fixtures serve; spot-check against the generator's own constants."""
    from scripts import make_active_fixture as fixture

    truth = json.loads((SAVED.parents[1] / "demo_twin/evaluation/benchmark_truth.json").read_text(encoding="utf-8"))
    pqc = {p["host"]: p["status"] for p in truth["active_fixture"]["pqc"]}
    outcome = {"mlkem": "hybrid_pqc", "alert40": "classical_only", "reset": "unknown", None: "classical_only"}
    assert pqc == {host: outcome[probe] for host, (_proto, _cipher, probe) in fixture.TLS.items()}
    documented = {a["url"].split("/accounts-api/v1")[-1] for a in truth["active_fixture"]["apis"]
                  if "uat-api" in a["url"]}
    assert documented == set(fixture.SWAGGER["paths"])
