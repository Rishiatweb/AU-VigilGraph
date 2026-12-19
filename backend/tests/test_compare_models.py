"""Synthetic evaluation is optional. Production still runs on the deterministic baselines."""

import json
from dataclasses import replace

import pytest

from scripts.compare_models import (
    ABSTAIN,
    CLASSES,
    DATA,
    examples,
    fit,
    metrics,
    predict,
    report,
)


@pytest.mark.parametrize("task", CLASSES)
def test_split_and_rules_fallback_do_not_need_a_model(task):
    split = examples(task)
    train, test = split["train"], split["test"]
    assert {e.group for e in train}.isdisjoint(e.group for e in test)
    assert {e.asset for e in train}.isdisjoint(e.asset for e in test)
    assert predict(task, None, test) == [row.baseline for row in test]
    assert not any("truth" in key or row.group in key for row in train + test for key in row.features)


def test_reject_group_reuse_across_splits(tmp_path):
    text = (DATA / "ownership.csv").read_text(encoding="utf-8")
    (tmp_path / "ownership.csv").write_text(text.replace("test,maple,transfer", "test,ALDER,transfer"), encoding="utf-8")
    with pytest.raises(ValueError, match="both sides"):
        examples("ownership", tmp_path)


def test_abstentions_reduce_recall_instead_of_disappearing():
    test = examples("ownership")["test"]
    positives = [e for e in test if e.truth == "Owned"][:2]
    assert metrics("ownership", positives, ["Owned", ABSTAIN]) == {
        "abstentions": 1, "errors": 0, "precision": 1.0, "recall": .5,
    }
    rows = examples("environment")["test"]
    assert metrics("environment", rows, [ABSTAIN] * len(rows))["macro_f1"] == 0


def test_checked_in_results_match_labels_and_rules_without_optional_packages():
    saved = json.loads((DATA.parents[2] / "docs/model-comparison-v1.json").read_text(encoding="utf-8"))
    actual = report(rules_only=True)
    assert saved["dataset_sha256"] == actual["dataset_sha256"]
    for name, task in actual["tasks"].items():
        assert saved["tasks"][name]["metrics"]["rules"] == task["metrics"]["rules"]
        assert saved["tasks"][name]["class_counts"] == task["class_counts"]


def test_training_vocabulary_excludes_test_only_features():
    pytest.importorskip("sklearn")
    split = examples("environment")
    model = fit(split["train"])
    row = split["test"][0]
    changed = replace(row, features={**row.features, "unseen-marker": 1}, truth="QA")
    assert predict("environment", model, [row]) == predict("environment", model, [changed])
    assert "unseen-marker" not in model[0].vocabulary_


def test_pinned_trained_comparison_is_reproducible():
    sklearn = pytest.importorskip("sklearn")
    saved = json.loads((DATA.parents[2] / "docs/model-comparison-v1.json").read_text(encoding="utf-8"))
    if sklearn.__version__ != saved["scikit_learn"]:
        pytest.skip("Use the pinned evaluation extra to reproduce the saved run")
    assert report() == saved


# --- v2 (#25) -------------------------------------------------------------------------------------

V2 = DATA.parent / "v2"


def test_v2_files_are_generated_and_extend_v1_unchanged():
    from scripts.make_evaluation_v2 import files

    for name, text in files().items():
        assert (V2 / name).read_text(encoding="utf-8") == text, f"regenerate {name} with make_evaluation_v2"
        import csv
        import io

        v1 = list(csv.DictReader(io.StringIO((DATA / name).read_text(encoding="utf-8"))))
        v2 = list(csv.DictReader(io.StringIO(text)))
        assert [{k: v for k, v in row.items() if k != "case_type"} for row in v2[:len(v1)]] == v1
        assert {row["case_type"] for row in v2[:len(v1)]} == {"v1"}


@pytest.mark.parametrize("task", CLASSES)
def test_v2_size_split_and_held_out_variants(task):
    from scripts.make_evaluation_v2 import ENVIRONMENT, OWNERSHIP

    split = examples(task, V2)
    total = len(split["train"]) + len(split["test"])
    assert 100 <= total <= 300
    assert {e.group for e in split["train"]}.isdisjoint(e.group for e in split["test"])
    for _case, _truth, train, test in {"ownership": OWNERSHIP, "environment": ENVIRONMENT}[task]:
        assert set(train).isdisjoint(test)  # held-out organisations get variants training never saw
    traps = {e.case_type for e in split["test"]} - {"v1"}
    assert len(traps) >= 8


def test_v2_saved_report_matches_rules_and_breaks_down_every_case():
    saved = json.loads((DATA.parents[2] / "docs/model-comparison-v2.json").read_text(encoding="utf-8"))
    actual = report(rules_only=True, directory=V2)
    assert saved["data_version"] == "v2" and saved["dataset_sha256"] == actual["dataset_sha256"]
    for name, task in actual["tasks"].items():
        assert saved["tasks"][name]["metrics"]["rules"] == task["metrics"]["rules"]
        assert saved["tasks"][name]["by_case_type"].keys() == task["by_case_type"].keys()
        assert sum(v["cases"] for v in task["by_case_type"].values()) == len(task["cases"])
        for entry in saved["tasks"][name]["by_case_type"].values():
            for method in ("rules", "trained", "assisted"):
                assert entry[method]["errors"] + entry[method]["abstentions"] <= entry["cases"]


def test_v2_pinned_trained_comparison_is_reproducible():
    sklearn = pytest.importorskip("sklearn")
    saved = json.loads((DATA.parents[2] / "docs/model-comparison-v2.json").read_text(encoding="utf-8"))
    if sklearn.__version__ != saved["scikit_learn"]:
        pytest.skip("Use the pinned evaluation extra to reproduce the saved run")
    assert report(directory=V2) == saved
