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
