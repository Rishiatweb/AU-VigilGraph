"""Reproducible, offline rule vs. model comparison. Never calls a provider or writes to a scan."""

import argparse
import csv
import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from app.layer3_ai.attribution_ml import (
    INPUT_CONTRACT,
    RULE_SET_VERSION,
    attribute_asset,
)
from app.layer3_ai.env_classifier import classify_environment
from app.schemas import Environment, NodeRef, Observation, content_hash

DATA = Path(__file__).resolve().parents[2] / "demo_twin/evaluation/v1"
CLASSES = {
    "ownership": ("Owned", "NotOwned"),
    "environment": tuple(e.value for e in Environment if e != Environment.UNKNOWN),
}
FEATURE_VERSION = "review-features/1"
THRESHOLDS = {"ownership": .60, "environment": .35}
ABSTAIN = "Abstain"
MOMENT = "2026-12-16T00:00:00Z"


@dataclass(frozen=True)
class Example:
    asset: str
    group: str
    truth: str
    features: dict[str, float]
    baseline: str
    conflict: bool
    strong_rule: bool
    case_type: str | None = None


def ownership(group: str, host: str, registry: str, tls: str, domain: str, network: str, brand: str):
    """Use only the baseline's counted signal types. Exclude the result, thresholds and IDs."""
    candidate = f"{group} Bank"
    names = {"self": candidate, "other": f"{group} Hosting", "private": "Redacted", "-": None}
    signals = {
        "whois_org": names[registry],
        "tls_cert_subject_org": names[tls],
        "tls_san": {"in": host, "out": f"edge.{group}-cloud.example"}[domain],
        "asn": {"self": "AS64501", "shared": "AS64502"}[network],
        "brand_token": {"full": candidate, "short": group, "-": None}[brand],
    }
    observations = []
    for kind, value in signals.items():
        if value is None:
            continue
        digest = content_hash([host, kind, value])
        observations.append({
            "observation_id": digest, "observation_type": kind, "value": value,
            "source": "fictional-fixture", "source_confidence": 1, "evidence_status": "Observed",
            "collected_at": MOMENT, "evidence_ref": {"evidence_id": digest, "artifact_sha256": digest,
                                                   "artifact_uri": f"fixture://{digest}"},
        })
    result = attribute_asset({
        "contract_version": INPUT_CONTRACT, "asset": {"asset_id": host, "asset_type": "Subdomain", "value": host},
        "candidate_organisation": {"org_id": group, "name": candidate,
                                   "root_domains": [f"{group}.example"], "asns": ["AS64501"]},
        "observations": observations,
    })
    features = {f'{direction}/{row["observation_type"]}': 1.0
                for direction in ("supporting", "conflicting")
                for row in result[f"{direction}_evidence"] if row["counted"]}
    decision = result["decision"]
    return features, decision, decision == "Disputed", decision in CLASSES["ownership"]


def environment(group: str, host: str, title: str, header: str):
    props = {"page_title": title, "security_headers": {"x-environment": header} if header else {}}
    ref = NodeRef(label="Subdomain", key=host)
    obs = Observation(
        observation_id=content_hash(host), scan_id="evaluation-v1", source="twin", kind="node",
        label=ref.label, key=ref.key, properties=props, observed_at=MOMENT,
        raw_evidence={"type": "twin_fixture", "payload": {"synthetic": True, "key": host, **props}},
        confidence=1, evidence_status="Observed",
    )
    rules = classify_environment(ref, [obs], in_scope=True)
    # Never include an organisation identifier, domain suffix, split, label or previous prediction.
    features = {}
    for field, value in (("host", host.split(".")[0]), ("title", title), ("header", header)):
        for word in re.findall("[a-z]+", value.lower()):
            features[f"{field}/{word}"] = 1.0
            for i in range(len(word) - 2):
                features["tri/" + word[i:i + 3]] = 1.0
    return features, rules.environment.value, "conflicting_markers" in rules.matched_rules, rules.confidence >= .8


def examples(task: str, directory: Path = DATA) -> dict[str, list[Example]]:
    split = {"train": [], "test": []}
    seen = set()
    extractor = {"ownership": ownership, "environment": environment}[task]
    with (directory / f"{task}.csv").open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            label, part, group = row.pop("truth"), row.pop("split"), row.pop("group").strip().lower()
            case_type = row.pop("case_type", None)  # v2 names the scenario each case was written for
            asset = f'{row.pop("host")}.{group}.example'.lower()
            if (not re.fullmatch(r"[a-z]+", group) or asset in seen
                    or part not in split or label not in CLASSES[task]):
                raise ValueError(f"Invalid or repeated case: {asset}")
            seen.add(asset)
            features, baseline, conflict, strong = extractor(group, asset, **row)
            if baseline not in CLASSES[task]:
                baseline = ABSTAIN
            split[part].append(Example(asset, group, label, features, baseline, conflict, strong, case_type))

    if {e.group for e in split["train"]} & {e.group for e in split["test"]}:
        raise ValueError("An organisation occurs on both sides of the split")
    for rows in split.values():
        if {r.truth for r in rows} != set(CLASSES[task]):
            raise ValueError("Every split must cover every class")
    return split


def fit(train: list[Example]):
    """Import optional evaluation dependencies only on this path. Fit vocabulary on training rows."""
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline

    model = make_pipeline(DictVectorizer(), LogisticRegression(C=2, max_iter=1000, random_state=17))
    model.fit([r.features for r in train], [r.truth for r in train])
    return model


def predict(task: str, model, test: list[Example]) -> list[str]:
    if model is None:
        return [e.baseline for e in test]
    threshold = THRESHOLDS[task]
    probabilities = model.predict_proba([r.features for r in test])
    return [str(model.classes_[p.argmax()]) if max(p) >= threshold else ABSTAIN for p in probabilities]


def metrics(task: str, test: list[Example], predictions: list[str]) -> dict:
    """Abstentions stay in the denominators for recall and F1. No predictions means zero precision."""
    pairs = [(e.truth, guess) for e, guess in zip(test, predictions, strict=True)]
    per_class = {}
    for label in CLASSES[task]:
        tp = pairs.count((label, label))
        predicted = sum(guess == label for _, guess in pairs)
        actual = sum(truth == label for truth, _ in pairs)
        per_class[label] = {"precision": tp / (predicted or 1), "recall": tp / (actual or 1),
                            "f1": 2 * tp / ((actual + predicted) or 1)}
    stats = {"abstentions": predictions.count(ABSTAIN),
             "errors": sum(a != b and b != ABSTAIN for a, b in pairs)}
    if task == "ownership":
        stats.update({key: round(per_class["Owned"][key], 4) for key in ("precision", "recall")})
    else:
        stats["macro_f1"] = round(sum(v["f1"] for v in per_class.values()) / len(per_class), 4)
    return stats


def compare(task: str, rules_only: bool = False, directory: Path = DATA) -> dict:
    split = examples(task, directory)
    train, test = split["train"], split["test"]
    predictions = {"rules": predict(task, None, test)}
    if not rules_only:
        model = fit(train)
        predictions["trained"] = predict(task, model, test)
        # Keep conflicts for a person. A decisive rule takes precedence in the assisted variant.
        predictions["assisted"] = [
            e.baseline if e.conflict or e.strong_rule or guess == ABSTAIN else guess
            for e, guess in zip(test, predictions["trained"], strict=True)
        ]
    known = {content_hash(row.features) for row in train}
    repeated = [row.asset for row in test if content_hash(row.features) in known]
    result = {
        "model_threshold": THRESHOLDS[task],
        "groups": {part: sorted({row.group for row in rows}) for part, rows in split.items()},
        "test_assets_sharing_a_training_feature_vector": repeated,
        "class_counts": {part: dict(sorted(Counter(r.truth for r in rows).items())) for part, rows in split.items()},
        "metrics": {name: metrics(task, test, values) for name, values in predictions.items()},
        "cases": [{"asset": row.asset, "truth": row.truth, **{k: v[i] for k, v in predictions.items()}}
                  for i, row in enumerate(test)],
    }
    if any(row.case_type for row in test):
        result["by_case_type"] = by_case_type(test, predictions)
    return result


def by_case_type(test: list[Example], predictions: dict[str, list[str]]) -> dict:
    """Errors and abstentions per scenario, so a false-positive trap that fools a method shows up."""
    out: dict[str, dict] = {}
    for i, row in enumerate(test):
        entry = out.setdefault(row.case_type or "unlabelled", {"cases": 0, "truth": row.truth})
        entry["cases"] += 1
        for name, values in predictions.items():
            slot = entry.setdefault(name, {"errors": 0, "abstentions": 0})
            if values[i] == ABSTAIN:
                slot["abstentions"] += 1
            elif values[i] != row.truth:
                slot["errors"] += 1
    return dict(sorted(out.items()))


def report(rules_only: bool = False, directory: Path = DATA) -> dict:
    # Canonical CSV text gives the same data fingerprint on Windows and Linux.
    fingerprints = {task: content_hash((directory / f"{task}.csv").read_text(encoding="utf-8")) for task in CLASSES}
    result = {"synthetic": True, "data_version": directory.name, "dataset_sha256": fingerprints,
              "features": FEATURE_VERSION, "attribution_rules": RULE_SET_VERSION,
              "model": None if rules_only else "sklearn LogisticRegression C=2",
              "tasks": {task: compare(task, rules_only, directory) for task in CLASSES}}
    if not rules_only:
        import sklearn
        result["scikit_learn"] = sklearn.__version__
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules-only", action="store_true", help="Run without scikit-learn")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--data", type=Path, default=DATA, help="Dataset folder (default: evaluation/v1)")
    args = parser.parse_args()
    try:
        output = json.dumps(report(args.rules_only, args.data), ensure_ascii=False, indent=2) + "\n"
    except ModuleNotFoundError as exc:
        if exc.name != "sklearn":
            raise
        parser.error("Install the evaluation extra or use --rules-only")
    if args.output:
        args.output.write_text(output, encoding="utf-8", newline="\n")
    else:
        print(output, end="")
