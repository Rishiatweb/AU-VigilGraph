"""Benchmark (#26): measured detection, false-positive and grounding results on the synthetic fixtures.

    python -m scripts.benchmark                    # print the JSON
    python -m scripts.benchmark --output ../docs/benchmark-v1.json

Everything is replayed offline from committed fixtures and compared with expected values written
from what each fixture serves or plants (``demo_twin/evaluation/benchmark_truth.json``), never from
pipeline output. Attribution and environment come from the saved model comparison on evaluation set
v2. No network, database or model provider is used, and the output is identical on every run.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import anyio

from app.config import Settings, get_settings
from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.manifest import Scope
from app.layer1_osint.active_verify import build_verifier
from app.layer1_osint.base import SourceMode
from app.layer1_osint.passive_ct_dns import build_collector
from app.layer2_graph.graph_view import GraphView
from app.layer2_graph.queries import supply_chain_paths
from app.layer3_risk.drift_engine import diff_batches
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import ObservationBatch, ScopeManifest, SignedManifest

ROOT = Path(__file__).resolve().parents[2]
TWIN = ROOT / "demo_twin"
TRUTH = TWIN / "evaluation" / "benchmark_truth.json"
RECORDING = TWIN / "recordings" / "passive-finbank-demo"
COMPARISON = ROOT / "docs" / "model-comparison-v2.json"
HOSTS = {"RootDomain", "Subdomain"}


def rate(hit: int, total: int) -> float | None:
    return round(hit / total, 4) if total else None


def scores(expected: set, found: set) -> dict:
    tp = len(expected & found)
    return {"expected": len(expected), "found": len(found), "true_positives": tp,
            "false_positives": sorted(map(str, found - expected)), "false_negatives": sorted(map(str, expected - found)),
            "precision": rate(tp, len(found)), "recall": rate(tp, len(expected))}


def load(name: str) -> ObservationBatch:
    return ObservationBatch.model_validate_json((TWIN / name).read_bytes())


# ---------------------------------------------------------------------------
# Active fixture: technologies, vendors, PQC, APIs
# ---------------------------------------------------------------------------


def replay_active() -> GraphView:
    signed = SignedManifest.model_validate_json((TWIN / "signed_manifest.json").read_bytes())
    scope = Scope(ScopeManifest.model_validate(signed.manifest.model_dump()))
    base = build_collector(scope, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("benchmark")
    verifier = build_verifier(scope, SourceMode.REPLAY, RECORDING, room=ControlRoom())

    async def run() -> ObservationBatch:
        async with verifier:
            return await verifier.verify(base)

    return GraphView.from_batch(anyio.run(run))


def active_fixture(view: GraphView, truth: dict) -> dict:
    techs = {(e.source[1], view.nodes[e.target].props.get("product"), view.nodes[e.target].props.get("version"))
             for e in view.edges if e.type == "RUNS_TECH" and e.target[0] == "Technology"}
    expected_techs = {(t["host"], t["product"], t["version"]) for t in truth["technologies"]}
    truth_hosts = {v["host"] for v in truth["vendors"]}
    vendors = {(e.source[1], e.target[1]) for e in view.edges
               if e.target[0] == "ThirdPartyVendor" and e.source[1] in truth_hosts
               and e.type in ("LOADS_SCRIPT", "DEPENDS_ON", "PROTECTED_BY", "AUTHENTICATES_VIA")}
    expected_vendors = {(v["host"], v["vendor"]) for v in truth["vendors"]}
    pqc_found = {}
    for e in view.edges:
        if e.type == "PROTECTED_BY" and e.target[0] == "TLSCertificate":
            status = (e.props.get("attributes") or {}).get("pqc_status")
            if e.source[1] in {p["host"] for p in truth["pqc"]}:
                pqc_found[e.source[1]] = status or "unknown"
    pqc_correct = [p["host"] for p in truth["pqc"] if pqc_found.get(p["host"]) == p["status"]]
    apis = {n.key: n.props for ref, n in view.nodes.items() if ref[0] == "APIEndpoint"}
    expected_apis = {a["url"]: a for a in truth["apis"]}
    documented_ok = [u for u, a in expected_apis.items() if u in apis and apis[u].get("documented") == a["documented"]]
    auth_cases = [u for u, a in expected_apis.items() if a["auth"]]
    auth_ok = [u for u in auth_cases if u in apis and apis[u].get("auth_scheme") == expected_apis[u]["auth"]]
    other_vendors = sorted({e.target[1] for e in view.edges if e.target[0] == "ThirdPartyVendor"}
                           - {v for _, v in expected_vendors})
    return {
        "technology": scores(expected_techs, techs),
        "third_parties_http": scores(expected_vendors, vendors),
        "third_parties_dns_not_scored": other_vendors,
        "pqc": {"hosts": len(truth["pqc"]), "correct": len(pqc_correct), "accuracy": rate(len(pqc_correct), len(truth["pqc"])),
                "wrong": sorted(set(p["host"] for p in truth["pqc"]) - set(pqc_correct))},
        "apis": {**scores(set(expected_apis), set(apis)),
                 "documented_flag_correct": len(documented_ok), "documented_flag_accuracy": rate(len(documented_ok), len(expected_apis)),
                 "undocumented_expected": sum(1 for a in expected_apis.values() if not a["documented"]),
                 "auth_scheme_correct": len(auth_ok), "auth_scheme_cases": len(auth_cases),
                 "auth_scheme_accuracy": rate(len(auth_ok), len(auth_cases))},
    }


# ---------------------------------------------------------------------------
# Twin snapshots: advisory matching, drift alerts, CMDB omissions, grounding, evidence age
# ---------------------------------------------------------------------------


def twin(truth: dict) -> dict:
    from app.api.v1.drift import load_cmdb, organisation_key
    from scripts.check_reference_coverage import coverage_report

    t1, t2 = load("snapshot_t1_baseline.json"), load("snapshot_t2_drift.json")
    cmdb = load_cmdb(TWIN / "cmdb_inventory.csv")[organisation_key(t1.organisation)]
    diff = diff_batches(t1, t2, cmdb=cmdb)
    alerts = [c for c in diff.changes if c.severity in ("critical", "high", "medium")]
    planned = truth["t2_planned_changes"]
    detected = [p["id"] for p in planned if any(p["match"] in c.title for c in diff.changes)]
    explained = [c.title for c in alerts if any(p["match"] in c.title for p in planned)]

    omissions = {}
    for name, batch in (("t1", t1), ("t2", t2)):
        hosts = {k for (label, k) in GraphView.from_batch(batch).nodes if label in HOSTS}
        omissions[name] = scores(set(truth["cmdb_omissions"][name]), {h for h in hosts if h not in cmdb})
    shadow_alerts = [c.key for c in diff.changes if c.category == "shadow_asset"]

    # Grounding: every claim cites evidence that exists in the snapshot it describes.
    ids = {"t1": {o.evidence_id for o in t1.observations}, "t2": {o.evidence_id for o in t2.observations}}
    grounded = [c for c in diff.changes if c.evidence_ids and set(c.evidence_ids) <= (
        ids["t2"] if c.change_type == "added" else ids["t1"] if c.change_type == "removed" else ids["t1"] | ids["t2"])]
    paths = supply_chain_paths(GraphView.from_batch(t2))
    paths_grounded = [p for p in paths if p.evidence_ids and set(p.evidence_ids) <= ids["t2"]]

    reference = coverage_report()
    examples = reference["fictional_product_example"]["examples"]
    match = match_t1_script(t1)
    ages = {name: max((b.taken_at - o.observed_at).days for o in b.observations) for name, b in (("t1", t1), ("t2", t2))}
    return {
        "advisory_matching": {
            "t1_component_matched": match is not None and match.advisory.advisory_id == "DEMO-UI-001",
            "version_examples": {e["technology_key"].split(":")[5]: e["product_match"] for e in examples},
            "version_examples_correct": sum(1 for e in examples if (e["technology_key"].split(":")[5] == "1.0")
                                            == (e["product_match"] == "match")),
            "public_records_without_product_data": sum(1 for r in reference["public_scoring_only"]["records"]
                                                       if r["product_match"] == "unknown"),
            "t2_kev_paths": [f"{p.host} -> {' -> '.join(p.vendors)} -> {p.vulnerability}" for p in paths if p.kev],
        },
        "drift_t1_t2": {
            "changes": len(diff.changes), "alerts_medium_or_above": len(alerts),
            "planned_changes": len(planned), "planned_detected": len(detected),
            "planned_missed": sorted({p["id"] for p in planned} - set(detected)),
            "alerts_explained_by_plan": len(explained), "alert_precision": rate(len(explained), len(alerts)),
            "unexplained_alerts": sorted(c.title for c in alerts if c.title not in explained),
        },
        "cmdb_omissions": omissions,
        "shadow_alerts_t2": {"alerts": shadow_alerts, "note": "Raised only with an Owned decision and a CMDB miss; "
                             "preview and sandbox-cards were already present in T1, so they are not new."},
        "grounding": {
            "drift_changes": len(diff.changes), "drift_changes_grounded": len(grounded),
            "drift_grounding_rate": rate(len(grounded), len(diff.changes)),
            "supply_chain_paths": len(paths), "paths_grounded": len(paths_grounded),
        },
        "evidence_age_days": {**ages, "reference_retrieved": reference["public_scoring_only"]["kev_retrieved_at"][:10],
                              "reference_as_of": reference["fictional_product_example"]["as_of"]},
    }


def applicability() -> dict:
    from app.layer3_ai.cve_applicability import ApplicabilityReview
    from app.layer3_ai.llm_gateway import Gateway
    from scripts.check_applicability import CASES, example

    expected = {"affected": "applies", "unaffected": "not_applies", "uncertain": "uncertain"}
    service = ApplicabilityReview(Gateway(Settings(_env_file=None, llm_enabled=False)))
    rows = {}
    for name, signals in CASES.items():
        finding, batch = example(signals)
        result = asyncio.run(service.review(finding, batch))
        ids = {o.evidence_id for o in batch.observations}
        cited = {e for c in result.applicability.preconditions_checked for e in c.evidence_ids}
        rows[name] = {"verdict": result.applicability.verdict.value, "expected": expected[name],
                      "status": result.status.value, "citations_resolve": cited <= ids,
                      "score_kept": result.risk_score == finding.risk_score}
    candidates = [r for r in rows.values() if r["expected"] == "not_applies"]
    return {"cases": rows, "correct": sum(r["verdict"] == r["expected"] for r in rows.values()), "total": len(rows),
            "not_applicable_down_ranked": sum(r["status"] == "suppressed" for r in candidates),
            "not_applicable_candidates": len(candidates),
            "uncertain_kept_open": rows["uncertain"]["status"] == "open",
            "all_citations_resolve": all(r["citations_resolve"] for r in rows.values()),
            "provider": "offline (LLM_ENABLED=false); the model can only confirm the local verdict"}


def comparison() -> dict:
    saved = json.loads(COMPARISON.read_text(encoding="utf-8"))
    out = {"data_version": saved["data_version"], "scikit_learn": saved.get("scikit_learn")}
    for task, data in saved["tasks"].items():
        rows = {}
        for method, m in data["metrics"].items():
            row = dict(m)
            if task == "ownership":
                cases = data["cases"]
                row["false_positive_owned"] = sum(1 for c in cases if c[method] == "Owned" and c["truth"] == "NotOwned")
                row["false_negative_owned"] = sum(1 for c in cases if c["truth"] == "Owned" and c[method] != "Owned")
            rows[method] = row
        out[task] = {"test_cases": len(data["cases"]), "train_cases": sum(data["class_counts"]["train"].values()),
                     "repeated_feature_vectors": len(data["test_assets_sharing_a_training_feature_vector"]),
                     "methods": rows}
    return out


def report() -> dict:
    truth = json.loads(TRUTH.read_text(encoding="utf-8"))
    return {"synthetic": True, "benchmark_version": "v1",
            "attribution_and_environment": comparison(),
            "active_fixture": active_fixture(replay_active(), truth["active_fixture"]),
            "twin": twin(truth), "cve_applicability": applicability()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    text = json.dumps(report(), ensure_ascii=False, indent=2, default=str) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
