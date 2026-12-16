"""Check a seeded T1 against the snapshot file and Dev B's checkpoint (#4, #11).

Reads every T1 observation back from PostgreSQL, re-derives each evidence_id from the stored payload,
compares the rows and the Neo4j graph with demo_twin/snapshot_t1_baseline.json, then runs the
environment classifier, the scorer and the T1 advisory match on the observations read back.

    make up && make seed
    docker compose exec -T backend python - check < backend/scripts/check_t1_seed.py
    make seed SNAPSHOT=demo_twin/smoke_batch.json
    docker compose exec -T backend python - smoke < backend/scripts/check_t1_seed.py

Prints one JSON document. "problems" is empty when everything matches; otherwise the exit status is 1.

With T1 as the only scan, the graph must hold exactly T1's nodes and edges with exactly its evidence IDs.
When other scans are loaded, they may add records and evidence, so T1's must only all be present.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from typing import Any

from app.layer2_graph.evidence_payload import verified_payload
from app.layer2_graph.evidence_store import observation_hash
from app.schemas import NodeRef, Observation, ObservationBatch, RiskInputs
from app.schemas.observation import content_hash

NodeKey = tuple[str, str]            # (label, key)
EdgeKey = tuple[str, str, str]       # (type, from_key, to_key)


# ---------------------------------------------------------------------------
# Pure comparisons (unit tested)
# ---------------------------------------------------------------------------


def row_problems(file_batch: ObservationBatch, db_batch: ObservationBatch, tag: str) -> list[str]:
    want = {o.observation_id: (o.evidence_id, observation_hash(o)) for o in file_batch.observations}
    got = {o.observation_id: (o.evidence_id, observation_hash(o)) for o in db_batch.observations}
    problems = []
    if want.keys() != got.keys():
        problems.append(f"{tag}: observation ids differ, missing={sorted(want.keys() - got.keys())[:5]} "
                        f"extra={sorted(got.keys() - want.keys())[:5]}")
    problems += [f"{tag}: {oid} evidence_id/content differs between file and DB"
                 for oid in sorted(want.keys() & got.keys()) if want[oid] != got[oid]]
    return problems


def graph_problems(file_batch: ObservationBatch, nodes: list[tuple[list[str], dict[str, Any]]],
                   edges: dict[EdgeKey, dict[str, Any]], *, superset: bool) -> list[str]:
    """Compare the graph with the file.

    ``nodes`` holds (labels, properties) per Neo4j node; ``edges`` maps (type, from_key, to_key) to properties.
    Exact mode also reports graph records the file does not have.
    """
    want_nodes: dict[NodeKey, set[str]] = defaultdict(set)
    want_edges: dict[EdgeKey, set[str]] = defaultdict(set)
    for o in file_batch.observations:
        if o.kind == "node":
            want_nodes[(str(o.label), o.key)].add(o.evidence_id)
        else:
            want_edges[(str(o.edge.type), o.edge.from_key, o.edge.to_key)].add(o.evidence_id)

    def differs(ids: set[str], props: dict[str, Any]) -> bool:
        have = set(props.get("evidence_ids") or [])
        return not ids <= have if superset else have != ids

    problems: list[str] = []
    by_label: dict[NodeKey, dict[str, Any]] = {}
    for labels, props in nodes:
        keys = [(label, str(props.get("key"))) for label in labels]
        for k in keys:
            by_label[k] = props
        # An extra label (e.g. the ShadowAsset overlay) is fine; a node with no expected identity is not.
        if not superset and not any(k in want_nodes for k in keys):
            problems.append(f"graph: unexpected node {':'.join(sorted(labels))} {props.get('key')}")
    for (label, key), ids in sorted(want_nodes.items()):
        props = by_label.get((label, key))
        if props is None:
            problems.append(f"graph: node missing {label} {key}")
        elif differs(ids, props):
            problems.append(f"graph: node {label} {key} evidence_ids {sorted(props.get('evidence_ids') or [])} "
                            f"!= file {sorted(ids)}")
    for ek, ids in sorted(want_edges.items()):
        props = edges.get(ek)
        if props is None:
            problems.append(f"graph: edge missing {ek}")
        elif differs(ids, props):
            problems.append(f"graph: edge {ek} evidence_ids differ")
    if not superset:
        problems += [f"graph: unexpected edge {ek}" for ek in sorted(edges.keys() - want_edges.keys())]
    return problems


# ---------------------------------------------------------------------------
# Database access
# ---------------------------------------------------------------------------


def read_db_batch(store, file_batch: ObservationBatch, problems: list[str]) -> ObservationBatch:
    """Rebuild the batch purely from Postgres rows, re-deriving every evidence_id from the stored payload."""
    with store._connect() as conn:
        rows = conn.execute(
            """SELECT o.observation_id, o.scan_id, o.source, o.kind, o.label, o.key, o.edge, o.properties,
                      o.evidence_id, o.confidence, o.evidence_status, o.observed_at, o.derived_from,
                      o.observation_hash, e.evidence_type, e.payload, e.payload_json, e.source_url
               FROM observations o JOIN evidence e USING (evidence_id) WHERE o.scan_id = %s""",
            (file_batch.scan_id,),
        ).fetchall()
    rebuilt = []
    for (oid, scan_id, source, kind, label, key, edge, props, eid, conf, status, at, derived, ohash,
         etype, payload, original, url) in rows:
        payload = verified_payload(eid, payload, original)
        obs = Observation.model_validate({
            "observation_id": oid, "scan_id": scan_id, "source": source, "kind": kind, "label": label,
            "key": key, "edge": edge, "properties": props, "confidence": conf, "evidence_status": status,
            "observed_at": at, "derived_from": list(derived or []),
            "raw_evidence": {"type": etype, "payload": payload, "source_url": url},
        })
        if obs.evidence_id != eid.strip():
            problems.append(f"evidence_id not reproducible from stored payload: {oid}")
        if observation_hash(obs) != ohash:
            problems.append(f"observation_hash differs after DB round trip: {oid}")
        rebuilt.append(obs)
    return ObservationBatch(snapshot_id=file_batch.snapshot_id, scan_id=file_batch.scan_id,
                            organisation=file_batch.organisation, taken_at=file_batch.taken_at,
                            observations=rebuilt)


def read_graph(graph) -> tuple[list[tuple[list[str], dict[str, Any]]], dict[EdgeKey, dict[str, Any]]]:
    with graph._driver.session() as s:
        nodes = s.run("MATCH (n) RETURN labels(n) AS l, properties(n) AS p").data()
        rels = s.run("MATCH (a)-[r]->(b) RETURN type(r) AS t, a.key AS f, b.key AS to, properties(r) AS p").data()
    return [(n["l"], n["p"]) for n in nodes], {(r["t"], r["f"], r["to"]): r["p"] for r in rels}


def graph_summary(nodes, edges) -> dict[str, Any]:
    state = {f"N|{':'.join(sorted(labels))}|{props.get('key')}": props for labels, props in nodes}
    state.update({"E|" + "|".join(k): p for k, p in edges.items()})
    return {"nodes": len(nodes), "edges": len(edges), "state_hash": content_hash(state)}


def checkpoint(batch: ObservationBatch, twin, problems: list[str]) -> dict[str, Any]:
    """Dev B's #52 checkpoint, run on observations read back from the database."""
    from app.layer1_osint.worker import read_snapshot
    from app.layer3_ai.env_classifier import classify_environment
    from app.layer3_risk.risk_scorer import score_risk
    from app.layer3_risk.t1_advisory import match_t1_script

    labels = json.loads((twin / "labels_t1.json").read_bytes())
    predictions, mismatched_evidence = {}, []
    for obs in batch.observations:
        if obs.kind != "node" or str(obs.label) not in {"RootDomain", "Subdomain"}:
            continue
        asset = NodeRef(label=obs.label, key=obs.key)
        result = classify_environment(asset, batch.observations, in_scope=True)
        if result.evidence_ids != (obs.evidence_id,):
            mismatched_evidence.append(obs.key)
        score = score_risk(RiskInputs(exposure=.8, criticality=.6, blast_radius=0, confidence=obs.confidence),
                           evidence_ids=result.evidence_ids)
        if score.evidence_ids != [obs.evidence_id]:
            mismatched_evidence.append(obs.key + " (score)")
        predictions[asset.key] = str(result.environment)
    wrong = {k: (predictions.get(k), v) for k, v in labels.items() if predictions.get(k) != v}
    if wrong:
        problems.append(f"classifier vs labels_t1.json: {wrong}")
    if mismatched_evidence:
        problems.append(f"classifier/scorer evidence ids differ: {mismatched_evidence}")
    match = match_t1_script(batch)
    if match is None or match != match_t1_script(read_snapshot(twin / "snapshot_t1_baseline.json")):
        problems.append("advisory match from DB differs from file")
    return {"assets_classified": len(predictions), "labels": len(labels), "label_mismatches": len(wrong),
            "advisory": None if match is None else {
                "asset": match.asset, "advisory": match.advisory.advisory_id,
                "severity": match.cvss_severity, "evidence_ids": list(match.evidence_ids)}}


def main(argv: list[str]) -> int:
    from app.config import get_settings
    from app.layer1_osint.worker import clients, read_snapshot
    from app.layer3_ai.env_classifier import classify_environment

    mode = argv[0] if argv else "check"
    if mode not in {"check", "smoke"}:
        print(f"usage: check_t1_seed.py [check|smoke], got {mode!r}", file=sys.stderr)
        return 2
    settings = get_settings()
    graph, store = clients(settings)
    twin = settings.twin_dir
    problems: list[str] = []
    out: dict[str, Any] = {"mode": mode, "problems": problems}
    try:
        t1 = read_snapshot(twin / "snapshot_t1_baseline.json")
        with store._connect() as conn:
            other_scans = conn.execute("SELECT count(*) FROM scans WHERE scan_id <> %s", (t1.scan_id,)).fetchone()[0]
        nodes, edges = read_graph(graph)
        if mode == "check":
            batch = read_db_batch(store, t1, problems)
            problems += row_problems(t1, batch, "t1_rows")
            out["exact_graph"] = not other_scans
            problems += graph_problems(t1, nodes, edges, superset=bool(other_scans))
            out["checkpoint"] = checkpoint(batch, twin, problems)
        else:
            smoke = read_snapshot(twin / "smoke_batch.json")
            sbatch = read_db_batch(store, smoke, problems)
            problems += row_problems(smoke, sbatch, "smoke_rows")
            asset = NodeRef(label="Subdomain", key="uat-api.finbank-demo.internal")
            env = classify_environment(asset, sbatch.observations, in_scope=True)
            expected = {o.evidence_id for o in sbatch.observations
                        if o.label == asset.label and o.key == asset.key and str(o.evidence_status) == "Observed"}
            out["smoke"] = {"uat_api_environment": str(env.environment),
                            "evidence_ids_match": set(env.evidence_ids) == expected}
            if str(env.environment) != "UAT" or set(env.evidence_ids) != expected:
                problems.append("smoke sample classification differs from #52")
            # Shared nodes gain the sample's evidence; all of T1's must remain.
            problems += graph_problems(t1, nodes, edges, superset=True)
        out["graph"] = graph_summary(nodes, edges)
        with store._connect() as conn:
            out["scans"] = [list(map(str, r)) for r in conn.execute(
                "SELECT scan_id, status, observation_count FROM scans ORDER BY scan_id").fetchall()]
        out["counts"] = store.counts()
    finally:
        graph.close()
    print(json.dumps(out, indent=2, default=str))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
