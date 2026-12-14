"""Check a seeded T1 against the snapshot file and Dev B's checkpoint (#4, #11).

Reads every T1 observation back from PostgreSQL, re-derives each evidence_id from the stored payload,
compares the rows and the Neo4j evidence_ids with demo_twin/snapshot_t1_baseline.json, then runs the
environment classifier, the scorer and the T1 advisory match on the observations read back.

    make up && make seed
    docker compose exec -T backend python - check < backend/scripts/check_t1_seed.py
    make seed SNAPSHOT=demo_twin/smoke_batch.json
    docker compose exec -T backend python - smoke < backend/scripts/check_t1_seed.py

Prints one JSON document; "problems" is empty when everything matches.
"""
import json
import sys
from collections import defaultdict

from app.config import get_settings
from app.layer1_osint.worker import clients, read_snapshot
from app.layer2_graph.evidence_store import observation_hash
from app.layer3_ai.env_classifier import classify_environment
from app.layer3_risk.risk_scorer import score_risk
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import NodeRef, Observation, ObservationBatch, RiskInputs
from app.schemas.observation import content_hash

mode = sys.argv[1] if len(sys.argv) > 1 else "check"
settings = get_settings()
graph, store = clients(settings)
twin = settings.twin_dir
out: dict = {"problems": []}
problem = out["problems"].append


def db_batch(file_batch: ObservationBatch) -> ObservationBatch:
    """Rebuild the batch purely from Postgres rows, re-deriving every evidence_id from the stored payload."""
    with store._connect() as conn:
        rows = conn.execute(
            """SELECT o.observation_id, o.scan_id, o.source, o.kind, o.label, o.key, o.edge, o.properties,
                      o.evidence_id, o.confidence, o.evidence_status, o.observed_at, o.derived_from,
                      o.observation_hash, e.evidence_type, e.payload, e.source_url
               FROM observations o JOIN evidence e USING (evidence_id) WHERE o.scan_id = %s""",
            (file_batch.scan_id,),
        ).fetchall()
    rebuilt = []
    for (oid, scan_id, source, kind, label, key, edge, props, eid, conf, status, at, derived, ohash,
         etype, payload, url) in rows:
        if isinstance(payload, dict) and set(payload) == {"__text__"}:
            payload = payload["__text__"]
        obs = Observation.model_validate({
            "observation_id": oid, "scan_id": scan_id, "source": source, "kind": kind, "label": label,
            "key": key, "edge": edge, "properties": props, "confidence": conf, "evidence_status": status,
            "observed_at": at, "derived_from": list(derived or []),
            "raw_evidence": {"type": etype, "payload": payload, "source_url": url},
        })
        if obs.evidence_id != eid.strip():
            problem(f"evidence_id not reproducible from stored payload: {oid}")
        if observation_hash(obs) != ohash:
            problem(f"observation_hash differs after DB round trip: {oid}")
        rebuilt.append(obs)
    return ObservationBatch(snapshot_id=file_batch.snapshot_id, scan_id=file_batch.scan_id,
                            organisation=file_batch.organisation, taken_at=file_batch.taken_at,
                            observations=rebuilt)


def compare_rows(file_batch: ObservationBatch, batch: ObservationBatch, tag: str) -> None:
    want = {o.observation_id: (o.evidence_id, observation_hash(o)) for o in file_batch.observations}
    got = {o.observation_id: (o.evidence_id, observation_hash(o)) for o in batch.observations}
    out[tag] = {"file_observations": len(want), "db_observations": len(got),
                "file_evidence_ids": len({v[0] for v in want.values()}),
                "db_evidence_ids": len({v[0] for v in got.values()})}
    if want.keys() != got.keys():
        problem(f"{tag}: observation ids differ, missing={sorted(want.keys() - got.keys())[:5]} "
                f"extra={sorted(got.keys() - want.keys())[:5]}")
    for oid in want.keys() & got.keys():
        if want[oid] != got[oid]:
            problem(f"{tag}: {oid} evidence_id/content differs between file and DB")


def graph_state() -> dict:
    with graph._driver.session() as s:
        nodes = s.run("MATCH (n) RETURN labels(n) AS l, properties(n) AS p").data()
        rels = s.run("MATCH (a)-[r]->(b) RETURN type(r) AS t, a.key AS f, b.key AS to, properties(r) AS p").data()
    state = {}
    for n in nodes:
        state["N|" + ":".join(sorted(n["l"])) + "|" + str(n["p"].get("key"))] = n["p"]
    for r in rels:
        state[f"E|{r['t']}|{r['f']}|{r['to']}"] = r["p"]
    return state


def compare_graph(file_batch: ObservationBatch, superset: bool = False) -> None:
    want_nodes, want_edges = defaultdict(set), defaultdict(set)
    for o in file_batch.observations:
        if o.kind == "node":
            want_nodes[(str(o.label), o.key)].add(o.evidence_id)
        else:
            want_edges[(str(o.edge.type), o.edge.from_key, o.edge.to_key)].add(o.evidence_id)
    state = graph_state()
    nodes = {}
    for k, p in state.items():
        if k.startswith("N|"):
            _, labels, key = k.split("|", 2)
            for label in labels.split(":"):
                nodes[(label, key)] = p
    edges = {tuple(k.split("|")[1:]): p for k, p in state.items() if k.startswith("E|")}
    for (label, key), ids in want_nodes.items():
        p = nodes.get((label, key))
        if p is None:
            problem(f"graph: node missing {label} {key}")
        elif (not ids <= set(p.get("evidence_ids") or [])) if superset else set(p.get("evidence_ids") or []) != ids:
            problem(f"graph: node {label} {key} evidence_ids {sorted(p.get('evidence_ids') or [])} != file {sorted(ids)}")
    for ek, ids in want_edges.items():
        p = edges.get(ek)
        if p is None:
            problem(f"graph: edge missing {ek}")
        elif (not ids <= set(p.get("evidence_ids") or [])) if superset else set(p.get("evidence_ids") or []) != ids:
            problem(f"graph: edge {ek} evidence_ids differ")
    out["graph"] = {"nodes": sum(k.startswith("N|") for k in state), "edges": len(edges),
                    "nodes_with_node_observations": len(want_nodes), "edges_expected": len(want_edges),
                    "state_hash": content_hash(state)}


def checkpoint(batch: ObservationBatch) -> None:
    """Dev B's #52 checkpoint, run on observations read back from the database."""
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
        problem(f"classifier vs labels_t1.json: {wrong}")
    if mismatched_evidence:
        problem(f"classifier/scorer evidence ids differ: {mismatched_evidence}")
    match = match_t1_script(batch)
    file_match = match_t1_script(read_snapshot(twin / "snapshot_t1_baseline.json"))
    if match is None or match != file_match:
        problem("advisory match from DB differs from file")
    out["checkpoint"] = {"assets_classified": len(predictions), "labels": len(labels), "label_mismatches": len(wrong),
                         "advisory": None if match is None else {
                             "asset": match.asset, "advisory": match.advisory.advisory_id,
                             "severity": match.cvss_severity, "evidence_ids": list(match.evidence_ids)}}


def scan_rows() -> None:
    with store._connect() as conn:
        out["scans"] = [list(map(str, r)) for r in conn.execute(
            "SELECT scan_id, status, observation_count FROM scans ORDER BY scan_id").fetchall()]
        out["counts"] = store.counts()


t1 = read_snapshot(twin / "snapshot_t1_baseline.json")
if mode == "check":
    batch = db_batch(t1)
    compare_rows(t1, batch, "t1_rows")
    with store._connect() as conn:
        other_scans = conn.execute("SELECT count(*) FROM scans WHERE scan_id <> %s", (t1.scan_id,)).fetchone()[0]
    # Alone, T1's graph evidence must match exactly; other scans may add evidence to shared nodes.
    compare_graph(t1, superset=bool(other_scans))
    checkpoint(batch)
elif mode == "smoke":
    smoke = read_snapshot(twin / "smoke_batch.json")
    sbatch = db_batch(smoke)
    compare_rows(smoke, sbatch, "smoke_rows")
    asset = NodeRef(label="Subdomain", key="uat-api.finbank-demo.internal")
    env = classify_environment(asset, sbatch.observations, in_scope=True)
    expected = {o.evidence_id for o in sbatch.observations
                if o.label == asset.label and o.key == asset.key and str(o.evidence_status) == "Observed"}
    out["smoke"] = {"uat_api_environment": str(env.environment), "evidence_ids_match": set(env.evidence_ids) == expected}
    if str(env.environment) != "UAT" or set(env.evidence_ids) != expected:
        problem("smoke sample classification differs from #52")
    compare_graph(t1, superset=True)  # shared nodes gain the sample's evidence; T1's must all remain
scan_rows()
graph.close()
print(json.dumps(out, indent=2, default=str))
