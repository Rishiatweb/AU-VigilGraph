"""#4/#11: the T1 seed check must catch stale graph records and fail with a nonzero exit status."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

from app.schemas import ObservationBatch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_t1_seed.py"
T1 = Path(__file__).resolve().parents[2] / "demo_twin" / "snapshot_t1_baseline.json"

_spec = importlib.util.spec_from_file_location("check_t1_seed", SCRIPT)
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)


@pytest.fixture(scope="module")
def t1() -> ObservationBatch:
    return ObservationBatch.model_validate_json(T1.read_bytes())


def graph_of(batch: ObservationBatch):
    """The graph a correct seed produces: one node per (label, key), one edge per edge key, file evidence IDs."""
    nodes, edges = {}, {}
    for o in batch.observations:
        if o.kind == "node":
            nodes.setdefault((str(o.label), o.key), set()).add(o.evidence_id)
        else:
            edges.setdefault((str(o.edge.type), o.edge.from_key, o.edge.to_key), set()).add(o.evidence_id)
    return ([([label], {"key": key, "evidence_ids": sorted(ids)}) for (label, key), ids in nodes.items()],
            {k: {"evidence_ids": sorted(ids)} for k, ids in edges.items()})


STALE_NODE = (["Subdomain"], {"key": "stale.finbank-demo.internal", "evidence_ids": ["0" * 64]})
STALE_EDGE = ("RESOLVES_TO", "stale.finbank-demo.internal", "203.0.113.250")


def test_exact_graph_passes(t1):
    nodes, edges = graph_of(t1)
    assert check.graph_problems(t1, nodes, edges, superset=False) == []


def test_stale_node_and_edge_fail_in_exact_mode(t1):
    nodes, edges = graph_of(t1)
    nodes.append(STALE_NODE)
    edges[STALE_EDGE] = {"evidence_ids": ["0" * 64]}
    problems = check.graph_problems(t1, nodes, edges, superset=False)
    assert problems == [
        "graph: unexpected node Subdomain stale.finbank-demo.internal",
        f"graph: unexpected edge {STALE_EDGE}",
    ]


def test_other_scans_may_add_records_and_evidence(t1):
    nodes, edges = graph_of(t1)
    nodes.append(STALE_NODE)
    edges[STALE_EDGE] = {"evidence_ids": ["0" * 64]}
    nodes[0][1]["evidence_ids"] = [*nodes[0][1]["evidence_ids"], "f" * 64]
    assert check.graph_problems(t1, nodes, edges, superset=True) == []


def test_extra_evidence_or_missing_record_fails_in_exact_mode(t1):
    nodes, edges = graph_of(t1)
    nodes[0][1]["evidence_ids"] = [*nodes[0][1]["evidence_ids"], "f" * 64]
    dropped = next(iter(edges))
    del edges[dropped]
    problems = check.graph_problems(t1, nodes, edges, superset=False)
    assert len(problems) == 2
    assert problems[0].startswith(f"graph: node {nodes[0][0][0]} {nodes[0][1]['key']} evidence_ids")
    assert problems[1] == f"graph: edge missing {dropped}"


def test_overlay_label_is_not_an_unexpected_node(t1):
    nodes, edges = graph_of(t1)
    labels, props = next(n for n in nodes if n[0] == ["Subdomain"])
    labels.append("ShadowAsset")
    assert check.graph_problems(t1, nodes, edges, superset=False) == []


def test_unknown_mode_is_a_usage_error(capsys):
    assert check.main(["bogus"]) == 2


# --- integration: exit status against the test databases ---------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_exit_status_follows_problems(test_stack, monkeypatch, capsys, t1):
    from app.layer1_osint import worker

    graph, store, manifest_id = test_stack
    worker.load_batch(t1, graph, store, manifest_id=manifest_id)
    monkeypatch.setattr(worker, "clients", lambda settings: (graph, store))
    monkeypatch.setattr(graph, "close", lambda: None)  # main() closes its client; the fixture owns this one

    assert check.main(["check"]) == 0
    clean = json.loads(capsys.readouterr().out)
    assert clean["problems"] == [] and clean["exact_graph"] is True
    assert (clean["graph"]["nodes"], clean["graph"]["edges"]) == (36, 35)

    with graph._driver.session() as s:
        s.run("CREATE (:Subdomain {key: 'stale.finbank-demo.internal'})"
              "-[:RESOLVES_TO]->(:IPAddress {key: '203.0.113.250'})").consume()
    assert check.main(["check"]) == 1
    stale = json.loads(capsys.readouterr().out)
    assert (stale["graph"]["nodes"], stale["graph"]["edges"]) == (38, 36)
    assert "graph: unexpected node Subdomain stale.finbank-demo.internal" in stale["problems"]
    assert "graph: unexpected edge ('RESOLVES_TO', 'stale.finbank-demo.internal', '203.0.113.250')" in stale["problems"]
