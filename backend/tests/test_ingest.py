"""#4: ingester merge rules (unit) and stack round trip (integration)."""

import json
import os
from pathlib import Path

import pytest

from app.layer2_graph.neo4j_client import plan_merge, to_neo4j_value
from app.schemas import NodeLabel, Observation, ObservationBatch, content_hash

SMOKE = Path(__file__).resolve().parents[2] / "demo_twin" / "smoke_batch.json"


def obs(status="Observed", source="dns", confidence=0.9, props=None, payload="a"):
    extra = {"derived_from": ["e1"]} if source in ("rule", "ml", "llm") else {}
    return Observation.model_validate(dict(
        scan_id="s", source=source, kind="node", label="Subdomain", key="x.finbank-demo.internal",
        properties=props if props is not None else {"resolves": True}, confidence=confidence,
        evidence_status=status, observed_at="2026-12-13T00:00:00Z",
        raw_evidence={"type": "dns_record" if source == "dns" else "model_output", "payload": payload}, **extra,
    ))


def test_new_node_takes_all_properties():
    o = obs()
    plan = plan_merge(None, o, o.properties)
    assert plan.set_props == {"resolves": True}
    assert plan.prop_ranks == {"resolves": 1}
    assert (plan.evidence_status, plan.confidence, plan.evidence_ids) == ("Observed", 0.9, [o.evidence_id])
    assert plan.content_hash == content_hash({"resolves": True})


def existing_after(o):
    plan = plan_merge(None, o, o.properties)
    return {**plan.set_props, "prop_ranks": json.dumps(plan.prop_ranks), "evidence_status": plan.evidence_status,
            "confidence": plan.confidence, "evidence_ids": plan.evidence_ids}


def test_inferred_cannot_overwrite_observed_but_can_add():
    observed = existing_after(obs())
    inferred = obs("Inferred", "rule", props={"resolves": False, "environment": "UAT"}, payload="b")
    plan = plan_merge(observed, inferred, inferred.properties)
    assert plan.set_props == {"environment": "UAT"}
    assert plan.evidence_status == "Observed"  # strongest observation still wins
    assert len(plan.evidence_ids) == 2


def test_verified_overwrites_observed():
    observed = existing_after(obs())
    verified = obs("Verified", "analyst", props={"resolves": False}, payload="c")
    plan = plan_merge(observed, verified, verified.properties)
    assert plan.set_props == {"resolves": False}
    assert plan.evidence_status == "Verified"


def test_replay_is_stable():
    o = obs()
    first = existing_after(o)
    plan = plan_merge(first, o, o.properties)
    assert plan.evidence_ids == first["evidence_ids"]
    assert plan.content_hash == content_hash({"resolves": True})


def test_reserved_property_names_rejected():
    o = obs()
    with pytest.raises(ValueError):
        plan_merge(None, o, {"last_seen": "x"})


@pytest.mark.parametrize(
    ("value", "expected"),
    [(1, 1), ("a", "a"), (["a", "b"], ["a", "b"]), ({"k": 1}, '{"k":1}'), ([1, "a"], '[1,"a"]'),
     ([{"k": 1}], '[{"k":1}]')],
)
def test_neo4j_value_encoding(value, expected):
    assert to_neo4j_value(value) == expected


def test_smoke_snapshot_is_valid():
    batch = ObservationBatch.model_validate_json(SMOKE.read_text(encoding="utf-8"))
    assert batch.scan_id == "scan-smoke-0001"


# --- integration: needs `make up` -------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.fixture
def stack():
    from app.config import get_settings
    from app.layer1_osint.worker import clients

    from app.layer1_osint.worker import register_manifest

    settings = get_settings()
    graph, store = clients(settings)
    graph.wipe()
    store.wipe()
    manifest_id = register_manifest(settings.twin_dir / "signed_manifest.json", store, settings.trusted_keys)
    yield graph, store, manifest_id
    graph.close()


@pytest.mark.integration
@integration
def test_seed_twice_preserves_identities_and_hashes(stack):
    from app.layer1_osint.worker import load_batch, read_snapshot

    graph, store, manifest_id = stack
    batch = read_snapshot(SMOKE)
    first = load_batch(batch, graph, store, manifest_id=manifest_id)
    node1 = graph.node(NodeLabel.SUBDOMAIN, "uat-api.finbank-demo.internal")
    second = load_batch(batch, graph, store, manifest_id=manifest_id)
    node2 = graph.node(NodeLabel.SUBDOMAIN, "uat-api.finbank-demo.internal")

    assert first.graph == second.graph == {"nodes": 6, "edges": 5}
    assert (first.new_evidence, first.new_observations) == (8, 11)
    assert (second.new_evidence, second.new_observations) == (0, 0)
    assert node1["content_hash"] == node2["content_hash"]
    assert node1["evidence_ids"] == node2["evidence_ids"]
    assert node1["first_seen"] == node2["first_seen"]
    # The rule's "resolves: False" did not overwrite the observed DNS fact; its environment was added.
    assert node2["resolves"] is True and node2["environment"] == "UAT"
    assert node2["evidence_status"] == "Observed"
    counts = store.counts()
    assert (counts["evidence"], counts["observations"], counts["scans"]) == (8, 11, 1)
    record = store.get_evidence(node2["evidence_ids"][0])
    assert record and record[0].raw_evidence.content_hash == node2["evidence_ids"][0]


@pytest.mark.integration
@integration
def test_evidence_is_append_only(stack):
    import psycopg

    from app.config import get_settings
    from app.layer1_osint.worker import load_batch, read_snapshot

    graph, store, manifest_id = stack
    load_batch(read_snapshot(SMOKE), graph, store, manifest_id=manifest_id)
    with psycopg.connect(get_settings().database_url) as conn:
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("UPDATE evidence SET evidence_type = 'tampered'")
