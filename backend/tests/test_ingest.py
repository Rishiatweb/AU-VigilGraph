"""#4: ingester merge rules (unit) and stack round trip (integration)."""

import json
import os
from pathlib import Path

import pytest

from app.layer2_graph.neo4j_client import plan_merge, to_neo4j_value
from app.schemas import NodeLabel, Observation, ObservationBatch, content_hash

from .conftest import TEST_DATABASE_URL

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
    return {**plan.set_props, "prop_ranks": json.dumps(plan.prop_ranks), "prop_seen": json.dumps(plan.prop_seen),
            "evidence_status": plan.evidence_status, "confidence": plan.confidence,
            "evidence_ids": plan.evidence_ids, "last_seen": plan.last_seen, "last_scan_id": plan.last_scan_id}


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


def obs_at(day, scan, props=None, payload="a"):
    from datetime import datetime
    return obs(props=props, payload=payload).model_copy(
        update={"observed_at": datetime.fromisoformat(f"2026-12-{day}T00:00:00+00:00"), "scan_id": scan})


def apply(state, o):
    plan = plan_merge(state, o, o.properties)
    return {**(state or {}), **plan.set_props, "prop_ranks": json.dumps(plan.prop_ranks),
            "prop_seen": json.dumps(plan.prop_seen), "evidence_status": plan.evidence_status,
            "confidence": plan.confidence, "evidence_ids": plan.evidence_ids, "last_seen": plan.last_seen,
            "last_scan_id": plan.last_scan_id}


def test_older_equal_rank_observation_does_not_overwrite_newer_value():
    t1 = obs_at(13, "scan-t1", {"resolves": True})
    t2 = obs_at(14, "scan-t2", {"resolves": False}, payload="t2")
    state = apply(apply(None, t1), t2)
    replayed = apply(state, t1)  # T1 replayed after T2
    assert replayed["resolves"] is False
    assert (replayed["last_scan_id"], replayed["last_seen"].day) == ("scan-t2", 14)


def test_last_scan_id_advances_with_last_seen():
    state = apply(apply(None, obs_at(13, "scan-t1")), obs_at(14, "scan-t2", payload="b"))
    assert (state["last_scan_id"], state["last_seen"].day) == ("scan-t2", 14)


def test_attributes_merge_by_key_across_sources():
    dns = obs_at(13, "s", {"attributes": {"spf_present": True, "dmarc_policy": "reject"}})
    rdap = obs_at(13, "s", {"resolves": True, "attributes": {"rdap_status": ["active"]}}, payload="rdap")
    state = apply(apply(None, dns), rdap)
    assert json.loads(state["attributes"]) == {"spf_present": True, "dmarc_policy": "reject", "rdap_status": ["active"]}
    # A newer value for one key replaces only that key.
    later = obs_at(14, "s2", {"attributes": {"dmarc_policy": "none"}}, payload="later")
    state = apply(state, later)
    assert json.loads(state["attributes"])["dmarc_policy"] == "none"
    assert json.loads(state["attributes"])["spf_present"] is True
    # An older replay of the same key does not roll it back.
    assert json.loads(apply(state, dns)["attributes"])["dmarc_policy"] == "none"


def test_discovered_via_accumulates_across_sources():
    vendor = dict(label="ThirdPartyVendor", key="stripe.com")
    csp = Observation.model_validate(dict(
        scan_id="s", source="http_fingerprint", kind="node", **vendor, confidence=0.8, evidence_status="Observed",
        properties={"name": "Stripe", "discovered_via": ["csp"]}, observed_at="2026-12-13T00:00:00Z",
        raw_evidence={"type": "csp_header", "payload": "a"}))
    js = csp.model_copy(update={"properties": {"discovered_via": ["js_api"]},
                                "observed_at": csp.observed_at.replace(day=14),
                                "raw_evidence": csp.raw_evidence.model_copy(update={"payload": "b"})})
    first = plan_merge(None, csp, csp.properties)
    state = {**first.set_props, "evidence_status": "Observed", "prop_ranks": json.dumps(first.prop_ranks),
             "prop_seen": json.dumps(first.prop_seen)}
    second = plan_merge(state, js, js.properties)
    assert second.set_props["discovered_via"] == ["csp", "js_api"]
    # An older replay adds nothing and removes nothing.
    state["discovered_via"] = second.set_props["discovered_via"]
    assert "discovered_via" not in plan_merge(state, csp, csp.properties).set_props


def _vendor_obs(methods, status="Observed", source="http_fingerprint", payload="x"):
    extra = {"derived_from": ["e1"]} if status == "Inferred" else {}
    return Observation.model_validate(dict(
        scan_id="s", source=source, kind="node", label="ThirdPartyVendor", key="chatassist-demo.example",
        properties={"discovered_via": methods}, confidence=0.7, evidence_status=status,
        observed_at="2026-12-13T00:00:00Z",
        raw_evidence={"type": "model_output" if status == "Inferred" else "csp_header", "payload": payload}, **extra))


@pytest.mark.parametrize("order", ["observed_first", "inferred_first"])
def test_inferred_discovery_method_keeps_its_own_rank(order):
    observed = _vendor_obs(["csp"])
    inferred = _vendor_obs(["twin"], status="Inferred", source="rule", payload="y")
    first, second = (observed, inferred) if order == "observed_first" else (inferred, observed)
    state = apply(apply(None, first), second)
    ranks = json.loads(state["prop_ranks"])
    assert state["discovered_via"] == ["csp", "twin"]
    assert (ranks["discovered_via.csp"], ranks["discovered_via.twin"]) == (1, 0)  # Observed, Inferred
    assert ranks["discovered_via"] == 1  # the list's rank is that of its strongest member


def test_both_arrival_orders_give_the_same_state():
    observed, inferred = _vendor_obs(["csp"]), _vendor_obs(["twin"], status="Inferred", source="rule", payload="y")
    a, b = apply(apply(None, observed), inferred), apply(apply(None, inferred), observed)
    assert (a["discovered_via"], a["evidence_status"]) == (b["discovered_via"], b["evidence_status"])
    assert json.loads(a["prop_ranks"]) == json.loads(b["prop_ranks"])
    assert json.loads(a["prop_seen"]) == json.loads(b["prop_seen"])


def test_methods_stored_before_per_method_ranks_take_the_old_list_rank():
    legacy = {"discovered_via": ["csp"], "evidence_status": "Observed",
              "prop_ranks": json.dumps({"discovered_via": 1}), "prop_seen": json.dumps({"discovered_via":
                                                                                         "2026-12-12T00:00:00+00:00"})}
    state = apply(legacy, _vendor_obs(["twin"], status="Inferred", source="rule", payload="y"))
    ranks = json.loads(state["prop_ranks"])
    assert (ranks["discovered_via.csp"], ranks["discovered_via.twin"], ranks["discovered_via"]) == (1, 0, 1)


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


@pytest.mark.integration
@integration
def test_seed_twice_preserves_identities_and_hashes(test_stack):
    from app.layer1_osint.worker import load_batch, read_snapshot

    graph, store, manifest_id = test_stack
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
def test_evidence_is_append_only(test_stack):
    import psycopg

    from app.layer1_osint.worker import load_batch, read_snapshot

    graph, store, manifest_id = test_stack
    load_batch(read_snapshot(SMOKE), graph, store, manifest_id=manifest_id)
    with psycopg.connect(TEST_DATABASE_URL) as conn:
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("UPDATE evidence SET evidence_type = 'tampered'")


@pytest.mark.integration
@integration
def test_reused_observation_id_with_other_content_is_rejected_before_graph(test_stack):
    from app.layer1_osint.worker import load_batch, read_snapshot
    from app.layer2_graph.evidence_store import ObservationConflictError

    graph, store, manifest_id = test_stack
    batch = read_snapshot(SMOKE)
    load_batch(batch, graph, store, manifest_id=manifest_id)
    before = graph.counts(), store.counts()
    tampered = batch.observations[2].model_copy(update={"properties": {"resolves": False}})
    bad = batch.model_copy(update={"observations": [tampered]})
    with pytest.raises(ObservationConflictError):
        load_batch(bad, graph, store, manifest_id=manifest_id)
    assert graph.node(NodeLabel.SUBDOMAIN, "uat-api.finbank-demo.internal")["resolves"] is True
    assert (graph.counts(), store.counts()["observations"]) == (before[0], before[1]["observations"])


@pytest.mark.integration
@integration
def test_replaying_t1_after_t2_keeps_t2_state(test_stack):
    from datetime import timedelta

    from app.layer1_osint.worker import load_batch, read_snapshot

    graph, store, manifest_id = test_stack
    t1 = read_snapshot(SMOKE)
    later = t1.taken_at + timedelta(days=1)

    def to_t2(o):
        update = {"scan_id": "scan-smoke-t2", "observed_at": later, "observation_id": o.observation_id + "-t2"}
        if o.kind == "node" and o.label is NodeLabel.SUBDOMAIN and o.source == "crt_sh":
            update["properties"] = {"resolves": False}  # T2: the host stopped resolving
        return o.model_copy(update=update)

    t2 = t1.model_copy(update={"scan_id": "scan-smoke-t2", "snapshot_id": "smoke-t2", "taken_at": later,
                               "observations": [to_t2(o) for o in t1.observations]})
    load_batch(t1, graph, store, manifest_id=manifest_id)
    load_batch(t2, graph, store, manifest_id=manifest_id)
    load_batch(t1, graph, store, manifest_id=manifest_id)  # replay the older scan
    node = graph.node(NodeLabel.SUBDOMAIN, "uat-api.finbank-demo.internal")
    assert node["resolves"] is False
    assert node["last_scan_id"] == "scan-smoke-t2"
    assert node["last_seen"].to_native() == later


# ---------------------------------------------------------------------------
# Constraint setup on a fresh database
# ---------------------------------------------------------------------------


class _FlakySession:
    """Fails the first ``failures`` runs with a deadlock, as two concurrent constraint loaders do."""

    def __init__(self, failures: int) -> None:
        self.failures, self.calls = failures, 0

    def run(self, statement):
        self.calls += 1
        if self.calls <= self.failures:
            from neo4j.exceptions import TransientError
            raise TransientError("Neo.TransientError.Transaction.DeadlockDetected")
        return self

    def consume(self):
        return None


def test_schema_statement_retries_a_deadlock():
    from app.layer2_graph.neo4j_client import _run_schema

    session, waits = _FlakySession(failures=2), []
    _run_schema(session, "CREATE CONSTRAINT x IF NOT EXISTS FOR (n:X) REQUIRE n.key IS UNIQUE", sleep=waits.append)
    assert session.calls == 3 and len(waits) == 2


def test_schema_statement_gives_up_after_the_retry_budget():
    from neo4j.exceptions import TransientError

    from app.layer2_graph.neo4j_client import SCHEMA_RETRIES, _run_schema

    session = _FlakySession(failures=SCHEMA_RETRIES)
    with pytest.raises(TransientError):
        _run_schema(session, "CREATE INDEX y IF NOT EXISTS FOR (n:Y) ON (n.k)", sleep=lambda _: None)
    assert session.calls == SCHEMA_RETRIES
