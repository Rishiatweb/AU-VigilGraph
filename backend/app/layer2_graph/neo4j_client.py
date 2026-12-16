"""Neo4j access and the Observation ingester.

Merging rules (one transaction per batch):

* Nodes are MERGEd on (label, canonical key); edges on (type, from node, to node).
* ``first_seen``/``valid_from`` are set once; ``last_seen`` only moves forward.
* Each property remembers the evidence-status rank and the observation time of
  the observation that set it (Verified 2 > Observed 1 > Inferred 0). A
  lower-ranked observation never overwrites a higher-ranked value, so an LLM or
  rule conclusion cannot replace a collected fact; at equal rank, an older
  observation (e.g. replaying T1 after T2) never overwrites a newer value.
* ``last_seen`` and ``last_scan_id`` move together, and only forward.
* The element's ``evidence_status``/``confidence`` are those of its strongest
  observation; ``evidence_ids`` lists every evidence record that touched it.
* ``content_hash`` is the SHA-256 of the element's domain properties.
* ShadowAsset observations add the ``:ShadowAsset`` label to the underlying asset node.

Labels and relationship types cannot be Cypher parameters, so they are
interpolated only from the ``NodeLabel``/``EdgeType`` enums.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from neo4j import Driver, GraphDatabase, ManagedTransaction, Session
from neo4j.exceptions import TransientError

from app.schemas import EdgeType, EvidenceStatus, NodeLabel, Observation, ObservationBatch, content_hash

from .snapshot import merge_order

ATTRIBUTES = "attributes"
STATUS_RANK = {EvidenceStatus.INFERRED: 0, EvidenceStatus.OBSERVED: 1, EvidenceStatus.VERIFIED: 2}
_RANK_STATUS = {v: k for k, v in STATUS_RANK.items()}

#: List properties that accumulate across observations instead of being replaced: how an element
#: was found (DNS, CSP, JavaScript, an API document, ...) is a set every source adds to. Each member
#: keeps its own evidence rank in ``prop_ranks["<name>.<member>"]``.
UNION_PROPS = frozenset({"discovered_via"})

#: Bookkeeping properties managed by the ingester (never treated as domain properties).
META_KEYS = frozenset(
    {"key", "first_seen", "last_seen", "valid_from", "valid_to", "content_hash", "evidence_status",
     "confidence", "evidence_ids", "prop_ranks", "prop_seen", "first_scan_id", "last_scan_id"}
)


# ---------------------------------------------------------------------------
# Pure merge logic (unit-tested without a database)
# ---------------------------------------------------------------------------


def to_neo4j_value(value: Any) -> Any:
    """Neo4j stores primitives and homogeneous primitive lists; encode anything else as JSON."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, list) and all(isinstance(v, (bool, int, float, str)) for v in value):
        if len({type(v) for v in value}) <= 1:
            return value
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


@dataclass
class MergePlan:
    set_props: dict[str, Any]
    prop_ranks: dict[str, int]
    prop_seen: dict[str, str]
    last_seen: datetime
    last_scan_id: str
    evidence_status: str
    confidence: float
    evidence_ids: list[str]
    content_hash: str


def plan_merge(existing: dict[str, Any] | None, obs: Observation, properties: dict[str, Any]) -> MergePlan:
    """Decide what one observation changes on an existing element (``None`` if new)."""
    existing = existing or {}
    ranks: dict[str, int] = json.loads(existing.get("prop_ranks") or "{}")
    seen: dict[str, str] = json.loads(existing.get("prop_seen") or "{}")
    rank = STATUS_RANK[obs.evidence_status]
    at = obs.observed_at.astimezone(timezone.utc)
    at_iso = at.isoformat()

    def wins(slot: str) -> bool:
        old_rank = ranks.get(slot, -1)
        newer = slot not in seen or at >= datetime.fromisoformat(seen[slot])
        if rank > old_rank or (rank == old_rank and newer):
            ranks[slot], seen[slot] = rank, at_iso
            return True
        return False

    set_props: dict[str, Any] = {}
    for name, value in properties.items():
        if name in META_KEYS:
            raise ValueError(f"property name {name!r} is reserved")
        if name == ATTRIBUTES and isinstance(value, dict):
            continue
        if name in UNION_PROPS and isinstance(value, list):
            old = existing.get(name)
            old_list = [str(v) for v in old] if isinstance(old, list) else []
            # Each method keeps its own rank and time (slot "<name>.<method>"), so a method only an
            # Inferred source reported never borrows an Observed rank. Methods stored before
            # per-method slots existed take the list's old rank once.
            for m in old_list:
                if f"{name}.{m}" not in ranks and name in ranks:
                    ranks[f"{name}.{m}"], seen[f"{name}.{m}"] = ranks[name], seen.get(name, at_iso)
            for m in map(str, value):
                wins(f"{name}.{m}")
            method_slots = [k for k in ranks if k.startswith(f"{name}.")]
            if method_slots:
                ranks[name] = max(ranks[k] for k in method_slots)
                seen[name] = max(seen[k] for k in method_slots)
            merged = sorted({*old_list, *map(str, value)})
            if merged != old_list:
                set_props[name] = merged
            continue
        if wins(name):
            set_props[name] = to_neo4j_value(value)

    # ``attributes`` is a map filled by several sources (DNS sets dmarc_policy, RDAP sets
    # rdap_status, ...). Merge it key by key, each key ranked like a top-level property.
    incoming = properties.get(ATTRIBUTES)
    if isinstance(incoming, dict):
        attrs = _decode_attributes(existing.get(ATTRIBUTES))
        changed = False
        for k, v in incoming.items():
            if wins(f"{ATTRIBUTES}.{k}"):
                attrs[k], changed = v, True
        if changed or ATTRIBUTES not in existing:
            set_props[ATTRIBUTES] = to_neo4j_value(attrs)

    previous = _as_datetime(existing.get("last_seen"))
    if previous is None or at >= previous:
        last_seen, last_scan_id = at, obs.scan_id
    else:
        last_seen, last_scan_id = previous, str(existing.get("last_scan_id") or obs.scan_id)

    old_rank = STATUS_RANK.get(EvidenceStatus(existing["evidence_status"]), -1) if existing.get("evidence_status") else -1
    if rank > old_rank:
        status, confidence = obs.evidence_status, obs.confidence
    elif rank == old_rank:
        status, confidence = obs.evidence_status, max(obs.confidence, float(existing.get("confidence", 0.0)))
    else:
        status, confidence = EvidenceStatus(existing["evidence_status"]), float(existing.get("confidence", 0.0))

    evidence_ids = list(existing.get("evidence_ids") or [])
    if obs.evidence_id not in evidence_ids:
        evidence_ids.append(obs.evidence_id)

    domain = {k: v for k, v in existing.items() if k not in META_KEYS}
    domain.update(set_props)
    return MergePlan(
        set_props=set_props,
        prop_ranks=ranks,
        prop_seen=seen,
        last_seen=last_seen,
        last_scan_id=last_scan_id,
        evidence_status=str(status),
        confidence=confidence,
        evidence_ids=evidence_ids,
        content_hash=content_hash(domain),
    )


def _decode_attributes(stored: Any) -> dict[str, Any]:
    """The stored ``attributes`` value (JSON text in Neo4j, or a dict) as a dict."""
    if isinstance(stored, dict):
        return dict(stored)
    if isinstance(stored, str) and stored:
        try:
            decoded = json.loads(stored)
        except json.JSONDecodeError:
            return {}
        return decoded if isinstance(decoded, dict) else {}
    return {}


def _as_datetime(value: Any) -> datetime | None:
    """Neo4j DateTime or Python datetime -> aware UTC datetime."""
    if value is None:
        return None
    native = value.to_native() if hasattr(value, "to_native") else value
    return native.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Transaction functions
# ---------------------------------------------------------------------------


def _node_label(label: NodeLabel) -> str:
    return NodeLabel(label).value  # enum-validated, safe to interpolate


def _edge_type(edge_type: EdgeType) -> str:
    return EdgeType(edge_type).value


def _apply_plan_params(obs: Observation, plan: MergePlan) -> dict[str, Any]:
    return {
        "t": obs.observed_at.astimezone(timezone.utc),  # stored as a Neo4j DateTime
        "scan": obs.scan_id,
        "props": plan.set_props,
        "ranks": json.dumps(plan.prop_ranks, sort_keys=True),
        "seen": json.dumps(plan.prop_seen, sort_keys=True),
        "last_seen": plan.last_seen,
        "last_scan": plan.last_scan_id,
        "status": plan.evidence_status,
        "confidence": plan.confidence,
        "evidence_ids": plan.evidence_ids,
        "hash": plan.content_hash,
    }


_TOUCH = """
SET {v}.last_seen = $last_seen,
    {v}.last_scan_id = $last_scan,
    {v} += $props,
    {v}.prop_ranks = $ranks,
    {v}.prop_seen = $seen,
    {v}.evidence_status = $status,
    {v}.confidence = $confidence,
    {v}.evidence_ids = $evidence_ids,
    {v}.content_hash = $hash
"""

_ON_CREATE = "ON CREATE SET {v}.first_seen = $t, {v}.valid_from = $t, {v}.first_scan_id = $scan"


def _ingest_node(tx: ManagedTransaction, obs: Observation) -> None:
    assert obs.label is not None and obs.key is not None
    if obs.label is NodeLabel.SHADOW_ASSET:
        _ingest_shadow(tx, obs)
        return
    label = _node_label(obs.label)
    record = tx.run(f"MATCH (n:{label} {{key: $key}}) RETURN properties(n) AS p", key=obs.key).single()
    plan = plan_merge(record["p"] if record else None, obs, obs.properties)
    tx.run(
        f"MERGE (n:{label} {{key: $key}}) {_ON_CREATE.format(v='n')} {_TOUCH.format(v='n')}",
        key=obs.key,
        **_apply_plan_params(obs, plan),
    )


def _ingest_shadow(tx: ManagedTransaction, obs: Observation) -> None:
    underlying = NodeLabel(obs.properties["underlying_label"])
    label = _node_label(underlying)
    shadow_props = {f"shadow_{k}": v for k, v in obs.properties.items() if k != "underlying_label"}
    record = tx.run(f"MATCH (n:{label} {{key: $key}}) RETURN properties(n) AS p", key=obs.key).single()
    plan = plan_merge(record["p"] if record else None, obs, shadow_props)
    tx.run(
        f"MERGE (n:{label} {{key: $key}}) {_ON_CREATE.format(v='n')} SET n:ShadowAsset {_TOUCH.format(v='n')}",
        key=obs.key,
        **_apply_plan_params(obs, plan),
    )


def _ingest_edge(tx: ManagedTransaction, obs: Observation) -> None:
    e = obs.edge
    assert e is not None
    a, b, rel = _node_label(e.from_label), _node_label(e.to_label), _edge_type(e.type)
    record = tx.run(
        f"MATCH (:{a} {{key: $a}})-[r:{rel}]->(:{b} {{key: $b}}) RETURN properties(r) AS p",
        a=e.from_key, b=e.to_key,
    ).single()
    plan = plan_merge(record["p"] if record else None, obs, obs.properties)
    endpoint = (
        "ON CREATE SET {v}.first_seen = $t, {v}.valid_from = $t, {v}.last_seen = $t, {v}.first_scan_id = $scan, "
        "{v}.evidence_status = $status, {v}.confidence = $confidence, {v}.evidence_ids = $evidence_ids, "
        "{v}.prop_ranks = '{{}}', {v}.prop_seen = '{{}}', {v}.last_scan_id = $scan, {v}.content_hash = $empty_hash"
    )
    tx.run(
        f"MERGE (a:{a} {{key: $a}}) {endpoint.format(v='a')} "
        f"MERGE (b:{b} {{key: $b}}) {endpoint.format(v='b')} "
        f"MERGE (a)-[r:{rel}]->(b) {_ON_CREATE.format(v='r')} {_TOUCH.format(v='r')}",
        a=e.from_key, b=e.to_key, empty_hash=content_hash({}),
        **_apply_plan_params(obs, plan),
    )


def _ingest_all(tx: ManagedTransaction, observations: list[Observation]) -> None:
    # Nodes first, so edge endpoints normally exist with their real properties. Within that, the
    # shared ``merge_order`` decides which of two equal-status, equal-time observations wins, the
    # same way ``snapshot_state`` does.
    for obs in sorted(observations, key=lambda o: (o.kind != "node", o.label == NodeLabel.SHADOW_ASSET,
                                                   *merge_order(o))):
        if obs.kind == "node":
            _ingest_node(tx, obs)
        else:
            _ingest_edge(tx, obs)


#: Schema statements can deadlock when two processes apply the constraints at the same time on an empty
#: database (the API's startup and `make seed` straight after `make up`). They are idempotent, so retry.
SCHEMA_RETRIES = 8


def _run_schema(session: Session, statement: str, *, sleep=time.sleep) -> None:
    for attempt in range(SCHEMA_RETRIES):
        try:
            session.run(statement).consume()
            return
        except TransientError:
            if attempt == SCHEMA_RETRIES - 1:
                raise
            sleep(min(0.2 * 2 ** attempt, 5.0))


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class GraphClient:
    def __init__(self, uri: str, user: str, password: str) -> None:
        # Server notifications (e.g. "relationship type does not exist" on an empty graph) are noise here.
        self._driver: Driver = GraphDatabase.driver(uri, auth=(user, password), notifications_min_severity="OFF")

    def close(self) -> None:
        self._driver.close()

    def ping(self) -> bool:
        self._driver.verify_connectivity()
        return True

    def apply_constraints(self, path: Path) -> int:
        statements = [
            s.strip()
            for s in "\n".join(
                line for line in path.read_text(encoding="utf-8").splitlines() if not line.strip().startswith("//")
            ).split(";")
            if s.strip()
        ]
        with self._driver.session() as session:
            for statement in statements:
                _run_schema(session, statement)
        return len(statements)

    def ingest(self, batch: ObservationBatch | Iterable[Observation]) -> int:
        observations = list(batch.observations if isinstance(batch, ObservationBatch) else batch)
        with self._driver.session() as session:
            session.execute_write(_ingest_all, observations)
        return len(observations)

    def counts(self) -> dict[str, int]:
        with self._driver.session() as session:
            nodes = session.run("MATCH (n) RETURN count(n) AS c").single()["c"]
            edges = session.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"]
        return {"nodes": nodes, "edges": edges}

    def node(self, label: NodeLabel, key: str) -> dict[str, Any] | None:
        with self._driver.session() as session:
            record = session.run(
                f"MATCH (n:{_node_label(label)} {{key: $key}}) RETURN properties(n) AS p, labels(n) AS l", key=key
            ).single()
        return {**record["p"], "_labels": record["l"]} if record else None

    def wipe(self) -> None:
        """Delete every node and edge. Used by `make reset` and integration tests only."""
        with self._driver.session() as session:
            session.run("MATCH (n) DETACH DELETE n").consume()
