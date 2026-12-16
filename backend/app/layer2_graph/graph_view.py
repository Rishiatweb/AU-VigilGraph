"""An in-memory graph the read-only queries run on (#14).

Two sources give the same shape:

* ``GraphView.from_graph``: the cumulative Neo4j graph, every element ever observed with its
  latest merged properties. Used when no scan is named.
* ``GraphView.from_batch``: one stored scan rebuilt from its own observations
  (``snapshot_state``), so its membership, properties and evidence are those of that scan,
  whatever was loaded after it.

The Neo4j graph cannot answer for a past scan: an element shared by two scans carries the
later scan's ``last_scan_id`` and properties once the later scan is loaded.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.schemas import NodeLabel, ObservationBatch

from .neo4j_client import META_KEYS, GraphClient
from .snapshot import snapshot_state

NodeRef = tuple[str, str]  # (label, key)
EPOCH = datetime.fromtimestamp(0, tz=timezone.utc)
_SHADOW = NodeLabel.SHADOW_ASSET.value


@dataclass
class ViewNode:
    label: str
    key: str
    props: dict[str, Any] = field(default_factory=dict)
    is_shadow: bool = False
    confidence: float = 0.0
    evidence_status: str = "Observed"
    first_seen: datetime = EPOCH
    last_seen: datetime = EPOCH
    evidence_ids: list[str] = field(default_factory=list)

    @property
    def ref(self) -> NodeRef:
        return self.label, self.key


@dataclass
class ViewEdge:
    type: str
    source: NodeRef
    target: NodeRef
    props: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    evidence_status: str = "Observed"
    first_seen: datetime = EPOCH
    last_seen: datetime = EPOCH
    evidence_ids: list[str] = field(default_factory=list)


@dataclass
class GraphView:
    scan_id: str | None
    nodes: dict[NodeRef, ViewNode]
    edges: list[ViewEdge]
    out: dict[NodeRef, list[ViewEdge]] = field(init=False)

    def __post_init__(self) -> None:
        self.edges.sort(key=lambda e: (e.source, e.type, e.target))
        self.out = defaultdict(list)
        for e in self.edges:
            self.out[e.source].append(e)

    # -- sources ----------------------------------------------------------------------------

    @classmethod
    def from_batch(cls, batch: ObservationBatch) -> GraphView:
        nodes: dict[NodeRef, ViewNode] = {}
        edges: list[ViewEdge] = []
        shadows = []
        for el in snapshot_state(batch.observations).values():
            seen = {"confidence": el.confidence, "evidence_status": el.evidence_status,
                    "first_seen": el.first_seen or EPOCH, "last_seen": el.last_seen or EPOCH,
                    "evidence_ids": sorted(el.evidence_ids)}
            if el.kind == "edge":
                edges.append(ViewEdge(type=str(el.edge_type), source=(str(el.from_label), str(el.from_key)),
                                      target=(str(el.to_label), str(el.to_key)), props=dict(el.props), **seen))
            elif el.label is NodeLabel.SHADOW_ASSET:
                shadows.append((el, seen))
            else:
                nodes[(str(el.label), el.key)] = ViewNode(label=str(el.label), key=el.key, props=dict(el.props),
                                                          **seen)
        # A ShadowAsset observation marks the underlying host, as the ingester does with a second label.
        for el, seen in shadows:
            label = str(el.props.get("underlying_label") or NodeLabel.SUBDOMAIN)
            node = nodes.setdefault((label, el.key), ViewNode(label=label, key=el.key, **seen))
            node.is_shadow = True
            node.props.update({f"shadow_{k}": v for k, v in el.props.items() if k != "underlying_label"})
            node.evidence_ids = sorted({*node.evidence_ids, *seen["evidence_ids"]})
        # Edge endpoints without a node observation exist in the graph as bare nodes.
        for e in edges:
            for ref in (e.source, e.target):
                if ref not in nodes:
                    nodes[ref] = ViewNode(label=ref[0], key=ref[1], confidence=e.confidence,
                                          evidence_status=e.evidence_status, first_seen=e.first_seen,
                                          last_seen=e.last_seen, evidence_ids=list(e.evidence_ids))
        return cls(scan_id=batch.scan_id, nodes=nodes, edges=edges)

    @classmethod
    def from_graph(cls, graph: GraphClient) -> GraphView:
        with graph._driver.session() as session:
            node_rows = session.run("MATCH (n) RETURN labels(n) AS labels, properties(n) AS p").data()
            edge_rows = session.run(
                f"""MATCH (a)-[r]->(b)
                    RETURN [l IN labels(a) WHERE l <> '{_SHADOW}'][0] AS a_label, a.key AS a_key,
                           [l IN labels(b) WHERE l <> '{_SHADOW}'][0] AS b_label, b.key AS b_key,
                           type(r) AS type, properties(r) AS p"""
            ).data()
        nodes: dict[NodeRef, ViewNode] = {}
        for row in node_rows:
            labels = [label for label in row["labels"] if label != _SHADOW]
            if not labels or row["p"].get("key") is None:
                continue
            p = row["p"]
            node = ViewNode(label=labels[0], key=p["key"], props=_domain(p), is_shadow=_SHADOW in row["labels"],
                            **_meta(p))
            nodes[node.ref] = node
        edges = [ViewEdge(type=row["type"], source=(row["a_label"], row["a_key"]),
                          target=(row["b_label"], row["b_key"]), props=_domain(row["p"]), **_meta(row["p"]))
                 for row in edge_rows if (row["a_label"], row["a_key"]) in nodes
                 and (row["b_label"], row["b_key"]) in nodes]
        return cls(scan_id=None, nodes=nodes, edges=edges)


def _decode(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in "{[":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _time(value: Any) -> datetime:
    if value is None:
        return EPOCH
    native = value.to_native() if hasattr(value, "to_native") else value
    return native.astimezone(timezone.utc)


def _domain(p: dict[str, Any]) -> dict[str, Any]:
    return {k: _decode(v) for k, v in p.items() if k not in META_KEYS}


def _meta(p: dict[str, Any]) -> dict[str, Any]:
    return {"confidence": float(p.get("confidence") or 0.0), "evidence_status": p.get("evidence_status") or "Observed",
            "first_seen": _time(p.get("first_seen")), "last_seen": _time(p.get("last_seen")),
            "evidence_ids": sorted(p.get("evidence_ids") or [])}
