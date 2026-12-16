"""Merged element state of one snapshot, rebuilt from its observations.

The graph ingester and this module merge observations of one element the same way:

* each property goes to the strongest evidence status, then to the later observation time;
* ``attributes`` merge key by key and ``discovered_via`` accumulates;
* ties (same status, same time) go to the observation that sorts last by ``merge_order``,
  which depends only on the observation's content, never on its scan or batch position.

The drift engine compares two such states, and the graph queries read one when they are
asked about a past scan, so a scan's view never depends on what was loaded after it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.schemas import EdgeType, NodeLabel, Observation, Source, node_id

STATUS_ORDER = {"Inferred": 0, "Observed": 1, "Verified": 2}


#: Pipeline stage of each source. A replayed scan gives a passive collector and the verifier that
#: follows it the same collection time; the later stage (a TLS handshake over a CT listing) wins.
SOURCE_STAGE = {
    **{s: 1 for s in (Source.HTTP_FINGERPRINT, Source.TLS, Source.JS_PARSE, Source.API_DOC)},
    **{s: 2 for s in (Source.RULE, Source.ML, Source.LLM)},
    Source.ANALYST: 3,
}


def merge_order(obs: Observation) -> tuple[datetime, int, str, str]:
    """Order in which observations of one element are applied; the last one wins a tie.

    Shared with the ingester: observation time, then pipeline stage, then the content-addressed
    evidence ID, then the canonical properties. It depends on the observation's content only,
    never on its scan or its position in a batch (the observation ID is a random UUID, and a
    batch's order is not kept in the evidence store).
    """
    return (obs.observed_at, SOURCE_STAGE.get(Source(obs.source), 0), obs.evidence_id,
            json.dumps(obs.properties, sort_keys=True, default=str))


@dataclass
class Element:
    kind: str                     # node | edge
    label: NodeLabel | None
    key: str
    edge_type: EdgeType | None = None
    from_label: NodeLabel | None = None
    from_key: str | None = None
    to_label: NodeLabel | None = None
    to_key: str | None = None
    props: dict[str, Any] = field(default_factory=dict)
    evidence_ids: list[str] = field(default_factory=list)
    evidence_status: str = "Observed"
    confidence: float = 0.0
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    @property
    def ident(self) -> tuple[str, ...]:
        if self.kind == "node":
            return ("node", str(self.label), self.key)
        return ("edge", str(self.edge_type), str(self.from_label), str(self.from_key), str(self.to_label),
                str(self.to_key))

    @property
    def content_hash(self) -> str:
        return json.dumps(self.props, sort_keys=True, default=str)


def _merge(target: dict[str, Any], props: dict[str, Any]) -> None:
    for name, value in props.items():
        if name == "attributes" and isinstance(value, dict):
            attrs = dict(target.get("attributes") or {})
            attrs.update(value)
            target["attributes"] = attrs
        elif name == "discovered_via" and isinstance(value, list):
            target[name] = sorted({*map(str, target.get(name) or []), *map(str, value)})
        else:
            target[name] = value


def snapshot_state(observations: Iterable[Observation]) -> dict[tuple[str, ...], Element]:
    """Merged element state of one snapshot, keyed by canonical identity."""
    ordered = sorted(observations, key=lambda o: (STATUS_ORDER[str(o.evidence_status)], *merge_order(o)))
    state: dict[tuple[str, ...], Element] = {}
    for o in ordered:
        if o.kind == "node":
            element = Element("node", o.label, o.key or "")
        else:
            e = o.edge
            element = Element("edge", None, f"{node_id(e.from_label, e.from_key)} -> {node_id(e.to_label, e.to_key)}",
                              e.type, e.from_label, e.from_key, e.to_label, e.to_key)
        current = state.setdefault(element.ident, element)
        _merge(current.props, o.properties)
        if o.evidence_id not in current.evidence_ids:
            current.evidence_ids.append(o.evidence_id)
        # Ascending status order: a stronger status replaces the confidence, an equal one keeps the maximum.
        status = str(o.evidence_status)
        if current.first_seen is None or STATUS_ORDER[status] > STATUS_ORDER[current.evidence_status]:
            current.evidence_status, current.confidence = status, o.confidence
        else:
            current.confidence = max(current.confidence, o.confidence)
        current.first_seen = min(filter(None, (current.first_seen, o.observed_at)))
        current.last_seen = max(filter(None, (current.last_seen, o.observed_at)))
    return state
