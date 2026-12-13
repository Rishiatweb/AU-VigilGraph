"""Shared helpers for collectors: deterministic observation IDs and domain utilities.

Observation IDs are UUIDv5 over the observation's content, so replaying the same
recorded responses into the same scan produces the same IDs and the store
treats the replay as a no-op.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import tldextract

from app.schemas import EdgeType, NodeLabel, Observation, Source, canonical_json

_NAMESPACE = uuid.UUID("6f1d3b1e-6a59-4a5e-9a51-0b4a1c9e2f00")
# Bundled public-suffix snapshot only: no network fetch at runtime.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(host: str) -> str:
    """'a.b.example.co.uk' -> 'example.co.uk'. Unknown suffixes (e.g. '.internal') use the last two labels."""
    host = host.strip().rstrip(".").lower()
    parts = _EXTRACT(host)
    if parts.suffix and parts.domain:
        return f"{parts.domain}.{parts.suffix}"
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


class ObservationFactory:
    """Builds Observations for one scan with a fixed collection time."""

    def __init__(self, scan_id: str, observed_at: datetime) -> None:
        self.scan_id = scan_id
        self.observed_at = observed_at

    def _id(self, body: dict[str, Any]) -> str:
        return str(uuid.uuid5(_NAMESPACE, canonical_json({"scan": self.scan_id, **body})))

    def node(
        self,
        source: Source,
        label: NodeLabel,
        key: str,
        properties: dict[str, Any],
        evidence: dict[str, Any],
        confidence: float,
    ) -> Observation:
        body = {"source": source, "kind": "node", "label": label, "key": key, "properties": properties,
                "raw_evidence": evidence}
        return Observation.model_validate(
            {**body, "observation_id": self._id(body), "scan_id": self.scan_id, "confidence": confidence,
             "evidence_status": "Observed", "observed_at": self.observed_at}
        )

    def edge(
        self,
        source: Source,
        edge_type: EdgeType,
        from_label: NodeLabel,
        from_key: str,
        to_label: NodeLabel,
        to_key: str,
        properties: dict[str, Any],
        evidence: dict[str, Any],
        confidence: float,
    ) -> Observation:
        edge = {"type": edge_type, "from_label": from_label, "from_key": from_key, "to_label": to_label,
                "to_key": to_key}
        body = {"source": source, "kind": "edge", "edge": edge, "properties": properties, "raw_evidence": evidence}
        return Observation.model_validate(
            {**body, "observation_id": self._id(body), "scan_id": self.scan_id, "confidence": confidence,
             "evidence_status": "Observed", "observed_at": self.observed_at}
        )
