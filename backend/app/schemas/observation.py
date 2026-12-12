from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, JsonValue, model_validator

from .common import Confidence, Contract, EvidenceStatus, Text
from .edges import Edge
from .nodes import NodeLabel


class RawEvidence(Contract):
    type: Text
    payload: JsonValue


class Observation(Contract):
    observation_id: UUID
    scan_id: UUID
    source: Text
    kind: Literal["node", "edge"]
    label: NodeLabel
    key: Text
    properties: dict[str, JsonValue] = Field(default_factory=dict)
    edge: Edge | None = None
    raw_evidence: RawEvidence
    confidence: Confidence
    evidence_status: EvidenceStatus
    observed_at: AwareDatetime

    @model_validator(mode="after")
    def check_edge(self) -> Self:
        if (self.kind == "edge") != (self.edge is not None):
            raise ValueError("Only an edge observation must carry an edge descriptor")
        return self
