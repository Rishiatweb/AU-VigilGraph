"""The Observation envelope: the single format every producer emits.

Passive collectors, manifest-gated verifiers, rule/ML/LLM reasoning layers,
analyst actions and the Synthetic Banking Twin all emit Observations. The
graph ingester merges them by canonical key and never needs to know which
producer created them.

Snapshot files (``demo_twin/snapshot_*.json``) are serialised
``ObservationBatch`` objects.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import AwareDatetime, Field, model_validator

from .common import REASONING_SOURCES, Confidence, Contract, EvidenceStatus, Source, content_hash, utcnow
from .edges import EdgeType, is_allowed_edge, validate_edge_properties
from .nodes import NodeLabel, canonical_key, validate_node_properties


class EvidenceType(StrEnum):
    DNS_RECORD = "dns_record"
    CT_LOG_ENTRY = "ct_log_entry"
    TLS_HANDSHAKE = "tls_handshake"
    TLS_CERTIFICATE = "tls_certificate"
    RDAP_RECORD = "rdap_record"
    BGP_RECORD = "bgp_record"
    CLOUD_PREFIX = "cloud_prefix"
    HTTP_HEADERS = "http_headers"
    HTML_SNIPPET = "html_snippet"
    JS_SNIPPET = "js_snippet"
    CSP_HEADER = "csp_header"
    API_DOCUMENT = "api_document"
    FAVICON_HASH = "favicon_hash"
    CVE_RECORD = "cve_record"
    SCAN_DATASET_RECORD = "scan_dataset_record"
    CMDB_ROW = "cmdb_row"
    MODEL_OUTPUT = "model_output"  # rule / ML / LLM reasoning output, with inputs referenced
    ANALYST_NOTE = "analyst_note"
    TWIN_FIXTURE = "twin_fixture"


class RawEvidence(Contract):
    """Immutable raw artefact. Stored once in the evidence table, keyed by its hash."""

    type: EvidenceType
    payload: str | dict[str, Any] | list[Any]
    content_hash: str | None = Field(default=None, description="Filled automatically when omitted.")
    source_url: str | None = Field(default=None, description="Where the artefact was fetched, if applicable.")

    @model_validator(mode="after")
    def _fill_hash(self) -> RawEvidence:
        expected = content_hash(self.payload)
        if self.content_hash is None:
            self.content_hash = expected
        elif self.content_hash != expected:
            raise ValueError("content_hash does not match payload")
        return self


class EdgeSpec(Contract):
    type: EdgeType
    from_label: NodeLabel
    from_key: str
    to_label: NodeLabel
    to_key: str


class Observation(Contract):
    observation_id: str = Field(default_factory=lambda: str(uuid4()))
    scan_id: str
    source: Source
    kind: Literal["node", "edge"]

    # kind == "node"
    label: NodeLabel | None = None
    key: str | None = None

    # kind == "edge"
    edge: EdgeSpec | None = None

    properties: dict[str, Any] = Field(default_factory=dict)
    raw_evidence: RawEvidence
    confidence: Confidence
    evidence_status: EvidenceStatus
    observed_at: AwareDatetime = Field(default_factory=utcnow)
    derived_from: list[str] = Field(
        default_factory=list, description="evidence_ids of the inputs, required for reasoning sources."
    )

    @model_validator(mode="after")
    def _check(self) -> Observation:
        if self.kind == "node":
            if self.label is None or self.key is None or self.edge is not None:
                raise ValueError("node observations need label and key, and no edge")
            self.key = canonical_key(self.label, self.key)
            validated = validate_node_properties(self.label, self.properties)
            self.properties = validated.model_dump(mode="json", exclude_unset=True)
        else:
            if self.edge is None or self.label is not None or self.key is not None:
                raise ValueError("edge observations need edge, and no label or key")
            e = self.edge
            if not is_allowed_edge(e.type, e.from_label, e.to_label):
                raise ValueError(f"edge {e.from_label}-[{e.type}]->{e.to_label} is not allowed by the contract")
            e.from_key = canonical_key(e.from_label, e.from_key)
            e.to_key = canonical_key(e.to_label, e.to_key)
            validated = validate_edge_properties(e.type, self.properties)
            self.properties = validated.model_dump(mode="json", exclude_unset=True)

        if self.source in REASONING_SOURCES:
            if self.evidence_status is not EvidenceStatus.INFERRED:
                raise ValueError(f"{self.source} output must be Inferred until independently verified")
            if not self.derived_from:
                raise ValueError(f"{self.source} output must list the evidence it was derived from")
        if self.evidence_status is EvidenceStatus.VERIFIED and self.source not in {Source.ANALYST, Source.TLS,
                                                                                   Source.HTTP_FINGERPRINT}:
            raise ValueError("Verified requires an authorised non-intrusive check or analyst review")
        return self

    @property
    def evidence_id(self) -> str:
        """Evidence records are content-addressed: same artefact, same ID."""
        assert self.raw_evidence.content_hash is not None
        return self.raw_evidence.content_hash


class ObservationBatch(Contract):
    """One scan's output, or one Synthetic Banking Twin snapshot file."""

    snapshot_id: str = Field(default_factory=lambda: str(uuid4()))
    scan_id: str
    organisation: str
    taken_at: AwareDatetime
    description: str | None = None
    observations: list[Observation]

    @model_validator(mode="after")
    def _same_scan(self) -> ObservationBatch:
        stray = {o.scan_id for o in self.observations} - {self.scan_id}
        if stray:
            raise ValueError(f"observations reference other scan_ids: {sorted(stray)}")
        return self
