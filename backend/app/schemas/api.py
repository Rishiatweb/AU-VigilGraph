"""REST response shapes shared by the backend routers and ``frontend/src/api/client.ts``.

``/graph/subgraph`` returns Cytoscape.js ``elements`` JSON directly, so the
frontend can pass it to ``cy.add()`` without reshaping.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Generic, TypeVar

from pydantic import AwareDatetime, Field

from .common import Confidence, Contract, Environment, EvidenceStatus, RiskScore, Source
from .edges import EdgeType
from .findings import Applicability, Finding, Severity
from .nodes import NodeLabel
from .observation import RawEvidence

# ---------------------------------------------------------------------------
# GET /api/v1/graph/subgraph
# ---------------------------------------------------------------------------


class CyNodeData(Contract):
    id: str = Field(description="'<Label>:<canonical key>', unique across the graph.")
    label: NodeLabel
    key: str
    display: str
    risk_score: RiskScore | None = None
    severity: Severity | None = None
    environment: Environment | None = None
    is_shadow: bool = False
    confidence: Confidence
    evidence_status: EvidenceStatus
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    changed_in_latest_scan: bool = False
    properties: dict[str, Any] = Field(default_factory=dict)


class CyNode(Contract):
    data: CyNodeData
    classes: str = Field(default="", description="Space-separated Cytoscape classes, e.g. 'shadow high-risk'.")


class CyEdgeData(Contract):
    id: str
    source: str
    target: str
    type: EdgeType
    confidence: Confidence
    evidence_status: EvidenceStatus
    on_attack_path: bool = False
    properties: dict[str, Any] = Field(default_factory=dict)


class CyEdge(Contract):
    data: CyEdgeData
    classes: str = ""


class CyElements(Contract):
    nodes: list[CyNode]
    edges: list[CyEdge]


class SubgraphResponse(Contract):
    elements: CyElements
    scan_id: str
    truncated: bool = Field(default=False, description="True when the node limit cut the result.")
    generated_at: AwareDatetime


def node_id(label: NodeLabel | str, key: str) -> str:
    return f"{NodeLabel(label)}:{key}"


# ---------------------------------------------------------------------------
# GET /api/v1/drift/diff
# ---------------------------------------------------------------------------


class ChangeType(StrEnum):
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"


class ChangeCategory(StrEnum):
    ASSET = "asset"
    SHADOW_ASSET = "shadow_asset"
    ENVIRONMENT = "environment"
    TECHNOLOGY = "technology"
    API = "api"
    CERTIFICATE = "certificate"
    DEPENDENCY = "dependency"
    VULNERABILITY = "vulnerability"
    KEV = "kev"
    RISK = "risk"


class FieldChange(Contract):
    field: str
    before: Any = None
    after: Any = None


class DriftChange(Contract):
    change_type: ChangeType
    category: ChangeCategory
    label: NodeLabel | None = None
    key: str | None = None
    edge_type: EdgeType | None = None
    title: str = Field(description="One-line human summary for the drift feed.")
    field_changes: list[FieldChange] = Field(default_factory=list)
    severity: Severity = Severity.INFO
    finding_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class DriftDiffResponse(Contract):
    t1_scan_id: str
    t2_scan_id: str
    t1_taken_at: AwareDatetime
    t2_taken_at: AwareDatetime
    summary: dict[ChangeCategory, int] = Field(default_factory=dict)
    changes: list[DriftChange]


# ---------------------------------------------------------------------------
# GET /api/v1/findings and /api/v1/findings/{id}/evidence
# ---------------------------------------------------------------------------

T = TypeVar("T")


class Page(Contract, Generic[T]):
    items: list[T]
    total: int
    offset: int = 0
    limit: int = 50


class EvidenceRecord(Contract):
    evidence_id: str
    source: Source
    collected_at: AwareDatetime
    raw_evidence: RawEvidence
    confidence: Confidence
    evidence_status: EvidenceStatus
    scan_id: str
    derived_from: list[str] = Field(default_factory=list)


class FindingEvidenceResponse(Contract):
    finding_id: str
    evidence: list[EvidenceRecord]
    applicability: Applicability | None = None


# ---------------------------------------------------------------------------
# Executive overview
# ---------------------------------------------------------------------------


class ExecutiveOverview(Contract):
    scan_id: str
    generated_at: AwareDatetime
    aggregate_risk_score: RiskScore
    asset_counts: dict[NodeLabel, int]
    shadow_asset_count: int
    exposed_non_production_count: int
    api_count: int
    undocumented_api_count: int
    third_party_count: int
    open_findings_by_severity: dict[Severity, int]
    kev_finding_count: int
    pqc_ready_ratio: Confidence = Field(description="Share of assessed in-scope TLS endpoints negotiating hybrid ML-KEM.")
    pqc_endpoint_count: int = Field(default=0, ge=0, description="TLS endpoints with handshake evidence in this scan.")
    top_finding_ids: list[str] = Field(max_length=10)
    changes_last_24h: int
    # Additive detail for the dashboard (#21); every field above keeps its meaning.
    organisation: str | None = None
    taken_at: AwareDatetime | None = None
    shadow_hosts: list[str] = Field(default_factory=list,
                                    description="Hosts the organisation's CMDB does not list (shadow candidates).")
    cmdb_checked: bool = Field(default=False, description="False when no CMDB covers this organisation.")
    pqc_status_counts: dict[str, int] = Field(default_factory=dict,
                                              description="TLS certificates by PQC status; unassessed ones as 'not_assessed'.")
    top_findings: list[Finding] = Field(default_factory=list, max_length=10)
    previous_scan_id: str | None = Field(default=None, description="The organisation's previous completed scan.")
    changes_since_previous: int | None = None
    changes_by_severity: dict[Severity, int] = Field(default_factory=dict)


class ScanListItem(Contract):
    scan_id: str
    status: str
    mode: str
    organisation: str | None = None
    taken_at: AwareDatetime | None = None
    started_at: AwareDatetime | None = None
    observation_count: int = 0
    error: str | None = None
