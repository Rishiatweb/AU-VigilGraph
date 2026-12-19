"""AU-VigilGraph shared contracts.

Change these models only through a PR reviewed by both developers: the
collectors, graph ingester, scorer, AI layer and frontend all depend on them.
"""

from .api import (
    ChangeCategory,
    ChangeType,
    CyEdge,
    CyEdgeData,
    CyElements,
    CyNode,
    CyNodeData,
    DriftChange,
    DriftDiffResponse,
    EvidenceRecord,
    ExecutiveOverview,
    ScanListItem,
    FieldChange,
    FindingEvidenceResponse,
    Page,
    SubgraphResponse,
    node_id,
)
from .common import (
    NON_PRODUCTION_ENVIRONMENTS,
    REASONING_SOURCES,
    Confidence,
    Environment,
    EvidenceStatus,
    Provenance,
    RiskScore,
    Source,
    Temporal,
    UnitScore,
    canonical_json,
    content_hash,
    utcnow,
)
from .edges import ALLOWED_EDGES, EdgeRef, EdgeType, is_allowed_edge, validate_edge_properties
from .findings import (
    AnalystAction,
    AnalystSignoff,
    Applicability,
    ApplicabilityJudgement,
    ApplicabilityVerdict,
    AttackPath,
    AttackPathNarrative,
    Finding,
    FindingStatus,
    FindingType,
    GroundedClaim,
    PreconditionCheck,
    PreconditionResult,
    RiskInputs,
    Severity,
    severity_for,
)
from .nodes import (
    ASSET_LABELS,
    OVERLAY_LABELS,
    PROPERTIES_BY_LABEL,
    NodeLabel,
    NodeRef,
    canonical_key,
    validate_node_properties,
)
from .observation import EdgeSpec, EvidenceType, Observation, ObservationBatch, RawEvidence
from .scope import (
    ControlRoomState,
    HaltRequest,
    ResumeRequest,
    SeedScanRequest,
    SeedScanResponse,
    ManifestUploadResponse,
    ScanMode,
    ScanRecord,
    ScanStatus,
    ScanTriggerRequest,
    ScopeManifest,
    SignedManifest,
)
