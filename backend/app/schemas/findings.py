"""Findings, risk inputs, CVE applicability verdicts and supply-chain attack paths.

Risk scores are computed by ``layer3_risk.risk_scorer`` from ``RiskInputs``
with the deterministic formula in proposal Section 3.5. The LLM never sets a
score: it only fills ``Applicability`` and attack-path narratives, which stay
Inferred and are grounded against the graph before display.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .common import Confidence, Contract, EvidenceStatus, RiskScore, UnitScore, utcnow
from .edges import EdgeRef
from .nodes import NodeRef


class FindingType(StrEnum):
    VULNERABILITY = "vulnerability"
    EXPOSED_NON_PRODUCTION = "exposed_non_production"
    SHADOW_ASSET = "shadow_asset"
    UNDOCUMENTED_API = "undocumented_api"
    UNAUTHENTICATED_API = "unauthenticated_api"
    DANGLING_CNAME = "dangling_cname"
    VULNERABLE_THIRD_PARTY_SCRIPT = "vulnerable_third_party_script"
    MISSING_SRI = "missing_sri"
    CERTIFICATE_EXPIRY = "certificate_expiry"
    WEAK_TLS = "weak_tls"
    PQC_NOT_READY = "pqc_not_ready"
    EXPOSED_ADMIN_INTERFACE = "exposed_admin_interface"
    SUPPLY_CHAIN_PATH = "supply_chain_path"


class FindingStatus(StrEnum):
    OPEN = "open"
    SUPPRESSED = "suppressed"  # down-ranked by applicability analysis, never deleted
    ACCEPTED = "accepted"  # risk accepted by an analyst
    RESOLVED = "resolved"  # no longer observed in the latest scan


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


def severity_for(score: float) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 60:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM
    if score >= 20:
        return Severity.LOW
    return Severity.INFO


class RiskInputs(Contract):
    """Inputs to R = max(R_pre, 27 * I_KEV), R_pre = 100 * Q * [0.25E + 0.25C + 0.30 max(V, K) + 0.20B].

    All inputs are normalised to [0, 1]. V = (CVSS / 10) * EPSS percentile.
    K = 0.9 when an applicable CVE is KEV-listed, otherwise 0.
    """

    exposure: UnitScore = Field(description="E")
    criticality: UnitScore = Field(description="C")
    vulnerability: UnitScore = Field(default=0.0, description="V = CVSS_norm * EPSS_pct")
    kev_floor: float = Field(default=0.0, description="K: 0.9 if KEV-listed and applicable, else 0")
    blast_radius: UnitScore = Field(description="B")
    confidence: Confidence = Field(description="Q")
    kev_listed: bool = Field(default=False, description="I_KEV")
    # Raw values kept for display and audit
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    epss_percentile: UnitScore | None = None
    explanation: dict[str, str] = Field(default_factory=dict, description="Why each input has its value.")

    @model_validator(mode="after")
    def _kev_consistency(self) -> RiskInputs:
        if self.kev_floor not in (0.0, 0.9):
            raise ValueError("kev_floor must be 0.0 or 0.9")
        if (self.kev_floor == 0.9) != self.kev_listed:
            raise ValueError("kev_floor must be 0.9 exactly when kev_listed is true")
        return self


class ApplicabilityVerdict(StrEnum):
    APPLIES = "applies"
    NOT_APPLIES = "not_applies"
    UNCERTAIN = "uncertain"


class PreconditionResult(StrEnum):
    MET = "met"
    NOT_MET = "not_met"
    UNKNOWN = "unknown"


class PreconditionCheck(Contract):
    precondition: str = Field(description="e.g. 'Requires Windows', 'mod_proxy enabled', 'unauthenticated vector'.")
    result: PreconditionResult
    evidence_ids: list[str] = Field(default_factory=list)
    note: str | None = None


class ApplicabilityJudgement(Contract):
    """What the LLM returns. The gateway's JSON output schema is derived from this model only,
    so the model can never supply approval, provenance or audit fields."""

    verdict: ApplicabilityVerdict
    rationale: str
    preconditions_checked: list[PreconditionCheck] = Field(default_factory=list)
    confidence: Confidence


class Applicability(ApplicabilityJudgement):
    """A stored judgement: the LLM output plus metadata filled in by the gateway, never by the model."""

    model: str | None = Field(default=None, description="Gateway model identifier.")
    prompt_version: str | None = Field(default=None, description="e.g. 'cve_filter_v1'.")
    evidence_status: Literal[EvidenceStatus.INFERRED] = EvidenceStatus.INFERRED
    decided_at: AwareDatetime = Field(default_factory=utcnow)


class AnalystAction(StrEnum):
    SUPPRESS = "suppress"
    ACCEPT_RISK = "accept_risk"
    VERIFY = "verify"


class AnalystSignoff(Contract):
    """Approval recorded by an authenticated analyst action, separately from any AI output.

    Created only by the analyst-facing API after authentication; ``audit_event_id`` points to
    the immutable audit-log entry for that request.
    """

    signoff_id: str
    finding_id: str
    action: AnalystAction
    analyst_id: str
    reason: str = Field(min_length=3)
    signed_at: AwareDatetime
    audit_event_id: str

    @field_validator("signoff_id", "finding_id", "analyst_id", "reason", "audit_event_id")
    @classmethod
    def _nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("analyst sign-off fields must not be blank")
        return value


class Finding(Contract):
    finding_id: str
    scan_id: str
    type: FindingType
    title: str
    description: str | None = None
    asset: NodeRef
    asset_display: str | None = None
    cve_id: str | None = None
    technology_cpe: str | None = None
    risk_score: RiskScore
    severity: Severity | None = Field(default=None, description="Derived from risk_score when omitted.")
    risk_inputs: RiskInputs
    applicability: Applicability | None = None
    signoff: AnalystSignoff | None = Field(default=None, description="Separate analyst record; never LLM output.")
    status: FindingStatus = FindingStatus.OPEN
    evidence_ids: list[str] = Field(min_length=1, description="Every finding carries supporting evidence.")
    confidence: Confidence
    evidence_status: EvidenceStatus
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    remediation: str | None = None

    @model_validator(mode="after")
    def _rules(self) -> Finding:
        if self.severity is None:
            self.severity = severity_for(self.risk_score)
        if self.type is FindingType.VULNERABILITY and not self.cve_id:
            raise ValueError("vulnerability findings need cve_id")
        if self.signoff is not None and self.signoff.finding_id != self.finding_id:
            raise ValueError("analyst sign-off belongs to a different finding")
        if self.status is FindingStatus.SUPPRESSED:
            if self.applicability is None or self.applicability.verdict is not ApplicabilityVerdict.NOT_APPLIES:
                raise ValueError("only a not_applies verdict can suppress a finding")
            if self.risk_inputs.kev_listed and (
                self.signoff is None or self.signoff.action is not AnalystAction.SUPPRESS
            ):
                raise ValueError("suppressing a KEV-listed CVE requires an analyst 'suppress' sign-off")
        if self.status is FindingStatus.ACCEPTED and (
            self.signoff is None or self.signoff.action is not AnalystAction.ACCEPT_RISK
        ):
            raise ValueError("accepting a risk requires an analyst 'accept_risk' sign-off")
        if self.risk_inputs.kev_listed and self.risk_score < 27.0:
            raise ValueError("KEV-listed findings cannot score below the 27-point floor")
        return self


class GroundedClaim(Contract):
    """One sentence of an LLM narrative and the graph elements that support it."""

    text: str
    node_refs: list[NodeRef] = Field(default_factory=list)
    edge_refs: list[EdgeRef] = Field(default_factory=list)
    grounded: bool = Field(description="False claims are dropped before display and logged as validation faults.")


class AttackPathNarrative(Contract):
    summary: str
    claims: list[GroundedClaim]
    business_impact: str
    remediation_steps: list[str]
    mitre_techniques: list[str] = Field(default_factory=list, description="ATT&CK IDs, e.g. 'T1195.002'.")
    model: str | None = None
    prompt_version: str | None = None
    evidence_status: EvidenceStatus = EvidenceStatus.INFERRED


class AttackPath(Contract):
    """A supply-chain path, e.g. Vendor -> Script -> Subdomain -> Portal -> CVE."""

    path_id: str
    scan_id: str
    entry: NodeRef = Field(description="Usually a ThirdPartyVendor.")
    target: NodeRef = Field(description="The organisational asset at risk; edges may be traversed in either direction.")
    nodes: list[NodeRef] = Field(min_length=2)
    edges: list[EdgeRef] = Field(min_length=1)
    pattern: str = Field(description="e.g. 'dangling_cname', 'fourth_party_script', 'vendor_cert_expiry'.")
    risk_score: RiskScore
    finding_ids: list[str] = Field(default_factory=list)
    narrative: AttackPathNarrative | None = None

    @model_validator(mode="after")
    def _shape(self) -> AttackPath:
        if len(self.edges) != len(self.nodes) - 1:
            raise ValueError("a path with n nodes must have n - 1 edges")
        if self.nodes[0] != self.entry:
            raise ValueError("entry must be the first path node")
        if self.target not in self.nodes:
            raise ValueError("target must be a node on the path")
        return self

