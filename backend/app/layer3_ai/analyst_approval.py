"""Independent, signed analyst approval for down-ranking a reviewed KEV finding."""

from collections.abc import Mapping
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.layer2_graph.evidence_store import EvidenceStore
from app.layer3_ai.graph_grounding import CONDITIONS
from app.schemas import (
    AnalystAction,
    AnalystSignoff,
    ApplicabilityVerdict,
    Finding,
    FindingStatus,
    PreconditionResult,
    canonical_json,
    content_hash,
    utcnow,
)


def approval_payload(finding: Finding, analyst_id: str, reason: str, *, decision_id: UUID | None = None) -> bytes:
    """Bind the analyst action to this exact scan, assessment, score and evidence."""
    return canonical_json({
        "purpose": "vigilgraph.kev.suppress.v1", "analyst_id": analyst_id, "reason": reason,
        "finding_id": finding.finding_id, "finding_hash": content_hash(finding.model_dump(mode="json")),
        **({"decision_id": str(decision_id)} if decision_id is not None else {}),
    }).encode("utf-8")


class AnalystApprovals:
    """Construct with the operator's trusted analyst keys and append-only audit store, never model input."""

    def __init__(self, keys: Mapping[str, Ed25519PublicKey], store: EvidenceStore):
        self._keys = dict(keys)
        self._store = store

    def suppress(self, finding: Finding, *, analyst_id: str, reason: str, signature: bytes,
                 decision_id: UUID | None = None) -> Finding:
        finding = Finding.model_validate(finding.model_dump(mode="json"))
        if (finding.status != FindingStatus.OPEN or not finding.risk_inputs.kev_listed or finding.signoff
                or not finding.applicability or finding.applicability.verdict != ApplicabilityVerdict.NOT_APPLIES):
            raise ValueError("Expected an open KEV finding reviewed as not applicable")
        if not finding.finding_id.strip() or not analyst_id.strip() or len(reason.strip()) < 3:
            raise ValueError("A finding, analyst identity and reason are required")
        if analyst_id not in self._keys:
            raise PermissionError("Unknown analyst")
        payload = approval_payload(finding, analyst_id, reason, decision_id=decision_id)
        self._keys[analyst_id].verify(signature, payload)
        checks = finding.applicability.preconditions_checked
        if (len(checks) != len(CONDITIONS) or {c.precondition for c in checks} != CONDITIONS.keys()
                or not any(c.result == PreconditionResult.NOT_MET for c in checks)
                or any(c.result == PreconditionResult.UNKNOWN or not c.evidence_ids
                       or not set(c.evidence_ids) <= set(finding.evidence_ids) for c in checks)):
            raise ValueError("Analyst approval cannot substitute for missing prerequisite evidence")
        signed_at = utcnow()
        signoff_id = content_hash(signature.hex())
        receipt = self._store.audit(analyst_id, "finding.suppress", finding.finding_id, {
            "signoff_id": signoff_id, "reason": reason, "signed_at": signed_at.isoformat(),
            "request_hash": content_hash(payload.decode()), "signature": signature.hex(),
            "decision_id": str(decision_id) if decision_id is not None else None,
        })
        if type(receipt) is not int or receipt < 1:
            raise RuntimeError("Missing analyst audit receipt")
        approval = AnalystSignoff(signoff_id=signoff_id, finding_id=finding.finding_id, action=AnalystAction.SUPPRESS,
                                  analyst_id=analyst_id, reason=reason, signed_at=signed_at, audit_event_id=str(receipt))
        return Finding.model_validate({**finding.model_dump(), "status": FindingStatus.SUPPRESSED,
                                       "signoff": approval})
