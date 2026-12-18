"""Human review cues for synthetic threat notices, separate from baseline risk scoring."""

from collections.abc import Sequence
from typing import Literal

from pydantic import Field

from app.layer3_ai.lead_review import Notice, assess_sources
from app.layer3_risk.review_findings import is_demo
from app.schemas import Finding, ObservationBatch
from app.schemas.common import Contract


class BaselineFindingRef(Contract):
    finding_id: str
    asset_key: str
    risk_score: float = Field(ge=0, le=100)
    severity: str
    evidence_ids: list[str]


class ThreatLeadReview(Contract):
    vendor: str
    event: str
    linked_assets: list[str]
    baseline_findings: list[BaselineFindingRef]
    newest_report_age_hours: int | None = Field(default=None, ge=0)
    current_origins: int = Field(ge=0)
    stale_origins: int = Field(ge=0)
    notice_count: int = Field(ge=0)
    same_origin_notice_count: int = Field(ge=0)
    review_status: Literal["review", "corroborated", "stale", "not_evaluated", "no_direct_match"]
    review_priority: Literal["analyst_review", "monitor", "no_direct_link"]
    analyst_disposition: Literal["pending", "confirmed", "dismissed", "needs_more_evidence"]
    notice_evidence_ids: list[str]
    asset_evidence_ids: list[str]
    recommendation: str


class ThreatActivity(Contract):
    scan_id: str
    as_of: str
    expired_notice_count: int = Field(ge=0)
    leads: list[ThreatLeadReview]


def build_threat_activity(
    batch: ObservationBatch, findings: Sequence[Finding], notices: Sequence[Notice],
) -> ThreatActivity:
    """Join notices published by this scan timestamp, without changing its risk scores."""
    if not is_demo(batch):
        return ThreatActivity(
            scan_id=batch.scan_id, as_of=batch.taken_at.isoformat(), expired_notice_count=0, leads=[],
        )
    eligible = [Notice.model_validate(n.model_dump()) for n in notices if n.reported_at <= batch.taken_at]
    review = assess_sources(batch, eligible, as_of=batch.taken_at)
    finding_by_host: dict[str, list[Finding]] = {}
    for finding in findings:
        finding_by_host.setdefault(finding.asset.key, []).append(finding)

    leads = []
    for lead in review.leads:
        if lead.review_status in {"review", "corroborated"}:
            priority: Literal["analyst_review", "monitor", "no_direct_link"] = "analyst_review"
            recommendation = "Review the cited source and observed host relationship before changing the finding."
        elif lead.review_status == "stale":
            priority = "monitor"
            recommendation = "Revalidate this stale lead through an approved source before an analyst decision."
        else:
            priority = "no_direct_link"
            recommendation = "No eligible direct host relationship is present. Do not attribute this lead to an asset."
        hosts = sorted(lead.asset_evidence)
        findings_for_lead = [finding for host in hosts for finding in finding_by_host.get(host, [])]
        findings_for_lead.sort(key=lambda finding: (-finding.risk_score, finding.finding_id))
        distinct_origins = {notice.original_source for notice in lead.notices}
        leads.append(ThreatLeadReview(
            vendor=lead.vendor, event=lead.event, linked_assets=hosts,
            baseline_findings=[
                BaselineFindingRef(
                    finding_id=finding.finding_id, asset_key=finding.asset.key,
                    risk_score=finding.risk_score, severity=finding.severity,
                    evidence_ids=finding.evidence_ids,
                )
                for finding in findings_for_lead
            ],
            newest_report_age_hours=min((notice.age_hours for notice in lead.notices), default=None),
            current_origins=lead.current_origins, stale_origins=lead.stale_origins,
            notice_count=len(lead.notices),
            same_origin_notice_count=max(0, len(lead.notices) - len(distinct_origins)),
            review_status=lead.review_status, review_priority=priority,
            analyst_disposition=lead.analyst_decision.disposition,
            notice_evidence_ids=[notice.evidence_id for notice in lead.notices],
            asset_evidence_ids=sorted({ref for refs in lead.asset_evidence.values() for ref in refs}),
            recommendation=recommendation,
        ))
    return ThreatActivity(
        scan_id=batch.scan_id, as_of=review.as_of.isoformat(),
        expired_notice_count=review.expired_notice_count, leads=leads,
    )
