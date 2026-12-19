"""Offline Phase 4 example. Only fictional notices and direct T1 dependencies."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, Field, model_validator

from app.layer3_risk.review_findings import is_demo
from app.schemas import ObservationBatch
from app.schemas.common import Contract

SOURCE_VALIDITY_WINDOW = timedelta(days=7)
SOURCE_RETENTION_WINDOW = timedelta(days=30)
APPROVED_ORIGINS = {
    "demo-bulletin": frozenset({"demo-bulletin"}),
    "demo-digest": frozenset({"demo-bulletin"}),
    "demo-review": frozenset({"demo-review"}),
}
NoticeSource = Literal["demo-bulletin", "demo-digest", "demo-review"]
NoticeOrigin = Literal["demo-bulletin", "demo-review"]


class Notice(Contract):
    source: NoticeSource
    original_source: NoticeOrigin
    evidence_id: str = Field(pattern=r"^demo-[a-z0-9-]+$")
    reported_at: AwareDatetime
    vendor: str = Field(pattern=r"^[a-z0-9-]+\.example$")
    event: str = Field(pattern=r"^scenario-[0-9]+$")
    confidence: float = Field(ge=0, le=1, strict=True)
    synthetic: Literal[True]

    @model_validator(mode="after")
    def provenance_pair_is_allowed(self):
        if self.original_source not in APPROVED_ORIGINS[self.source]:
            raise ValueError("Source cannot claim this original source")
        return self


class Freshness(StrEnum):
    CURRENT = "current"
    STALE = "stale"


class AnalystDecision(Contract):
    disposition: Literal["pending", "confirmed", "dismissed", "needs_more_evidence"] = "pending"
    analyst_id: str | None = Field(default=None, min_length=1)
    decided_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def decision_has_reviewer_and_time(self):
        completed = self.disposition != "pending"
        if completed != bool(self.analyst_id and self.decided_at):
            raise ValueError("A completed analyst decision needs an analyst ID and timestamp")
        return self


class EventDecision(Contract):
    vendor: str
    event: str
    decision: AnalystDecision


class ReviewedNotice(Contract):
    evidence_id: str
    source: NoticeSource
    original_source: NoticeOrigin
    reported_at: AwareDatetime
    age_hours: int = Field(ge=0)
    freshness: Freshness


class AssessedLead(Contract):
    vendor: str
    event: str
    asset_evidence: dict[str, list[str]]
    notices: list[ReviewedNotice]
    current_origins: int = Field(ge=0)
    stale_origins: int = Field(ge=0)
    review_status: Literal["review", "corroborated", "stale", "not_evaluated", "no_direct_match"]
    analyst_decision: AnalystDecision = Field(default_factory=AnalystDecision)


class SourceReview(Contract):
    scan_id: str
    as_of: AwareDatetime
    validity_window_days: int = Field(gt=0)
    retention_window_days: int = Field(gt=0)
    expired_notice_count: int = Field(ge=0)
    leads: list[AssessedLead]


class Lead(Contract):
    vendor: str
    event: str
    asset_evidence: dict[str, list[str]]
    notices: list[Notice]
    distinct_origins: int
    disposition: Literal["review", "not_evaluated", "no_direct_match"]


def correlate(batch: ObservationBatch, notices: list[Notice]) -> list[Lead]:
    """Group exact event/vendor matches. Syndication never adds a new origin.

    Known vendors without eligible T1 links are not evaluated. This lower-level
    helper does not apply time windows; use assess_sources for review output.
    """
    seen_vendors = set()
    edges = defaultdict(lambda: defaultdict(set))
    for obs in batch.observations:
        edge = obs.edge
        if obs.label == "ThirdPartyVendor":
            seen_vendors.add(obs.key)
        if edge:
            if edge.from_label == "ThirdPartyVendor":
                seen_vendors.add(edge.from_key)
            if edge.to_label == "ThirdPartyVendor":
                seen_vendors.add(edge.to_key)
        if (edge and obs.source == "twin" and obs.evidence_status == "Observed"
                and obs.confidence > 0 and edge.to_label == "ThirdPartyVendor"
                and edge.from_label in {"RootDomain", "Subdomain"}
                and edge.type in {"AUTHENTICATES_VIA", "DEPENDS_ON", "CNAME_DELEGATES"}):
            edges[edge.to_key][edge.from_key].add(obs.evidence_id)

    unique = {}
    for notice in notices:
        if unique.setdefault(notice.evidence_id, notice) != notice:
            raise ValueError("Conflicting reports share an evidence ID")
    grouped = defaultdict(list)
    for notice in unique.values():
        grouped[notice.vendor, notice.event].append(notice)

    leads = []
    for (vendor, event), reports in sorted(grouped.items()):
        links = {host: sorted(ids) for host, ids in sorted(edges[vendor].items())}
        unmatched = "not_evaluated" if vendor in seen_vendors else "no_direct_match"
        leads.append(Lead(
            vendor=vendor, event=event, asset_evidence=links,
            notices=sorted(reports, key=lambda r: (r.reported_at, r.evidence_id)),
            distinct_origins=len({r.original_source for r in reports}),
            disposition="review" if links else unmatched,
        ))
    return leads


def assess_sources(
    batch: ObservationBatch,
    notices: list[Notice],
    *,
    as_of: datetime,
    decisions: list[EventDecision] | None = None,
) -> SourceReview:
    """Apply demo review windows without storing reports or changing scan findings.

    These defaults are a proposal for review. They do not authorize collection
    from a real source, and a correlated event remains a lead for an analyst.
    """
    if not is_demo(batch):
        raise ValueError("Source review accepts only the synthetic FinBank scan")
    if as_of.tzinfo is None or as_of.utcoffset() is None:
        raise ValueError("Review time must include a timezone")
    review_time = as_of.astimezone(UTC)

    unique: dict[str, Notice] = {}
    for incoming in notices:
        notice = Notice.model_validate(incoming.model_dump())
        previous = unique.setdefault(notice.evidence_id, notice)
        if previous != notice:
            raise ValueError("Conflicting reports share an evidence ID")
    retained = []
    reviewed: dict[str, ReviewedNotice] = {}
    expired = 0
    for notice in unique.values():
        age = review_time - notice.reported_at.astimezone(UTC)
        if age < timedelta(0):
            raise ValueError("A report cannot be dated after its review time")
        if age > SOURCE_RETENTION_WINDOW:
            expired += 1
            continue
        freshness = Freshness.CURRENT if age <= SOURCE_VALIDITY_WINDOW else Freshness.STALE
        reviewed[notice.evidence_id] = ReviewedNotice(
            evidence_id=notice.evidence_id, source=notice.source, original_source=notice.original_source,
            reported_at=notice.reported_at, age_hours=int(age.total_seconds() // 3600), freshness=freshness,
        )
        retained.append(notice)

    by_event: dict[tuple[str, str], AnalystDecision] = {}
    for decision in decisions or []:
        decision = EventDecision.model_validate(decision.model_dump())
        if decision.decision.decided_at and decision.decision.decided_at > review_time:
            raise ValueError("An analyst decision cannot be dated after its review time")
        key = decision.vendor, decision.event
        if key in by_event and by_event[key] != decision.decision:
            raise ValueError("Conflicting analyst decisions share an event")
        by_event[key] = decision.decision

    leads = correlate(batch, retained)
    results = []
    for lead in leads:
        key = lead.vendor, lead.event
        decision = by_event.pop(key, AnalystDecision())
        event_notices = [reviewed[notice.evidence_id] for notice in lead.notices]
        current_origins = len({item.original_source for item in event_notices if item.freshness == Freshness.CURRENT})
        stale_origins = len({item.original_source for item in event_notices if item.freshness == Freshness.STALE})
        if lead.disposition == "not_evaluated":
            status = "not_evaluated"
        elif not lead.asset_evidence:
            status = "no_direct_match"
        elif current_origins == 0:
            status = "stale"
        elif current_origins >= 2:
            status = "corroborated"
        else:
            status = "review"
        results.append(AssessedLead(
            vendor=lead.vendor, event=lead.event, asset_evidence=lead.asset_evidence,
            notices=event_notices, current_origins=current_origins, stale_origins=stale_origins,
            review_status=status, analyst_decision=decision,
        ))
    if by_event:
        raise ValueError("An analyst decision must reference an unexpired lead")
    return SourceReview(
        scan_id=batch.scan_id, as_of=review_time, validity_window_days=SOURCE_VALIDITY_WINDOW.days,
        retention_window_days=SOURCE_RETENTION_WINDOW.days, expired_notice_count=expired, leads=results,
    )


if __name__ == "__main__":
    from pathlib import Path

    from pydantic import TypeAdapter

    twin = Path(__file__).resolve().parents[3] / "demo_twin"
    batch = ObservationBatch.model_validate_json((twin / "snapshot_t1_baseline.json").read_bytes())
    notices = TypeAdapter(list[Notice]).validate_json((twin / "demo_notices.json").read_bytes())
    print(TypeAdapter(list[Lead]).dump_json(correlate(batch, notices), indent=2).decode())
