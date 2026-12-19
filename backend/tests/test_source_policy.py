from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import TypeAdapter, ValidationError

from app.layer3_ai.lead_review import (
    AnalystDecision,
    EventDecision,
    Freshness,
    Notice,
    assess_sources,
)
from app.schemas import ObservationBatch

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
BATCH = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())
REPORTS = TypeAdapter(list[Notice]).validate_json((TWIN / "demo_notices.json").read_bytes())
AS_OF = datetime(2026, 12, 18, 12, tzinfo=UTC)


def test_review_marks_syndication_without_counting_an_independent_origin():
    report = assess_sources(BATCH, REPORTS + [REPORTS[0]], as_of=AS_OF)
    lead = report.leads[0]
    assert report.scan_id == BATCH.scan_id
    assert report.validity_window_days == 7
    assert report.retention_window_days == 30
    assert lead.vendor == "identity.example"
    assert lead.review_status == "review"
    assert lead.current_origins == 1
    assert lead.analyst_decision.disposition == "pending"
    assert lead.asset_evidence == {
        "login.finbank-demo.internal": [
            next(o.evidence_id for o in BATCH.observations
                 if o.edge and o.edge.type == "AUTHENTICATES_VIA")
        ]
    }
    assert len(lead.notices) == 2


def test_freshness_boundaries_and_expiration_suppresses_notice_details():
    report = REPORTS[0]
    exact_validity = report.model_copy(update={"evidence_id": "demo-boundary-valid", "reported_at": AS_OF - timedelta(days=7)})
    just_stale = report.model_copy(update={"evidence_id": "demo-boundary-stale", "reported_at": AS_OF - timedelta(days=7, seconds=1)})
    exact_retention = report.model_copy(update={"evidence_id": "demo-boundary-retained", "reported_at": AS_OF - timedelta(days=30)})
    just_expired = report.model_copy(update={"evidence_id": "demo-boundary-expired", "reported_at": AS_OF - timedelta(days=30, seconds=1)})
    result = assess_sources(BATCH, [exact_validity, just_stale, exact_retention, just_expired], as_of=AS_OF)
    by_id = {item.evidence_id: item for lead in result.leads for item in lead.notices}
    assert by_id[exact_validity.evidence_id].freshness == Freshness.CURRENT
    assert by_id[just_stale.evidence_id].freshness == Freshness.STALE
    assert by_id[exact_retention.evidence_id].freshness == Freshness.STALE
    assert just_expired.evidence_id not in by_id
    assert result.expired_notice_count == 1


def test_stale_lead_keeps_provenance_but_loses_current_corroboration():
    stale = [notice.model_copy(update={"reported_at": AS_OF - timedelta(days=8)}) for notice in REPORTS[:2]]
    lead, = assess_sources(BATCH, stale, as_of=AS_OF).leads
    assert lead.review_status == "stale"
    assert lead.current_origins == 0
    assert lead.stale_origins == 1
    assert lead.analyst_decision.disposition == "pending"


def test_distinct_independent_origins_need_current_reports():
    second = REPORTS[1].model_copy(update={
        "original_source": "demo-review",
        "source": "demo-review",
        "evidence_id": "demo-independent-review",
    })
    lead, = assess_sources(BATCH, [REPORTS[0], second], as_of=AS_OF).leads
    assert lead.current_origins == 2
    assert lead.review_status == "corroborated"
    assert lead.analyst_decision.disposition == "pending"


def test_conflicts_future_reports_and_naive_review_times_are_rejected():
    conflict = REPORTS[0].model_copy(update={"event": "scenario-3"})
    with pytest.raises(ValueError, match="Conflicting reports"):
        assess_sources(BATCH, REPORTS + [conflict], as_of=AS_OF)
    future = REPORTS[0].model_copy(update={"reported_at": AS_OF + timedelta(seconds=1)})
    with pytest.raises(ValueError, match="after its review time"):
        assess_sources(BATCH, [future], as_of=AS_OF)
    with pytest.raises(ValueError, match="timezone"):
        assess_sources(BATCH, REPORTS, as_of=datetime(2026, 12, 18))


def test_provenance_and_analyst_decision_contracts():
    with pytest.raises(ValidationError):
        Notice.model_validate(REPORTS[0].model_dump() | {"original_source": "demo-review"})
    with pytest.raises(ValidationError):
        AnalystDecision(disposition="confirmed")
    action = AnalystDecision(
        disposition="dismissed", analyst_id="analyst-1", decided_at=AS_OF,
    )
    review = assess_sources(
        BATCH, REPORTS[:2], as_of=AS_OF,
        decisions=[EventDecision(vendor="identity.example", event="scenario-1", decision=action)],
    )
    assert review.leads[0].analyst_decision == action
    assert review.leads[0].review_status == "review"


def test_decisions_cannot_refer_to_expired_leads_and_are_never_persisted():
    action = AnalystDecision(disposition="confirmed", analyst_id="analyst-1", decided_at=AS_OF)
    expired = [notice.model_copy(update={"reported_at": AS_OF - timedelta(days=31)}) for notice in REPORTS[:2]]
    with pytest.raises(ValueError, match="unexpired lead"):
        assess_sources(
            BATCH, expired, as_of=AS_OF,
            decisions=[EventDecision(vendor="identity.example", event="scenario-1", decision=action)],
        )
    result = assess_sources(BATCH, REPORTS, as_of=AS_OF)
    assert all(lead.analyst_decision.disposition == "pending" for lead in result.leads)
    future = AnalystDecision(disposition="confirmed", analyst_id="analyst-1", decided_at=AS_OF + timedelta(seconds=1))
    with pytest.raises(ValueError, match="after its review time"):
        assess_sources(
            BATCH, REPORTS[:2], as_of=AS_OF,
            decisions=[EventDecision(vendor="identity.example", event="scenario-1", decision=future)],
        )


def test_review_rejects_non_synthetic_scans():
    batch = BATCH.model_copy(update={"organisation": "Example Bank"})
    with pytest.raises(ValueError, match="synthetic FinBank"):
        assess_sources(batch, REPORTS, as_of=AS_OF)
