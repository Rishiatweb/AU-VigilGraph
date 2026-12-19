from datetime import timedelta
from pathlib import Path

from pydantic import TypeAdapter

from app.layer2_graph.graph_view import GraphView
from app.layer3_ai.lead_review import Notice
from app.layer3_ai.threat_review import build_threat_activity
from app.layer3_risk.review_findings import review_findings
from app.schemas import ObservationBatch

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
T1 = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())
T2 = ObservationBatch.model_validate_json((TWIN / "snapshot_t2_drift.json").read_bytes())
NOTICES = TypeAdapter(list[Notice]).validate_json((TWIN / "demo_notices.json").read_bytes())


def findings(batch):
    view = GraphView.from_batch(batch)
    return [item for item in review_findings(batch, view) if item.status == "open"]


def test_scan_time_keeps_future_notices_out_of_t1():
    activity = build_threat_activity(T1, findings(T1), NOTICES)
    assert activity.scan_id == T1.scan_id
    assert activity.as_of == T1.taken_at.isoformat()
    assert activity.leads == []


def test_stale_leads_are_monitor_cues_and_preserve_baseline_findings():
    baseline = findings(T2)
    stale = [notice.model_copy(update={"reported_at": T2.taken_at - timedelta(days=8)})
             for notice in NOTICES[:2]]
    activity = build_threat_activity(T2, baseline, stale)
    lead, = activity.leads
    assert lead.review_priority == "monitor"
    assert lead.review_status == "stale"
    assert lead.current_origins == 0 and lead.stale_origins == 1
    assert [f.risk_score for f in lead.baseline_findings] == [
        f.risk_score for f in baseline if f.asset.key == "login.finbank-demo.internal"
    ]


def test_non_demo_scan_never_receives_fixture_threat_leads():
    other = T1.model_copy(update={"scan_id": "other", "organisation": "Other Co"})
    activity = build_threat_activity(other, [], NOTICES)
    assert activity.scan_id == "other" and activity.leads == []
