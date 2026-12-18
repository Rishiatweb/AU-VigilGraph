"""Dashboard counts reflect the scan being viewed. Unknown and zero have different meanings."""

import os
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import TypeAdapter
from starlette.datastructures import State

from app.api.v1.drift import load_cmdb, organisation_key
from app.api.v1.overview import Dashboard, dashboard
from app.config import get_settings
from app.layer1_osint.worker import load_batch
from app.layer3_ai.lead_review import Notice
from app.main import app
from scripts.export_overview import TARGET, offline
from tests.test_graph_api import T1, T2, FakeStore

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
NOTICES = TypeAdapter(list[Notice]).validate_json((TWIN / "demo_notices.json").read_bytes())


def test_offline_export_matches_t1_and_leaves_unknown_tls_unmeasured():
    d = offline()
    assert d == Dashboard.model_validate_json(TARGET.read_bytes())
    assert "raw_evidence" not in TARGET.read_text(encoding="utf-8")
    assert d.overview.shadow_asset_count == 3
    assert {r.key.split(".")[0] for r in d.inventory if r.missing_cmdb} == {"archive", "preview", "sandbox-cards"}
    assert d.overview.exposed_non_production_count == 15
    assert (d.tls_hosts, d.measured_hosts, d.overview.pqc_ready_ratio) == (1, 0, None)
    assert d.overview.aggregate_risk_score == d.top_findings[0].risk_score == 41
    assert d.overview.api_count == 1 and d.overview.third_party_count == 2
    assert d.overview.changes_last_24h is None and d.drift is None
    assert d.threat_activity.leads == []


def test_inventory_absence_is_unknown_and_measured_tls_is_not_a_guess():
    for status, expected in (("hybrid_pqc", 1), ("classical_only", 0)):
        batch = T1.model_copy(deep=True)
        next(o for o in batch.observations if o.label == "TLSCertificate").properties["pqc_status"] = status
        result = dashboard(batch, None)
        assert result.measured_hosts == 1 and result.overview.pqc_ready_ratio == expected
        assert result.overview.shadow_asset_count is None
        assert all(row.missing_cmdb is None for row in result.inventory)


def test_two_snapshot_window_does_not_claim_a_daily_rate(monkeypatch):
    monkeypatch.setattr(app, "state", State({"store": FakeStore(T1, T2), "settings": get_settings()}))
    api = TestClient(app)
    url = "/api/v1/overview"
    response = api.get(url, params={"scan_id": T2.scan_id, "previous_scan_id": T1.scan_id})
    assert response.status_code == 200
    d = Dashboard.model_validate(response.json())
    assert d.drift.changes and d.overview.changes_last_24h is None
    assert d.threat_activity.scan_id == T2.scan_id
    assert next(lead for lead in d.threat_activity.leads if lead.event == "scenario-1").review_priority == "analyst_review"
    assert d.overview.kev_finding_count == 1 and d.overview.undocumented_api_count == 1
    assert [f.finding_id for f in d.top_findings] == d.overview.top_finding_ids
    assert len([row for row in d.inventory if row.label == "Vulnerability"]) == 2
    assert api.get(url, params={"scan_id": T1.scan_id, "previous_scan_id": T2.scan_id}).status_code == 422
    assert api.get(url, params={"scan_id": T1.scan_id, "previous_scan_id": "missing"}).status_code == 404
    t1 = api.get(url, params={"scan_id": T1.scan_id})
    assert t1.status_code == 200 and t1.json()["threat_activity"]["leads"] == []
    assert api.get(url).status_code == 422


def test_threat_review_stays_separate_from_risk_and_respects_scan_time():
    cmdb = load_cmdb(TWIN / "cmdb_inventory.csv")[organisation_key(T2.organisation)]
    baseline = dashboard(T2, cmdb)
    reviewed = dashboard(T2, cmdb, notices=NOTICES)
    lead = next(item for item in reviewed.threat_activity.leads if item.event == "scenario-1")
    assert lead.review_status == "review"
    assert lead.review_priority == "analyst_review"
    assert lead.current_origins == 1
    assert lead.notice_count == 2 and lead.same_origin_notice_count == 1
    assert lead.newest_report_age_hours == 152
    assert lead.linked_assets == ["login.finbank-demo.internal"]
    linked_baseline_scores = [
        finding.risk_score for finding in baseline.top_findings
        if finding.asset.key == "login.finbank-demo.internal"
    ]
    assert [finding.risk_score for finding in lead.baseline_findings] == sorted(linked_baseline_scores, reverse=True)
    assert reviewed.overview.aggregate_risk_score == baseline.overview.aggregate_risk_score

    t1 = dashboard(T1, cmdb, notices=NOTICES)
    assert t1.threat_activity.leads == []
    assert t1.threat_activity.expired_notice_count == 0
    assert reviewed.threat_activity.as_of == T2.taken_at.isoformat()
    unrelated = next(item for item in reviewed.threat_activity.leads if item.event == "scenario-2")
    assert unrelated.review_priority == "no_direct_link"
    assert unrelated.linked_assets == []


def test_stale_threat_lead_is_monitor_only_and_never_changes_baseline_score():
    cmdb = load_cmdb(TWIN / "cmdb_inventory.csv")[organisation_key(T2.organisation)]
    stale = [
        notice.model_copy(update={"reported_at": T2.taken_at - timedelta(days=8)})
        for notice in NOTICES[:2]
    ]
    baseline = dashboard(T2, cmdb)
    reviewed = dashboard(T2, cmdb, notices=stale)
    lead, = reviewed.threat_activity.leads
    assert lead.review_status == "stale"
    assert lead.review_priority == "monitor"
    assert lead.current_origins == 0 and lead.stale_origins == 1
    assert reviewed.overview.aggregate_risk_score == baseline.overview.aggregate_risk_score


@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")
def test_stored_and_offline_dashboard_parity(test_stack, monkeypatch):
    graph, store, manifest = test_stack
    settings = get_settings()
    monkeypatch.setattr(app, "state", State({"store": store, "settings": settings}))
    for batch in (T1, T2):
        load_batch(batch, graph, store, manifest_id=manifest)
    api = TestClient(app)
    result = api.get("/api/v1/overview", params={"scan_id": T1.scan_id})
    assert result.json() == offline().model_dump(mode="json")
    inventory = load_cmdb(settings.twin_dir / "cmdb_inventory.csv")[organisation_key(T2.organisation)]
    result = api.get("/api/v1/overview", params={"scan_id": T2.scan_id, "previous_scan_id": T1.scan_id})
    assert result.json() == dashboard(T2, inventory, T1, NOTICES).model_dump(mode="json")
