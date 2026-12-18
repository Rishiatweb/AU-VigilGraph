"""Dashboard counts reflect the scan being viewed. Unknown and zero have different meanings."""

import os

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import State

from app.api.v1.drift import load_cmdb, organisation_key
from app.api.v1.overview import Dashboard, dashboard
from app.config import get_settings
from app.layer1_osint.worker import load_batch
from app.main import app
from scripts.export_overview import TARGET, offline
from tests.test_graph_api import T1, T2, FakeStore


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
    assert d.overview.kev_finding_count == 1 and d.overview.undocumented_api_count == 1
    assert [f.finding_id for f in d.top_findings] == d.overview.top_finding_ids
    assert len([row for row in d.inventory if row.label == "Vulnerability"]) == 2
    assert api.get(url, params={"scan_id": T1.scan_id, "previous_scan_id": T2.scan_id}).status_code == 422
    assert api.get(url, params={"scan_id": T1.scan_id, "previous_scan_id": "missing"}).status_code == 404
    assert api.get(url).status_code == 422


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
    assert result.json() == dashboard(T2, inventory, T1).model_dump(mode="json")
