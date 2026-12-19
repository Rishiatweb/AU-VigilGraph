"""#21/#23: scan list, executive overview and scan-scoped evidence lookup."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import overview as overview_api
from app.config import get_settings
from app.layer2_graph.graph_view import GraphView, ViewEdge
from app.layer3_risk.drift_engine import diff_batches
from app.schemas import EdgeType, EvidenceRecord, NodeLabel, ObservationBatch, ScanListItem

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
ROOT = "finbank-demo.internal"
T1 = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())
T2 = ObservationBatch.model_validate_json((TWIN / "snapshot_t2_drift.json").read_bytes())


class FakeStore:
    def __init__(self, *batches: ObservationBatch, statuses: dict[str, str] | None = None, corrupt=False):
        self.batches = {b.scan_id: b for b in batches}
        self.statuses = {b.scan_id: "completed" for b in batches} | (statuses or {})
        self.corrupt = corrupt

    def scan_status(self, scan_id):
        return self.statuses.get(scan_id)

    def scan_batch(self, scan_id):
        return self.batches.get(scan_id)

    def list_scans(self):
        return sorted((ScanListItem(scan_id=b.scan_id, status=self.statuses[b.scan_id], mode="twin",
                                    organisation=b.organisation, taken_at=b.taken_at,
                                    observation_count=len(b.observations)) for b in self.batches.values()),
                      key=lambda s: s.taken_at, reverse=True)

    def get_evidence(self, evidence_id):
        if self.corrupt:
            from app.layer2_graph.evidence_store import EvidenceIntegrityError

            raise EvidenceIntegrityError("stored evidence does not match its ID")
        return [EvidenceRecord(evidence_id=o.evidence_id, source=o.source, collected_at=o.observed_at,
                               raw_evidence=o.raw_evidence, confidence=o.confidence,
                               evidence_status=o.evidence_status, scan_id=b.scan_id)
                for b in self.batches.values() for o in b.observations if o.evidence_id == evidence_id]


def client(store) -> TestClient:
    app = FastAPI()
    app.include_router(overview_api.router, prefix="/api/v1")
    app.state.store, app.state.settings = store, get_settings()
    return TestClient(app)


def test_t1_overview_matches_the_twin():
    body = client(FakeStore(T1)).get("/api/v1/overview", params={"scan_id": T1.scan_id}).json()
    # The CMDB deliberately omits three T1 hosts (README); they are the shadow candidates.
    assert body["shadow_hosts"] == [f"archive.{ROOT}", f"preview.{ROOT}", f"sandbox-cards.{ROOT}"]
    assert body["shadow_asset_count"] == 3 and body["cmdb_checked"] is True
    assert body["asset_counts"]["Subdomain"] == 28 and body["third_party_count"] == 2 and body["api_count"] == 1
    assert body["pqc_status_counts"] == {"unknown": 1} and body["pqc_ready_ratio"] == 0
    assert body["aggregate_risk_score"] == 41 and body["open_findings_by_severity"] == {"medium": 1}
    assert body["top_findings"][0]["cve_id"] == "DEMO-UI-001" and body["kev_finding_count"] == 0
    assert body["previous_scan_id"] is None and body["changes_since_previous"] is None


def test_pqc_readiness_counts_handshake_endpoints_not_shared_certificates(monkeypatch):
    shared_cert = (NodeLabel.TLS_CERTIFICATE.value, "shared-cert")
    edges = [
        ViewEdge(type=EdgeType.PROTECTED_BY.value,
                 source=(NodeLabel.SUBDOMAIN.value, "hybrid.example"), target=shared_cert,
                 props={"protection_type": "tls", "attributes": {"basis": "tls_handshake",
                                                                      "pqc_status": "hybrid_pqc"}}),
        ViewEdge(type=EdgeType.PROTECTED_BY.value,
                 source=(NodeLabel.SUBDOMAIN.value, "classical.example"), target=shared_cert,
                 props={"protection_type": "tls", "attributes": {"basis": "tls_handshake",
                                                                      "pqc_status": "classical_only"}}),
        ViewEdge(type=EdgeType.PROTECTED_BY.value,
                 source=(NodeLabel.SUBDOMAIN.value, "ct-only.example"), target=shared_cert,
                 props={"protection_type": "tls", "attributes": {"basis": "ct_san_listing"}}),
    ]
    view = GraphView(scan_id=T1.scan_id, nodes={}, edges=edges)
    monkeypatch.setattr(overview_api.GraphView, "from_batch", lambda _batch: view)

    body = client(FakeStore(T1)).get("/api/v1/overview", params={"scan_id": T1.scan_id}).json()

    assert body["pqc_endpoint_count"] == 2
    assert body["pqc_ready_ratio"] == pytest.approx(0.5)


def test_t2_overview_compares_with_the_previous_scan():
    body = client(FakeStore(T1, T2)).get("/api/v1/overview", params={"scan_id": T2.scan_id}).json()
    assert body["previous_scan_id"] == T1.scan_id
    assert body["changes_since_previous"] == len(diff_batches(T1, T2).changes)
    assert body["changes_last_24h"] == 0  # T1 is a week older
    assert body["changes_by_severity"]["critical"] == 1
    assert body["kev_finding_count"] == 1 and body["aggregate_risk_score"] == body["top_findings"][0]["risk_score"]
    assert [f["risk_score"] for f in body["top_findings"]] == sorted((f["risk_score"] for f in body["top_findings"]),
                                                                    reverse=True)
    assert f"beta.{ROOT}" in body["shadow_hosts"] and f"archive.{ROOT}" not in body["shadow_hosts"]
    assert body["undocumented_api_count"] == 1
    # T1's own overview is unchanged by T2 being stored.
    assert client(FakeStore(T1, T2)).get("/api/v1/overview", params={"scan_id": T1.scan_id}).json()[
        "previous_scan_id"] is None


def test_another_organisation_gets_no_cmdb_comparison():
    other = T1.model_copy(update={"scan_id": "other", "organisation": "Other Co"})
    api = client(FakeStore(other))
    body = api.get("/api/v1/overview", params={"scan_id": "other"}).json()
    assert body["cmdb_checked"] is False and body["shadow_asset_count"] == 0 and body["top_findings"] == []
    activity = api.get("/api/v1/threat-activity", params={"scan_id": "other"}).json()
    assert activity["leads"] == []


def test_threat_activity_is_scan_scoped_and_does_not_change_baseline_scores():
    api = client(FakeStore(T1, T2))
    t1 = api.get("/api/v1/threat-activity", params={"scan_id": T1.scan_id}).json()
    assert t1["scan_id"] == T1.scan_id and t1["leads"] == []
    body = api.get("/api/v1/threat-activity", params={"scan_id": T2.scan_id}).json()
    lead = next(item for item in body["leads"] if item["event"] == "scenario-1")
    assert body["scan_id"] == T2.scan_id
    assert lead["review_priority"] == "analyst_review"
    assert lead["current_origins"] == 1 and lead["same_origin_notice_count"] == 1
    assert lead["newest_report_age_hours"] == 152
    assert [item["risk_score"] for item in lead["baseline_findings"]] == [62, 41]
    assert lead["notice_evidence_ids"] == ["demo-notice-1", "demo-notice-2"]
    assert len(lead["asset_evidence_ids"]) == 1
    unrelated = next(item for item in body["leads"] if item["event"] == "scenario-2")
    assert unrelated["review_priority"] == "no_direct_link" and unrelated["linked_assets"] == []


@pytest.mark.parametrize(("status", "code"), [("running", 409), ("halted", 409), (None, 404)])
def test_overview_refuses_incomplete_or_unknown_scans(status, code):
    store = FakeStore(T1, statuses={"partial": status} if status else {})
    if status:
        store.batches["partial"] = T1.model_copy(update={"scan_id": "partial"})
    api = client(store)
    assert api.get("/api/v1/overview", params={"scan_id": "partial"}).status_code == code
    assert api.get("/api/v1/threat-activity", params={"scan_id": "partial"}).status_code == code


def test_evidence_lookup_is_scoped_to_the_scan():
    api = client(FakeStore(T1, T2))
    only_t1 = next(o.evidence_id for o in T1.observations if o.key == f"archive.{ROOT}")
    shared = next(o.evidence_id for o in T1.observations if o.key == f"login.{ROOT}")
    assert api.get(f"/api/v1/evidence/{only_t1}", params={"scan_id": T1.scan_id}).status_code == 200
    assert api.get(f"/api/v1/evidence/{only_t1}", params={"scan_id": T2.scan_id}).status_code == 404
    rows = api.get(f"/api/v1/evidence/{shared}", params={"scan_id": T2.scan_id}).json()
    assert rows and {r["scan_id"] for r in rows} == {T2.scan_id}
    assert rows[0]["raw_evidence"]["content_hash"] == shared
    corrupt = client(FakeStore(T1, corrupt=True)).get(f"/api/v1/evidence/{shared}", params={"scan_id": T1.scan_id})
    assert corrupt.status_code == 409


def test_scan_list_and_node_properties():
    from app.api.v1 import graph as graph_api

    store = FakeStore(T1, T2)
    assert [s["scan_id"] for s in client(store).get("/api/v1/scans/list").json()] == [T2.scan_id, T1.scan_id]
    app = FastAPI()
    app.include_router(graph_api.router, prefix="/api/v1")
    app.state.store, app.state.graph = store, None
    nodes = TestClient(app).get("/api/v1/graph/subgraph", params={"scan_id": T1.scan_id}).json()["elements"]["nodes"]
    cert = next(n["data"] for n in nodes if n["data"]["label"] == "TLSCertificate")
    assert cert["properties"]["pqc_status"] == "unknown" and cert["properties"]["evidence_ids"]


def test_main_app_serves_the_dashboard_routes():
    from app.main import app

    assert {"/api/v1/scans/list", "/api/v1/overview", "/api/v1/evidence/{evidence_id}",
            "/api/v1/threat-activity"} <= set(app.openapi()["paths"])


integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_overview_and_scan_list_on_stored_scans(test_stack):
    from app.layer1_osint.worker import load_batch

    graph, store, manifest_id = test_stack
    load_batch(T1, graph, store, manifest_id=manifest_id)
    load_batch(T2, graph, store, manifest_id=manifest_id)
    api = client(store)
    listed = api.get("/api/v1/scans/list").json()
    assert [s["scan_id"] for s in listed][:2] == [T2.scan_id, T1.scan_id] and listed[0]["status"] == "completed"
    body = api.get("/api/v1/overview", params={"scan_id": T2.scan_id}).json()
    assert body["previous_scan_id"] == T1.scan_id and body["kev_finding_count"] == 1
    evidence_id = body["top_findings"][0]["evidence_ids"][0]
    rows = api.get(f"/api/v1/evidence/{evidence_id}", params={"scan_id": T2.scan_id}).json()
    assert rows and rows[0]["raw_evidence"]["content_hash"] == evidence_id
    threat = api.get("/api/v1/threat-activity", params={"scan_id": T2.scan_id}).json()
    assert threat["scan_id"] == T2.scan_id and threat["leads"][0]["notice_count"] == 2


