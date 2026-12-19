"""#19: GET /api/v1/graph/subgraph, /graph/supply-chain and /graph/dangling-cnames."""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import graph as graph_api
from app.layer2_graph.graph_view import GraphView
from app.layer2_graph.queries import dangling_cnames, subgraph, supply_chain_paths
from app.layer3_risk.review_findings import review_findings
from app.schemas import Finding, ObservationBatch

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
ROOT = "finbank-demo.internal"
T1 = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())
T2 = ObservationBatch.model_validate_json((TWIN / "snapshot_t2_drift.json").read_bytes())
AT = dt.datetime(2026, 12, 19, 10, tzinfo=dt.timezone.utc)


class FakeStore:
    """Scan views are rebuilt from the evidence store; the cumulative view is never asked for here."""

    def __init__(self, *batches: ObservationBatch, statuses: dict[str, str] | None = None,
                 corrupt: bool = False) -> None:
        self.batches = {b.scan_id: b for b in batches}
        self.statuses = {b.scan_id: "completed" for b in batches} | (statuses or {})
        self.corrupt = corrupt

    def scan_status(self, scan_id: str) -> str | None:
        return self.statuses.get(scan_id)

    def scan_batch(self, scan_id: str) -> ObservationBatch | None:
        if self.corrupt:
            from app.layer2_graph.evidence_store import EvidenceIntegrityError

            raise EvidenceIntegrityError("stored evidence e1 does not match its ID")
        return self.batches.get(scan_id)


def client(store, graph=None, findings=None) -> TestClient:
    app = FastAPI()
    app.include_router(graph_api.router, prefix="/api/v1")
    app.state.graph, app.state.store = graph, store
    if findings is not None:
        app.state.findings = findings
    return TestClient(app)


def without_time(body: dict) -> dict:
    return {k: v for k, v in body.items() if k != "generated_at"}


# --- scan views (no database) ------------------------------------------------------------------


def test_subgraph_of_a_scan_matches_the_query():
    api = client(FakeStore(T1, T2))
    for batch in (T1, T2):
        response = api.get("/api/v1/graph/subgraph", params={"scan_id": batch.scan_id})
        assert response.status_code == 200, response.text
        view = GraphView.from_batch(batch)
        expected = subgraph(view, findings=review_findings(batch, view)).model_dump(mode="json")
        assert without_time(response.json()) == without_time(expected)
    body = api.get("/api/v1/graph/subgraph", params={"scan_id": T1.scan_id}).json()
    assert (len(body["elements"]["nodes"]), len(body["elements"]["edges"])) == (35, 34)
    assert body["scan_id"] == T1.scan_id and body["truncated"] is False


def test_subgraph_elements_fit_the_dashboard_client():
    """The fields frontend/src/api/client.ts validates with zod."""
    body = client(FakeStore(T2)).get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id}).json()
    assert {"scan_id", "generated_at", "truncated", "elements"} <= set(body)
    for node in body["elements"]["nodes"]:
        data = node["data"]
        assert {"id", "label", "key", "display", "confidence", "evidence_status"} <= set(data)
        assert 0 <= data["confidence"] <= 1 and data["evidence_status"] in ("Observed", "Inferred", "Verified")
    ids = {n["data"]["id"] for n in body["elements"]["nodes"]}
    for edge in body["elements"]["edges"]:
        data = edge["data"]
        assert {"id", "type", "source", "target", "confidence", "evidence_status"} <= set(data)
        assert {data["source"], data["target"]} <= ids and data["properties"]["evidence_ids"]


def test_subgraph_filters_and_limits():
    api = client(FakeStore(T2))
    shallow = api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, "depth": 1}).json()
    assert "ThirdPartyVendor:libcdn.example" not in {n["data"]["id"] for n in shallow["elements"]["nodes"]}
    cut = api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, "limit": 5}).json()
    assert cut["truncated"] is True and len(cut["elements"]["nodes"]) == 5
    owned = api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, "organisation": "FinBank Demo"}).json()
    unfiltered = api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id}).json()
    assert owned["elements"] == unfiltered["elements"]  # every host in T2 belongs to FinBank
    other = api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, "organisation": "Other Co"}).json()
    assert other["elements"]["nodes"] == []
    for bad in ({"depth": 0}, {"depth": 5}, {"limit": 0}, {"min_risk": 101}, {"environment": "Staging"}):
        assert api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, **bad}).status_code == 422, bad


def test_risk_filter_needs_findings():
    api = client(FakeStore(T2.model_copy(update={"observations": []})))
    refused = api.get("/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, "min_risk": 50})
    assert refused.status_code == 409 and "risk scores" in refused.json()["detail"]

    def finding(key, score, scan):
        return Finding(finding_id=f"{key}-{scan}", scan_id=scan, type="certificate_expiry", title="t",
                       asset={"label": "Subdomain", "key": key}, risk_score=score,
                       risk_inputs={"exposure": 1, "criticality": 1, "blast_radius": 1, "confidence": 1},
                       evidence_ids=["e"], confidence=0.9, evidence_status="Observed", first_seen=AT, last_seen=AT)

    asked = []

    def source(scan_id):
        asked.append(scan_id)
        return [finding(f"login.{ROOT}", 85, T2.scan_id), finding(f"www.{ROOT}", 20, T2.scan_id)]

    scored = client(FakeStore(T2), findings=source).get(
        "/api/v1/graph/subgraph", params={"scan_id": T2.scan_id, "min_risk": 50, "depth": 1}).json()
    hosts = {n["data"]["key"]: n["data"] for n in scored["elements"]["nodes"] if n["data"]["label"] == "Subdomain"}
    assert set(hosts) == {f"login.{ROOT}"} and hosts[f"login.{ROOT}"]["risk_score"] == 85
    assert asked == [T2.scan_id]


def test_supply_chain_and_dangling_cnames_of_a_scan():
    api = client(FakeStore(T1, T2))
    (path,) = api.get("/api/v1/graph/supply-chain", params={"scan_id": T2.scan_id}).json()
    expected = supply_chain_paths(GraphView.from_batch(T2))[0].model_dump(mode="json")
    assert path == expected and path["vendors"] == ["chatwidget.example", "libcdn.example"] and path["kev"]
    assert api.get("/api/v1/graph/supply-chain", params={"scan_id": T2.scan_id, "vendor_hops": 1}).json() == []
    assert api.get("/api/v1/graph/supply-chain", params={"scan_id": T1.scan_id}).json() == []
    assert api.get("/api/v1/graph/supply-chain", params={"vendor_hops": 4}).status_code == 422

    (cname,) = api.get("/api/v1/graph/dangling-cnames", params={"scan_id": T2.scan_id}).json()
    assert cname == dangling_cnames(GraphView.from_batch(T2))[0].model_dump(mode="json")
    assert cname["host"] == f"status.{ROOT}" and cname["evidence_ids"]
    assert api.get("/api/v1/graph/dangling-cnames", params={"scan_id": T1.scan_id}).json() == []


@pytest.mark.parametrize("route", ["subgraph", "supply-chain", "dangling-cnames"])
def test_unknown_scan_is_404(route):
    response = client(FakeStore(T1)).get(f"/api/v1/graph/{route}", params={"scan_id": "nope"})
    assert response.status_code == 404 and "nope" in response.json()["detail"]


@pytest.mark.parametrize("route", ["subgraph", "supply-chain", "dangling-cnames"])
@pytest.mark.parametrize("status", ["running", "halted", "failed", "queued"])
def test_incomplete_scan_is_409(route, status):
    """[review #89] a scan that did not complete would show an empty or partial graph."""
    partial = T2.model_copy(update={"scan_id": f"partial-{status}", "observations": []})
    api = client(FakeStore(T1, partial, statuses={partial.scan_id: status}))
    response = api.get(f"/api/v1/graph/{route}", params={"scan_id": partial.scan_id})
    assert response.status_code == 409 and status in response.json()["detail"]
    assert api.get(f"/api/v1/graph/{route}", params={"scan_id": T1.scan_id}).status_code == 200


@pytest.mark.parametrize("route", ["subgraph", "supply-chain", "dangling-cnames"])
def test_evidence_integrity_failure_is_409_not_500(route):
    response = client(FakeStore(T1, corrupt=True)).get(f"/api/v1/graph/{route}", params={"scan_id": T1.scan_id})
    assert response.status_code == 409 and "integrity" in response.json()["detail"]


# --- against the databases (integration) -------------------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_graph_routes_on_the_stored_scans(test_stack):
    from app.layer1_osint.worker import load_batch
    from app.layer2_graph.queries import graph_view

    graph, store, manifest_id = test_stack
    api = client(store, graph)
    load_batch(T1, graph, store, manifest_id=manifest_id)
    t1_before = without_time(api.get("/api/v1/graph/subgraph", params={"scan_id": T1.scan_id}).json())
    load_batch(T2, graph, store, manifest_id=manifest_id)

    # A later scan does not change an earlier scan's answer.
    assert without_time(api.get("/api/v1/graph/subgraph", params={"scan_id": T1.scan_id}).json()) == t1_before
    assert (len(t1_before["elements"]["nodes"]), len(t1_before["elements"]["edges"])) == (35, 34)

    # The cumulative graph (no scan_id) keeps hosts no longer observed and matches the query.
    everything = api.get("/api/v1/graph/subgraph").json()
    ids = {n["data"]["id"] for n in everything["elements"]["nodes"]}
    assert everything["scan_id"] == "all" and f"Subdomain:archive.{ROOT}" in ids and f"Subdomain:beta.{ROOT}" in ids
    assert without_time(everything) == without_time(subgraph(graph_view(graph)).model_dump(mode="json"))

    (path,) = api.get("/api/v1/graph/supply-chain", params={"kev_only": True}).json()
    assert path["vulnerability"] == "CVE-2099-41001" and len(path["evidence_ids"]) == 4
    assert [c["host"] for c in api.get("/api/v1/graph/dangling-cnames").json()] == [f"status.{ROOT}"]
    for evidence_id in path["evidence_ids"]:
        assert store.get_evidence(evidence_id)  # every cited relationship resolves to stored evidence
    assert api.get("/api/v1/graph/subgraph", params={"scan_id": "nope"}).status_code == 404


def test_main_app_serves_the_graph_routes():
    from app.main import app

    paths = set(app.openapi()["paths"])  # included routers carry no .path on newer FastAPI
    assert {"/api/v1/graph/subgraph", "/api/v1/graph/supply-chain", "/api/v1/graph/dangling-cnames"} <= paths
