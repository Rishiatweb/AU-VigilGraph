"""#19 · one scan, one review and only its own hash-verified evidence."""

import json
import os

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import State

from app.layer1_osint.worker import load_batch
from app.main import app
from app.schemas import FindingEvidenceResponse, content_hash
from scripts.export_review_examples import EXAMPLES
from tests.test_graph_api import T1, T2, FakeStore

PATH = "/api/v1/findings"
SUBGRAPH = "/api/v1/graph/subgraph"


def api(monkeypatch, store):
    monkeypatch.setattr(app, "state", State({"store": store}))
    return TestClient(app)


def test_findings_match_the_contract_and_paginate_by_descending_risk(monkeypatch):
    client = api(monkeypatch, FakeStore(T1, T2))
    demo = json.loads(EXAMPLES.read_text(encoding="utf-8"))
    assert client.get(PATH, params={"scan_id": T1.scan_id}).json() == demo["findings"]
    pages = [client.get(PATH, params={"scan_id": T2.scan_id, "offset": n, "limit": 1}).json() for n in range(3)]
    assert all(page["total"] == 2 and page["limit"] == 1 for page in pages)
    assert pages[2]["items"] == []
    first, second = [p["items"][0] for p in pages[:2]]
    assert first["risk_score"] > second["risk_score"] and first["risk_inputs"]["kev_listed"]
    assert first["finding_id"] != second["finding_id"]
    for params in ({"limit": 0}, {"offset": -1}, {"limit": 101}):
        assert client.get(PATH, params={"scan_id": T1.scan_id, **params}).status_code == 422
    graph = client.get(SUBGRAPH, params={"scan_id": T2.scan_id, "min_risk": first["risk_score"]}).json()
    scored = [n["data"] for n in graph["elements"]["nodes"] if n["data"]["risk_score"] is not None]
    assert [n["risk_score"] for n in scored] == [first["risk_score"]]
    assert client.get(SUBGRAPH, params={"min_risk": 70}).status_code == 409


def test_scoped_evidence_and_errors(monkeypatch):
    client = api(monkeypatch, FakeStore(T1, T2))
    demo = json.loads(EXAMPLES.read_text(encoding="utf-8"))
    path = f'{PATH}/{demo["evidence"]["finding_id"]}/evidence'
    assert client.get(path, params={"scan_id": T1.scan_id}).json() == demo["evidence"]
    assert client.get(path, params={"scan_id": T2.scan_id}).status_code == 404
    mixed = T1.model_copy(deep=True)
    mixed.observations[0].source = "http_fingerprint"
    for route in (path, PATH):
        assert client.get(route).status_code == 422
        assert client.get(route, params={"scan_id": "missing"}).status_code == 404
        for store in (FakeStore(T1, statuses={T1.scan_id: "halted"}), FakeStore(T1, corrupt=True), FakeStore(mixed)):
            other = api(monkeypatch, store)
            assert other.get(route, params={"scan_id": T1.scan_id}).status_code == 409


@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")
def test_stored_replay_scopes_shared_artifacts_and_preserves_t1(monkeypatch, test_stack):
    graph, store, manifest_id = test_stack
    client = api(monkeypatch, store)
    load_batch(T1, graph, store, manifest_id=manifest_id)
    original = client.get(PATH, params={"scan_id": T1.scan_id}).json()
    assert original == json.loads(EXAMPLES.read_text(encoding="utf-8"))["findings"]
    load_batch(T2, graph, store, manifest_id=manifest_id)
    assert client.get(PATH, params={"scan_id": T1.scan_id}).json() == original
    for batch in (T1, T2):
        params = {"scan_id": batch.scan_id}
        items = client.get(PATH, params=params).json()["items"]
        assert items
        for item in items:
            url = f'{PATH}/{item["finding_id"]}/evidence'
            page = FindingEvidenceResponse.model_validate(client.get(url, params=params).json())
            assert {r.evidence_id for r in page.evidence} == set(item["evidence_ids"])
            for row in page.evidence:
                assert row.scan_id == batch.scan_id and row.source == "twin"
                assert content_hash(row.raw_evidence.payload) == row.evidence_id
