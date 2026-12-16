"""#14: synthetic T2 snapshot, drift engine and GET /api/v1/drift/diff."""

from __future__ import annotations

import csv
import datetime as dt
import json
import os
from pathlib import Path

import pytest

from app.layer3_risk.drift_engine import diff_batches, snapshot_state
from app.schemas import ChangeCategory, ChangeType, Observation, ObservationBatch
from app.schemas.findings import Severity

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
ROOT = "finbank-demo.internal"


def load(name: str) -> ObservationBatch:
    return ObservationBatch.model_validate_json((TWIN / name).read_bytes())


T1, T2 = load("snapshot_t1_baseline.json"), load("snapshot_t2_drift.json")
with (TWIN / "cmdb_inventory.csv").open(encoding="utf-8") as _f:
    CMDB = {row["key"] for row in csv.DictReader(_f)}


def by_title(diff, text):
    return next(c for c in diff.changes if text in c.title)


# --- T2 snapshot -------------------------------------------------------------------------------


def test_t2_file_matches_the_generator():
    from scripts.make_twin_t2 import build

    assert build().model_dump(mode="json") == json.loads((TWIN / "snapshot_t2_drift.json").read_bytes())


def test_t2_is_a_connected_synthetic_snapshot():
    raw = (TWIN / "snapshot_t2_drift.json").read_text(encoding="utf-8")
    assert '"environment"' not in raw  # evaluation labels stay out of snapshots
    assert {o.source for o in T2.observations} == {"twin"} and T2.taken_at > T1.taken_at
    nodes = {(o.label, o.key) for o in T2.observations if o.kind == "node"}
    endpoints = {(o.edge.from_label, o.edge.from_key) for o in T2.observations if o.edge} | {
        (o.edge.to_label, o.edge.to_key) for o in T2.observations if o.edge}
    assert endpoints == nodes
    assert len({o.observation_id for o in T2.observations}) == len(T2.observations)
    # #62: script origins are vendors, software is RUNS_TECH; no new LOADS_SCRIPT -> Technology.
    new = {o.evidence_id for o in T2.observations} - {o.evidence_id for o in T1.observations}
    assert not [o for o in T2.observations if o.evidence_id in new and o.edge
                and o.edge.type == "LOADS_SCRIPT" and o.edge.to_label == "Technology"]


def test_unchanged_records_keep_their_evidence_ids():
    t1, t2 = {o.evidence_id for o in T1.observations}, {o.evidence_id for o in T2.observations}
    assert len(t1 - t2) == 3  # archive host, its OWNS edge, the CNAME before it became dangling
    assert len(t1 & t2) == 68


# --- drift engine ------------------------------------------------------------------------------


def test_storyboard_changes():
    diff = diff_batches(T1, T2, cmdb=CMDB)
    kev = by_title(diff, "is now KEV-listed")
    assert (kev.category, kev.severity, kev.key) == (ChangeCategory.KEV, Severity.CRITICAL, "CVE-2099-41001")
    api = by_title(diff, "New API endpoint")
    assert (api.severity, api.key) == (Severity.HIGH, f"https://uat-cards.{ROOT}/api/v2/cards")
    assert "undocumented, unauthenticated" in api.title
    cname = by_title(diff, "Dangling CNAME")
    assert (cname.change_type, cname.severity) == (ChangeType.MODIFIED, Severity.HIGH)
    assert [(f.field, f.before, f.after) for f in cname.field_changes][0] == ("dangling", False, True)
    shadow = by_title(diff, "is not in the CMDB")
    assert (shadow.category, shadow.key, shadow.severity) == (ChangeCategory.SHADOW_ASSET, f"beta.{ROOT}",
                                                              Severity.HIGH)  # a login portal
    cert = by_title(diff, "expires in")
    assert (cert.category, cert.severity) == (ChangeCategory.CERTIFICATE, Severity.MEDIUM)
    assert by_title(diff, "Fourth-party script").severity is Severity.MEDIUM
    assert "without Subresource Integrity" in by_title(diff, "now loads a script from chatwidget.example").title
    removed = by_title(diff, f"archive.{ROOT} is no longer observed")
    assert removed.change_type is ChangeType.REMOVED
    # Highest severity first.
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    assert [order.index(c.severity) for c in diff.changes] == sorted(order.index(c.severity) for c in diff.changes)
    assert sum(diff.summary.values()) == len(diff.changes)


def test_evidence_ids_point_to_the_right_snapshot():
    diff = diff_batches(T1, T2, cmdb=CMDB)
    t1, t2 = {o.evidence_id for o in T1.observations}, {o.evidence_id for o in T2.observations}
    for c in diff.changes:
        assert c.evidence_ids
        if c.change_type is ChangeType.ADDED:
            assert set(c.evidence_ids) <= t2
        elif c.change_type is ChangeType.REMOVED:
            assert set(c.evidence_ids) <= t1
        else:
            assert set(c.evidence_ids) & t1 and set(c.evidence_ids) & t2


def test_no_change_and_reverse():
    assert diff_batches(T1, T1).changes == []
    back = diff_batches(T2, T1, cmdb=CMDB)
    # archive is one of the hosts the CMDB omits, so reappearing it is a shadow asset.
    assert by_title(back, f"New host archive.{ROOT}").category is ChangeCategory.SHADOW_ASSET
    kinds = {(c.change_type, c.key) for c in back.changes}
    assert (ChangeType.REMOVED, f"beta.{ROOT}") in kinds and (ChangeType.REMOVED, "CVE-2099-41001") in kinds
    assert not any(c.category is ChangeCategory.KEV for c in back.changes)  # delisting is not a new listing


def test_without_cmdb_no_shadow_classification():
    diff = diff_batches(T1, T2)
    assert ChangeCategory.SHADOW_ASSET not in diff.summary
    assert by_title(diff, f"New host beta.{ROOT}").category is ChangeCategory.ASSET


def test_deterministic():
    a, b = diff_batches(T1, T2, cmdb=CMDB), diff_batches(T1, T2, cmdb=CMDB)
    assert a.model_dump(mode="json") == b.model_dump(mode="json")


# --- merge and special cases (synthetic observations) ---------------------------------------


AT1 = dt.datetime(2026, 12, 12, 10, tzinfo=dt.timezone.utc)
AT2 = dt.datetime(2026, 12, 19, 10, tzinfo=dt.timezone.utc)


def obs(scan, at, label, key, props, source="http_fingerprint", status="Observed", payload="x"):
    extra = {"derived_from": ["e"]} if source in ("rule", "ml", "llm") else {}
    return Observation.model_validate(dict(
        scan_id=scan, source=source, kind="node", label=label, key=key, properties=props, confidence=0.9,
        evidence_status=status, observed_at=at,
        raw_evidence={"type": "model_output" if source == "rule" else "http_headers", "payload": payload}, **extra))


def batch(scan, at, observations):
    return ObservationBatch(scan_id=scan, organisation="FinBank Demo", taken_at=at, observations=observations)


def test_multiple_observations_merge_like_the_ingester():
    host = f"www.{ROOT}"
    a = obs("s", AT1, "Subdomain", host, {"page_title": "A", "attributes": {"x": 1}})
    b = obs("s", AT1, "Subdomain", host, {"attributes": {"y": 2}}, payload="y")
    weak = obs("s", AT1, "Subdomain", host, {"page_title": "guess"}, source="rule", status="Inferred", payload="z")
    state = snapshot_state([weak, b, a])
    (el,) = state.values()
    assert el.props == {"page_title": "A", "attributes": {"x": 1, "y": 2}}  # Observed beats Inferred
    assert len(el.evidence_ids) == 3
    # The same facts observed in a different order is not drift.
    t2 = [o.model_copy(update={"scan_id": "t", "observed_at": AT2}) for o in (a, b, weak)]
    assert diff_batches(batch("s", AT1, [a, b, weak]), batch("t", AT2, t2)).changes == []


def test_technology_version_change_is_one_modification():
    old = obs("s", AT1, "Technology", "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*",
              {"vendor": "jquery", "product": "jquery", "version": "1.12.4", "category": "js_library"})
    new = obs("t", AT2, "Technology", "cpe:2.3:a:jquery:jquery:3.7.1:*:*:*:*:*:*:*",
              {"vendor": "jquery", "product": "jquery", "version": "3.7.1", "category": "js_library"}, payload="n")
    (change,) = diff_batches(batch("s", AT1, [old]), batch("t", AT2, [new])).changes
    assert change.change_type is ChangeType.MODIFIED and change.category is ChangeCategory.TECHNOLOGY
    assert change.title == "Technology jquery changed from version 1.12.4 to 3.7.1"
    assert ("version", "1.12.4", "3.7.1") in [(f.field, f.before, f.after) for f in change.field_changes]


@pytest.mark.parametrize(("not_after", "expected"), [
    ("2027-01-15T00:00:00Z", (Severity.MEDIUM, "now expires in 26 days")),  # 33 days at T1, 26 at T2
    ("2027-01-10T00:00:00Z", None),  # already inside the window at T1: not a new crossing
    ("2027-06-01T00:00:00Z", None),  # outside the window at both times
])
def test_unchanged_certificate_entering_the_expiry_window(not_after, expected):
    props = {"subject_cn": f"pay.{ROOT}", "not_after": not_after}
    key = "a" * 64
    t1 = batch("s", AT1, [obs("s", AT1, "TLSCertificate", key, props)])
    t2 = batch("t", AT2, [obs("t", AT2, "TLSCertificate", key, props)])
    changes = diff_batches(t1, t2).changes
    if expected is None:
        assert changes == []
        return
    (change,) = changes
    assert (change.severity, change.title.endswith(expected[1])) == (expected[0], True)
    assert change.field_changes[0].field == "days_to_expiry"


# --- API (integration) -------------------------------------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_drift_api_between_stored_scans(test_stack):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1 import drift
    from app.config import get_settings
    from app.layer1_osint.worker import load_batch

    graph, store, manifest_id = test_stack
    load_batch(T1, graph, store, manifest_id=manifest_id)
    load_batch(T2, graph, store, manifest_id=manifest_id)
    app = FastAPI()
    app.include_router(drift.router, prefix="/api/v1")
    app.state.settings, app.state.graph, app.state.store = get_settings(), graph, store
    client = TestClient(app)

    response = client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": T2.scan_id})
    assert response.status_code == 200, response.text
    body = response.json()
    expected = diff_batches(T1, T2, cmdb=CMDB).model_dump(mode="json")
    assert body["changes"] == expected["changes"] and body["summary"] == expected["summary"]

    high = client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": T2.scan_id, "min_severity": "high"})
    assert {c["severity"] for c in high.json()["changes"]} <= {"high", "critical"}
    assert len(high.json()["changes"]) == 4
    kev = client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": T2.scan_id, "category": ["kev", "api"]})
    assert set(kev.json()["summary"]) == {"kev", "api"}

    assert client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": "nope"}).status_code == 404
    assert client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": T1.scan_id}).status_code == 422
    assert client.get("/api/v1/drift/diff", params={"t1": T2.scan_id, "t2": T1.scan_id}).status_code == 422


# --- graph queries (integration) ---------------------------------------------------------------


@pytest.fixture
def seeded(test_stack):
    from app.layer1_osint.worker import load_batch

    graph, store, manifest_id = test_stack
    load_batch(T1, graph, store, manifest_id=manifest_id)
    load_batch(T2, graph, store, manifest_id=manifest_id)
    return graph


@pytest.mark.integration
@integration
def test_supply_chain_path_to_the_kev_vulnerability(seeded):
    from app.layer2_graph.queries import supply_chain_paths

    (path,) = supply_chain_paths(seeded, scan_id=T2.scan_id)
    assert (path.host, path.vendors, path.vulnerability) == (f"login.{ROOT}", ["chatwidget.example",
                                                                               "libcdn.example"], "CVE-2099-41001")
    assert path.is_login_portal and path.kev and path.hops == 4 and path.version == "2.1.0"
    t2_ids = {o.evidence_id for o in T2.observations}
    assert len(path.evidence_ids) == 4 and set(path.evidence_ids) <= t2_ids  # one per relationship
    # Depth limits: no path with only the third party, none in T1.
    assert supply_chain_paths(seeded, scan_id=T2.scan_id, vendor_hops=1) == []
    assert supply_chain_paths(seeded, scan_id=T1.scan_id) == []
    assert len(supply_chain_paths(seeded, kev_only=True)) == 1
    with pytest.raises(ValueError):
        supply_chain_paths(seeded, vendor_hops=4)


@pytest.mark.integration
@integration
def test_dangling_cnames(seeded):
    from app.layer2_graph.queries import dangling_cnames

    (hit,) = dangling_cnames(seeded, scan_id=T2.scan_id)
    assert (hit.host, hit.target, hit.target_key) == (f"status.{ROOT}", "finbank.status.example", "status.example")
    assert hit.reason == "CNAME target returns NXDOMAIN"
    assert set(hit.evidence_ids) & {o.evidence_id for o in T2.observations}
    assert dangling_cnames(seeded, scan_id=T1.scan_id) == []  # the edge was last seen in T2


@pytest.mark.integration
@integration
def test_subgraph_respects_the_scan_and_limit(seeded):
    from app.layer2_graph.queries import subgraph

    full = subgraph(seeded, scan_id=T2.scan_id)
    ids = {n.data.id for n in full.elements.nodes}
    assert f"Subdomain:beta.{ROOT}" in ids and f"Subdomain:archive.{ROOT}" not in ids  # archive not seen in T2
    assert "Vulnerability:CVE-2099-41001" in ids and "ThirdPartyVendor:libcdn.example" in ids
    for edge in full.elements.edges:
        assert {edge.data.source, edge.data.target} <= ids and edge.data.properties["evidence_ids"]
    shallow = subgraph(seeded, scan_id=T2.scan_id, depth=1)
    assert "ThirdPartyVendor:libcdn.example" not in {n.data.id for n in shallow.elements.nodes}
    cut = subgraph(seeded, scan_id=T2.scan_id, limit=5)
    assert cut.truncated and len(cut.elements.nodes) == 5
    everything = subgraph(seeded)  # cumulative graph keeps archive
    assert f"Subdomain:archive.{ROOT}" in {n.data.id for n in everything.elements.nodes}
