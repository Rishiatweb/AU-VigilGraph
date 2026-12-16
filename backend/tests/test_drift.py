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
    assert {o.source for o in T2.observations} == {"twin", "rule"} and T2.taken_at > T1.taken_at
    assert all(o.evidence_status == "Inferred" for o in T2.observations if o.source == "rule")
    nodes = {(o.label, o.key) for o in T2.observations if o.kind == "node"}
    endpoints = {(o.edge.from_label, o.edge.from_key) for o in T2.observations if o.edge} | {
        (o.edge.to_label, o.edge.to_key) for o in T2.observations if o.edge}
    assert endpoints == nodes
    assert len({o.observation_id for o in T2.observations}) == len(T2.observations)
    # #62: script origins are vendors, software is RUNS_TECH; no new LOADS_SCRIPT -> Technology.
    new = {o.evidence_id for o in T2.observations} - {o.evidence_id for o in T1.observations}
    assert not [o for o in T2.observations if o.evidence_id in new and o.edge
                and o.edge.type == "LOADS_SCRIPT" and o.edge.to_label == "Technology"]


def test_beta_ownership_is_inferred_from_the_served_certificate():
    from app.layer2_graph.attribution_connector import CandidateProfile, build_request, result_to_observations
    from app.layer3_ai.attribution_ml import attribute_asset
    from app.schemas import NodeRef

    beta = f"beta.{ROOT}"
    host, inferred = [o for o in T2.observations if o.key == beta]
    assert host.source == "twin" and host.evidence_status == "Observed"
    assert {"attribution_score", "attribution_decision"}.isdisjoint(host.properties)
    (edge,) = [o.edge for o in T2.observations if o.edge and o.edge.from_key == beta
               and o.edge.type == "PROTECTED_BY" and o.edge.to_label == "TLSCertificate"]
    cert = next(o for o in T2.observations if o.key == edge.to_key)
    asset = NodeRef(label="Subdomain", key=beta)
    candidate = CandidateProfile(org_key=T2.organisation.lower(), name=T2.organisation, root_domains=(ROOT,))
    request = build_request(asset, candidate, [host, cert], cmdb=None, collection_run_id=T2.scan_id)
    result = attribute_asset(request.payload)
    assert result["decision"] == "Owned" and result["shadow_asset_candidate"] is None
    assert inferred.derived_from == [cert.evidence_id] and inferred.evidence_status == "Inferred"
    assert [inferred] == result_to_observations(result, asset=asset, scan_id=T2.scan_id, inferred_at=T2.taken_at)
    assert attribute_asset(build_request(asset, candidate, [host], cmdb=None).payload)["decision"] == "Insufficient"
    observed_only = T2.model_copy(update={"observations": [o for o in T2.observations if o.source == "twin"]})
    assert not any(c.category is ChangeCategory.SHADOW_ASSET for c in diff_batches(T1, observed_only, cmdb=CMDB).changes)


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
    # archive is one of the hosts the CMDB omits, but it has no Owned decision: not a shadow asset.
    archive = by_title(back, f"New host archive.{ROOT}")
    assert archive.category is ChangeCategory.ASSET and "attribution: not assessed" in archive.title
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


def test_expiry_crossing_cites_both_snapshots():
    props = {"subject_cn": f"pay.{ROOT}", "not_after": "2027-01-15T00:00:00Z"}
    t1 = batch("s", AT1, [obs("s", AT1, "TLSCertificate", "a" * 64, props, payload="seen at T1")])
    t2 = batch("t", AT2, [obs("t", AT2, "TLSCertificate", "a" * 64, props, payload="seen at T2")])
    (change,) = diff_batches(t1, t2).changes
    assert set(change.evidence_ids) == {t1.observations[0].evidence_id, t2.observations[0].evidence_id}


def test_equal_rank_and_time_ties_do_not_depend_on_the_scan():
    host = f"www.{ROOT}"
    for _ in range(20):  # observation IDs are random UUIDs: any dependence on them would show
        a = obs("s", AT1, "Subdomain", host, {"page_title": "A"}, payload="a")
        b = obs("s", AT1, "Subdomain", host, {"page_title": "B"}, payload="b")
        t2 = [o.model_copy(update={"scan_id": "t", "observed_at": AT2, "observation_id": f"t-{i}"})
              for i, o in enumerate((a, b))]
        assert diff_batches(batch("s", AT1, [a, b]), batch("t", AT2, t2)).changes == []
        assert diff_batches(batch("s", AT1, [a, b]), batch("t", AT2, t2[::-1])).changes == []


def test_same_time_ties_go_to_the_later_pipeline_stage():
    # A replayed scan stamps a CT listing and the TLS handshake after it with one recording time.
    host = f"www.{ROOT}"
    ct = obs("s", AT1, "Subdomain", host, {"attributes": {"basis": "ct_san_listing"}}, source="crt_sh", payload="zz")
    tls = obs("s", AT1, "Subdomain", host, {"attributes": {"basis": "tls_handshake"}}, source="tls", payload="aa")
    for order in ([ct, tls], [tls, ct]):
        (el,) = snapshot_state(order).values()
        assert el.props["attributes"]["basis"] == "tls_handshake"


def tech(scan, at, version, payload):
    return obs(scan, at, "Technology", f"cpe:2.3:a:jquery:jquery:{version}:*:*:*:*:*:*:*",
               {"vendor": "jquery", "product": "jquery", "version": version}, payload=payload)


def test_ambiguous_version_changes_are_not_paired():
    t1 = batch("s", AT1, [tech("s", AT1, "1.12.4", "a"), tech("s", AT1, "2.2.4", "b")])
    t2 = batch("t", AT2, [tech("t", AT2, "3.6.0", "c"), tech("t", AT2, "3.7.1", "d")])
    changes = diff_batches(t1, t2).changes
    assert sorted((c.change_type.value, c.key.split(":")[5]) for c in changes) == [
        ("added", "3.6.0"), ("added", "3.7.1"), ("removed", "1.12.4"), ("removed", "2.2.4")]


def test_ambiguous_pairing_is_stable_across_hash_seeds():
    import subprocess
    import sys

    code = ("from tests.test_drift import *; t1 = batch('s', AT1, [tech('s', AT1, '1.12.4', 'a'), "
            "tech('s', AT1, '2.2.4', 'b')]); t2 = batch('t', AT2, [tech('t', AT2, '3.6.0', 'c'), "
            "tech('t', AT2, '3.7.1', 'd')]); print([c.title for c in diff_batches(t1, t2).changes])")
    root = Path(__file__).resolve().parents[1]
    outputs = {subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=True,
                              env={**os.environ, "PYTHONHASHSEED": seed}).stdout for seed in ("0", "1", "2", "3")}
    assert len(outputs) == 1


@pytest.mark.parametrize(("verdict", "title", "severity"), [
    (None, "is a potential match for CVE-2099-1 (applicability not established)", Severity.LOW),
    ("uncertain", "may be affected by CVE-2099-1 (applicability uncertain)", Severity.LOW),
    ("not_applies", "CVE-2099-1 does not apply to", Severity.INFO),
    ("applies", "is affected by CVE-2099-1", Severity.LOW),
])
def test_affected_by_titles_follow_the_applicability_verdict(verdict, title, severity):
    from app.layer2_graph.snapshot import Element
    from app.layer3_risk.drift_engine import _Classifier
    from app.schemas import EdgeType, NodeLabel

    props = {"applicability_verdict": verdict} if verdict else {}
    edge = Element("edge", None, "x", EdgeType.AFFECTED_BY, NodeLabel.TECHNOLOGY, "cpe:2.3:a:v:p:1",
                   NodeLabel.VULNERABILITY, "CVE-2099-1", props=props)
    _, sev, text = _Classifier(AT2, None, 30).edge(ChangeType.ADDED, edge, None)
    assert title in text and sev is severity
    if verdict != "applies":
        assert "is affected by" not in text


def test_cmdb_applies_only_to_its_organisation(tmp_path):
    from app.api.v1.drift import load_cmdb, organisation_key

    path = tmp_path / "cmdb.csv"
    path.write_text("label,key,organisation\nSubdomain,a.example,FinBank Demo\nSubdomain,b.example,Other Co\n"
                    "Subdomain,c.example,\n", encoding="utf-8")
    inventory = load_cmdb(path)
    assert inventory == {"finbank demo": {"a.example"}, "other co": {"b.example"}}
    assert organisation_key("  FinBank   demo ") == "finbank demo"
    assert load_cmdb(tmp_path / "missing.csv") is None


@pytest.mark.parametrize(("props", "category", "severity"), [
    ({"attribution_decision": "Owned"}, ChangeCategory.SHADOW_ASSET, Severity.HIGH),
    ({"attribution_decision": "NotOwned"}, ChangeCategory.ASSET, Severity.LOW),
    ({"attribution_decision": "Disputed"}, ChangeCategory.ASSET, Severity.LOW),
    ({"attribution_decision": "Insufficient"}, ChangeCategory.ASSET, Severity.LOW),
    ({}, ChangeCategory.ASSET, Severity.LOW),
    ({"attribution_decision": "Owned", "in_cmdb": True}, ChangeCategory.ASSET, Severity.LOW),
])
def test_shadow_alerts_need_an_owned_decision_and_a_cmdb_miss(props, category, severity):
    host = obs("t", AT2, "Subdomain", f"new.{ROOT}", {"is_login_portal": True, **props})
    (change,) = diff_batches(batch("s", AT1, []), batch("t", AT2, [host]), cmdb=CMDB).changes
    assert (change.category, change.severity) == (category, severity)


def test_owned_host_without_a_cmdb_lookup_is_not_a_shadow_asset():
    host = obs("t", AT2, "Subdomain", f"new.{ROOT}", {"attribution_decision": "Owned"})
    (change,) = diff_batches(batch("s", AT1, []), batch("t", AT2, [host])).changes
    assert change.category is ChangeCategory.ASSET  # no inventory consulted, no in_cmdb: nothing to claim
    explicit = obs("t", AT2, "Subdomain", f"new.{ROOT}", {"attribution_decision": "Owned", "in_cmdb": False})
    (change,) = diff_batches(batch("s", AT1, []), batch("t", AT2, [explicit])).changes
    assert change.category is ChangeCategory.SHADOW_ASSET


def test_environment_transitions_have_their_own_category():
    from app.api.v1.drift import filter_changes

    host = f"cards.{ROOT}"
    t1 = batch("s", AT1, [obs("s", AT1, "Subdomain", host, {"environment": "Production"})])
    t2 = batch("t", AT2, [obs("t", AT2, "Subdomain", host, {"environment": "UAT"}, payload="uat"),
                          obs("t", AT2, "Subdomain", f"other.{ROOT}", {}, payload="other")])
    diff = diff_batches(t1, t2)
    env = by_title(diff, "environment changed")
    assert (env.category, env.severity) == (ChangeCategory.ENVIRONMENT, Severity.MEDIUM)
    assert env.title == f"Subdomain {host} environment changed from Production to UAT"
    only = filter_changes(diff, [ChangeCategory.ENVIRONMENT], Severity.INFO)
    assert [c.key for c in only.changes] == [host] and only.summary == {ChangeCategory.ENVIRONMENT: 1}


def test_environment_transition_does_not_hide_api_exposure():
    from app.api.v1.drift import filter_changes

    endpoint = f"https://api.{ROOT}/api/v2/example"
    old = obs("s", AT1, "APIEndpoint", endpoint, {
        "environment": "QA", "environment_confidence": 0.8, "auth_scheme": "JWT", "documented": True,
    })
    new = obs("t", AT2, "APIEndpoint", endpoint, {
        "environment": "UAT", "environment_confidence": 0.9, "auth_scheme": "Unauthenticated", "documented": False,
    }, payload="after")
    diff = diff_batches(batch("s", AT1, [old]), batch("t", AT2, [new]))
    assert diff.summary == {ChangeCategory.API: 1, ChangeCategory.ENVIRONMENT: 1}
    api, env = diff.changes
    assert api.severity is Severity.HIGH and env.severity is Severity.LOW
    assert {f.field for f in api.field_changes} == {"auth_scheme", "documented"}
    assert {f.field for f in env.field_changes} == {"environment", "environment_confidence"}
    assert api.evidence_ids == env.evidence_ids == sorted([old.evidence_id, new.evidence_id])
    assert filter_changes(diff, None, Severity.HIGH).changes == [api]
    assert filter_changes(diff, [ChangeCategory.API], Severity.INFO).changes == [api]
    assert filter_changes(diff, [ChangeCategory.ENVIRONMENT], Severity.INFO).changes == [env]


@pytest.mark.parametrize(("score", "title", "severity"), [
    (None, "(no CVSS score)", Severity.MEDIUM),
    (0.0, "(CVSS 0.0)", Severity.LOW),
    (8.1, "(CVSS 8.1)", Severity.HIGH),
])
def test_missing_cvss_is_not_zero(score, title, severity):
    props = {"cvss_score": score} if score is not None else {}
    vuln = obs("t", AT2, "Vulnerability", "CVE-2099-30001", props, source="threat_feed")
    (change,) = diff_batches(batch("s", AT1, []), batch("t", AT2, [vuln])).changes
    assert change.title.endswith(title) and change.severity is severity


def test_negative_zero_keeps_its_evidence_id_through_jsonb():
    from app.layer2_graph.evidence_payload import verified_payload
    from app.schemas import RawEvidence, content_hash

    # The ID from before the upgrade must still verify against the original JSON.
    eid = content_hash('{"longitude":-0.0}')
    restored = verified_payload(eid, {"longitude": 0.0}, None)
    assert RawEvidence(type="http_headers", payload=restored, content_hash=eid)


@pytest.mark.parametrize(("stored", "original"), [
    ({"__text__": "plain text"}, "plain text"),
    ({"__text__": "object"}, {"__text__": "object"}),
    ({"counts": [10**20]}, {"counts": [1e20]}),
    ({"a": [0.0, 0.0], "b": [10**20, 10**20]}, {"a": [0.0, -0.0], "b": [1e20, 10**20]}),
    ([0.0] * 8, [-0.0] * 8),
])
def test_legacy_evidence_is_disambiguated_by_its_original_digest(stored, original):
    from app.layer2_graph.evidence_payload import EvidenceIntegrityError, verified_payload
    from app.schemas import canonical_json, content_hash

    payload = verified_payload(content_hash(original), stored, None)
    assert canonical_json(payload) == canonical_json(original)
    with pytest.raises(EvidenceIntegrityError):
        verified_payload(content_hash("different evidence"), stored, None)
    with pytest.raises(EvidenceIntegrityError):
        verified_payload(content_hash(original), stored, {"unexpected": "replacement"})


def test_subgraph_risk_comes_from_the_risk_scorer():
    from app.layer2_graph.graph_view import GraphView, ViewNode
    from app.layer2_graph.queries import subgraph
    from app.schemas import Finding

    hot, cold = ("Subdomain", "hot.example"), ("Subdomain", "cold.example")
    view = GraphView(scan_id="s", nodes={hot: ViewNode(*hot), cold: ViewNode(*cold, props={})}, edges=[])

    def finding(key, score, fid):
        return Finding(finding_id=fid, scan_id="s", type="certificate_expiry", title="t",
                       asset={"label": "Subdomain", "key": key}, risk_score=score,
                       risk_inputs={"exposure": 1, "criticality": 1, "blast_radius": 1, "confidence": 1},
                       evidence_ids=["e"],
                       confidence=0.9, evidence_status="Observed", first_seen=AT1, last_seen=AT1)

    findings = [finding("hot.example", 85, "f1"), finding("hot.example", 40, "f2"), finding("cold.example", 20, "f3")]
    hits = subgraph(view, min_risk=50, findings=findings)
    (node,) = hits.elements.nodes
    assert (node.data.key, node.data.risk_score) == ("hot.example", 85)
    assert subgraph(view, min_risk=50).elements.nodes == []  # unscored hosts do not pass a risk floor

    later = finding("cold.example", 91, "f4").model_copy(update={"scan_id": "later"})
    mixed = [later, *findings]
    historical = subgraph(view, findings=iter(mixed))
    assert {n.data.key: n.data.risk_score for n in historical.elements.nodes} == {
        "cold.example": 20, "hot.example": 85,
    }
    assert subgraph(view, findings=mixed, min_risk=50).elements == hits.elements
    cumulative = GraphView(scan_id=None, nodes=view.nodes, edges=[])
    (winner,) = subgraph(cumulative, findings=mixed, min_risk=90).elements.nodes
    assert (winner.data.key, winner.data.risk_score) == ("cold.example", 91)


# --- graph queries on a scan view (no database) -------------------------------------------------


def test_scan_views_are_built_from_their_own_observations():
    from app.layer2_graph.graph_view import GraphView
    from app.layer2_graph.queries import dangling_cnames, subgraph, supply_chain_paths

    t1, t2 = GraphView.from_batch(T1), GraphView.from_batch(T2)
    view = subgraph(t1)
    assert (len(view.elements.nodes), len(view.elements.edges), view.scan_id) == (35, 34, T1.scan_id)
    assert f"Subdomain:archive.{ROOT}" in {n.data.id for n in view.elements.nodes}
    assert supply_chain_paths(t1) == [] and dangling_cnames(t1) == []
    status = next(e for e in t1.edges if e.type == "CNAME_DELEGATES" and e.source[1] == f"status.{ROOT}")
    assert status.props["dangling"] is False and set(status.evidence_ids) <= {o.evidence_id for o in T1.observations}
    (path,) = supply_chain_paths(t2)
    assert path.vendors == ["chatwidget.example", "libcdn.example"] and len(path.evidence_ids) == 4


def test_parallel_relationships_form_one_path_before_the_limit():
    from app.layer2_graph.graph_view import GraphView, ViewEdge, ViewNode
    from app.layer2_graph.queries import supply_chain_paths

    refs = {"a": ("Subdomain", "a.example"), "b": ("Subdomain", "b.example"), "v": ("ThirdPartyVendor", "v.example"),
            "t": ("Technology", "cpe:2.3:a:v:lib:1"), "c": ("Vulnerability", "CVE-2099-2")}
    nodes = {ref: ViewNode(label=ref[0], key=ref[1]) for ref in refs.values()}
    nodes[refs["c"]].props = {"cvss_score": 9.0}

    def rel(kind, src, dst, ev):
        return ViewEdge(type=kind, source=refs[src], target=refs[dst], evidence_ids=[ev])

    edges = [rel("LOADS_SCRIPT", "a", "v", "e-script"), rel("DEPENDS_ON", "a", "v", "e-dep"),
             rel("LOADS_SCRIPT", "b", "v", "e-b"), rel("RUNS_TECH", "v", "t", "e-tech"),
             rel("AFFECTED_BY", "t", "c", "e-cve")]
    paths = supply_chain_paths(GraphView(scan_id="s", nodes=nodes, edges=edges), limit=2)
    assert [p.host for p in paths] == ["a.example", "b.example"]
    assert paths[0].evidence_ids == ["e-cve", "e-dep", "e-script", "e-tech"]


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


def rescan(source: ObservationBatch, scan_id: str, **update) -> ObservationBatch:
    """``source`` as another scan: new scan and observation IDs, same evidence."""
    observations = [Observation.model_validate({**o.model_dump(exclude={"observation_id"}), "scan_id": scan_id})
                    for o in source.observations]
    return source.model_copy(update={"scan_id": scan_id, "snapshot_id": scan_id, "observations": observations,
                                     **update})


@pytest.fixture
def drift_client(test_stack):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1 import drift
    from app.config import get_settings

    graph, store, manifest_id = test_stack
    app = FastAPI()
    app.include_router(drift.router, prefix="/api/v1")
    app.state.settings, app.state.graph, app.state.store = get_settings(), graph, store
    return TestClient(app), test_stack


@pytest.mark.integration
@integration
@pytest.mark.parametrize("status", ["running", "failed", "halted", "queued"])
def test_drift_refuses_incomplete_scans(drift_client, status):
    from app.layer1_osint.worker import load_batch
    from app.schemas.scope import ScanMode, ScanRecord

    client, (graph, store, manifest_id) = drift_client
    load_batch(T1, graph, store, manifest_id=manifest_id)
    partial = rescan(T2, f"partial-{status}", observations=[])
    store.upsert_scan(ScanRecord(scan_id=partial.scan_id, manifest_id=manifest_id, mode=ScanMode.TWIN,
                                 status=status), batch=partial)
    response = client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": partial.scan_id})
    assert response.status_code == 409 and status in response.json()["detail"]
    assert client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": "nope"}).status_code == 404


@pytest.mark.integration
@integration
def test_drift_refuses_other_organisations_and_keeps_the_cmdb_to_its_own(drift_client):
    from app.layer1_osint.worker import load_batch

    client, (graph, store, manifest_id) = drift_client
    load_batch(T1, graph, store, manifest_id=manifest_id)
    other_t1 = rescan(T1, "other-t1", organisation="Other Co")
    other_t2 = rescan(T2, "other-t2", organisation="Other Co")
    for b in (other_t1, other_t2):
        load_batch(b, graph, store, manifest_id=manifest_id)
    mixed = client.get("/api/v1/drift/diff", params={"t1": T1.scan_id, "t2": other_t2.scan_id})
    assert mixed.status_code == 422 and "organisation" in mixed.json()["detail"]
    own = client.get("/api/v1/drift/diff", params={"t1": other_t1.scan_id, "t2": other_t2.scan_id})
    assert own.status_code == 200
    assert "shadow_asset" not in own.json()["summary"]  # FinBank's CMDB says nothing about Other Co


# --- graph queries (integration) ---------------------------------------------------------------


@pytest.fixture
def seeded(test_stack):
    """Views of the test databases after loading T1 then T2: ``seeded(scan_id)`` or the cumulative graph."""
    from app.layer1_osint.worker import load_batch
    from app.layer2_graph.queries import graph_view

    graph, store, manifest_id = test_stack
    load_batch(T1, graph, store, manifest_id=manifest_id)
    load_batch(T2, graph, store, manifest_id=manifest_id)
    return lambda scan_id=None: graph_view(graph, store, scan_id)


@pytest.mark.integration
@integration
def test_supply_chain_path_to_the_kev_vulnerability(seeded):
    from app.layer2_graph.queries import supply_chain_paths

    (path,) = supply_chain_paths(seeded(T2.scan_id))
    assert (path.host, path.vendors, path.vulnerability) == (f"login.{ROOT}", ["chatwidget.example",
                                                                               "libcdn.example"], "CVE-2099-41001")
    assert path.is_login_portal and path.kev and path.hops == 4 and path.version == "2.1.0"
    t2_ids = {o.evidence_id for o in T2.observations}
    assert len(path.evidence_ids) == 4 and set(path.evidence_ids) <= t2_ids  # one per relationship
    # Depth limits: no path with only the third party, none in T1.
    assert supply_chain_paths(seeded(T2.scan_id), vendor_hops=1) == []
    assert supply_chain_paths(seeded(T1.scan_id)) == []
    assert len(supply_chain_paths(seeded(), kev_only=True)) == 1
    with pytest.raises(ValueError):
        supply_chain_paths(seeded(), vendor_hops=4)


@pytest.mark.integration
@integration
def test_dangling_cnames(seeded):
    from app.layer2_graph.queries import dangling_cnames

    (hit,) = dangling_cnames(seeded(T2.scan_id))
    assert (hit.host, hit.target, hit.target_key) == (f"status.{ROOT}", "finbank.status.example", "status.example")
    assert hit.reason == "CNAME target returns NXDOMAIN"
    assert set(hit.evidence_ids) & {o.evidence_id for o in T2.observations}
    assert dangling_cnames(seeded(T1.scan_id)) == []  # not dangling yet in T1


@pytest.mark.integration
@integration
def test_subgraph_respects_the_scan_and_limit(seeded):
    from app.layer2_graph.queries import subgraph

    full = subgraph(seeded(T2.scan_id))
    ids = {n.data.id for n in full.elements.nodes}
    assert f"Subdomain:beta.{ROOT}" in ids and f"Subdomain:archive.{ROOT}" not in ids  # archive not seen in T2
    assert "Vulnerability:CVE-2099-41001" in ids and "ThirdPartyVendor:libcdn.example" in ids
    for edge in full.elements.edges:
        assert {edge.data.source, edge.data.target} <= ids and edge.data.properties["evidence_ids"]
    shallow = subgraph(seeded(T2.scan_id), depth=1)
    assert "ThirdPartyVendor:libcdn.example" not in {n.data.id for n in shallow.elements.nodes}
    cut = subgraph(seeded(T2.scan_id), limit=5)
    assert cut.truncated and len(cut.elements.nodes) == 5
    everything = subgraph(seeded())  # cumulative graph keeps archive
    assert f"Subdomain:archive.{ROOT}" in {n.data.id for n in everything.elements.nodes}


@pytest.mark.integration
@integration
def test_scan_view_is_unchanged_by_a_later_scan(test_stack):
    from app.layer1_osint.worker import load_batch
    from app.layer2_graph.queries import dangling_cnames, graph_view, subgraph, supply_chain_paths

    graph, store, manifest_id = test_stack

    def t1_answers():
        view = graph_view(graph, store, T1.scan_id)
        sub = subgraph(view).model_dump(mode="json", exclude={"generated_at"})
        return sub, supply_chain_paths(view), dangling_cnames(view)

    load_batch(T1, graph, store, manifest_id=manifest_id)
    before = t1_answers()
    assert (len(before[0]["elements"]["nodes"]), len(before[0]["elements"]["edges"])) == (35, 34)
    load_batch(T2, graph, store, manifest_id=manifest_id)
    assert t1_answers() == before
    from app.layer2_graph.queries import UnknownScanError

    with pytest.raises(UnknownScanError):
        graph_view(graph, store, "nope")


@pytest.mark.integration
@integration
def test_ingestion_breaks_ties_like_the_drift_engine(test_stack):
    from app.layer1_osint.worker import load_batch

    graph, store, manifest_id = test_stack
    host = f"www.{ROOT}"
    a = obs("tie", AT1, "Subdomain", host, {"page_title": "A"}, payload="a")
    b = obs("tie", AT1, "Subdomain", host, {"page_title": "B"}, payload="b")
    expected = next(iter(snapshot_state([a, b]).values())).props["page_title"]
    for order in ([a, b], [b, a]):
        graph.wipe()
        load_batch(batch("tie", AT1, order), graph, store, manifest_id=manifest_id)
        with graph._driver.session() as session:
            stored = session.run("MATCH (n:Subdomain {key: $k}) RETURN n.page_title AS t", k=host).single()["t"]
        assert stored == expected


@pytest.mark.integration
@integration
def test_scan_batch_keeps_stored_evidence_ids(test_stack):
    from app.layer1_osint.worker import load_batch

    graph, store, manifest_id = test_stack
    geo = obs("geo", AT1, "Subdomain", f"geo.{ROOT}", {}, payload={"longitude": -0.0})
    load_batch(batch("geo", AT1, [geo]), graph, store, manifest_id=manifest_id)
    (restored,) = store.scan_batch("geo").observations
    assert restored.evidence_id == geo.evidence_id and store.get_evidence(restored.evidence_id)


@pytest.mark.integration
@integration
def test_evidence_round_trip_in_scan_lookup_and_drift(drift_client):
    from app.layer1_osint.worker import load_batch
    from app.schemas import canonical_json

    client, (graph, store, manifest_id) = drift_client
    payloads = ["literal", {"__text__": "literal"}, {"n": 1e20},
                {"positions": [-0.0, 0.0, 1e20, 10**20, {"n": -1.725e21}]}]
    records = [obs("after", AT2, "Subdomain", f"p{i}.{ROOT}", {}, payload=p) for i, p in enumerate(payloads)]
    before = batch("before", AT1, [])
    after = batch("after", AT2, records)
    for snapshot in (before, after, after):
        load_batch(snapshot, graph, store, manifest_id=manifest_id)

    restored = {o.key: o for o in store.scan_batch(after.scan_id).observations}
    for expected in records:
        actual = restored[expected.key]
        assert actual.evidence_id == expected.evidence_id
        (lookup,) = store.get_evidence(actual.evidence_id)
        for evidence in (actual.raw_evidence, lookup.raw_evidence):
            assert canonical_json(evidence.payload) == canonical_json(expected.raw_evidence.payload)
            assert evidence.content_hash == expected.evidence_id
    response = client.get("/api/v1/drift/diff", params={"t1": before.scan_id, "t2": after.scan_id})
    assert response.status_code == 200, response.text
    assert {c["key"]: c["evidence_ids"] for c in response.json()["changes"]} == {
        o.key: [o.evidence_id] for o in records
    }


def test_drift_rejects_unverifiable_evidence():
    from types import SimpleNamespace
    from unittest.mock import Mock

    from fastapi import HTTPException

    from app.api.v1.drift import drift_diff
    from app.layer2_graph.evidence_payload import EvidenceIntegrityError

    store = Mock()
    store.scan_status.return_value = "completed"
    store.scan_batch.side_effect = EvidenceIntegrityError("digest mismatch")
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(store=store)))
    with pytest.raises(HTTPException) as caught:
        drift_diff(request, t1="before", t2="after")
    assert caught.value.status_code == 409
