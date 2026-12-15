"""#8 (part 3): active verification replayed from the committed demo recording."""

import datetime as dt
import json
import os
from pathlib import Path

import anyio
import pytest

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer0_governance.manifest import Scope
from app.layer1_osint.active_verify import build_verifier
from app.layer1_osint.base import SourceMode
from app.layer1_osint.passive_ct_dns import build_collector
from app.schemas import EdgeType, NodeLabel, ScopeManifest

RECORDING = Path(__file__).resolve().parents[2] / "demo_twin" / "recordings" / "passive-finbank-demo"
ROOT = "finbank-demo.internal"
RECORDED_AT = dt.datetime(2026, 12, 13, 6, 0, tzinfo=dt.timezone.utc)
SCOPE = Scope(ScopeManifest(
    manifest_id="m", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
    verification_domains=[ROOT], authorised_by="test",
    issued_at=RECORDED_AT - dt.timedelta(days=1), expires_at=RECORDED_AT + dt.timedelta(days=60),
))


def verify(scope=SCOPE, room=None, folder=RECORDING):
    base = build_collector(scope, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("scan-v")
    verifier = build_verifier(scope, SourceMode.REPLAY, folder, room=room or ControlRoom())

    async def run():
        async with verifier:
            return await verifier.verify(base)

    enriched = anyio.run(run)
    ids = {o.observation_id for o in base.observations}
    return [o for o in enriched.observations if o.observation_id not in ids], verifier


@pytest.fixture(scope="module")
def replayed():
    return verify()


def edge_props(obs, edge_type, src, dst=None):
    return [o.properties for o in obs if o.kind == "edge" and o.edge.type is edge_type and o.edge.from_key == src
            and (dst is None or o.edge.to_key == dst)]


def node_props(obs, label, key, source):
    out = {}
    for o in obs:
        if o.kind == "node" and o.label is label and o.key == key and o.source == source:
            out.update(o.properties)
    return out


def test_hosts_selected_and_dead_names_not_contacted(replayed):
    new, verifier = replayed
    assert verifier.stats.hosts_selected == 5
    assert sorted(s.split(":")[0] for s in verifier.stats.skipped) == [f"legacy.{ROOT}", f"status.{ROOT}"]
    assert not verifier.stats.tls.skipped and not verifier.stats.http.skipped
    assert {o.observed_at for o in new} == {RECORDED_AT}  # recording time reused
    assert verifier.stats.tls.pqc == {"classical_only": 3, "hybrid_pqc": 1, "unknown": 1}


def test_pqc_per_endpoint_and_weakest_on_shared_certificate(replayed):
    new, _ = replayed
    tls = {o.edge.from_key: (o.edge.to_key, o.properties["attributes"]) for o in new
           if o.kind == "edge" and o.source == "tls"}
    assert tls[f"netbanking.{ROOT}"][1]["pqc_status"] == "hybrid_pqc"
    assert tls[f"www.{ROOT}"][1]["pqc_status"] == "classical_only"
    assert tls[f"uat-api.{ROOT}"][1]["pqc_reason"] == "max_protocol_TLSv1.2"
    assert "pqc_status" not in tls[f"mail.{ROOT}"][1]  # reset: unknown, not asserted
    shared = tls[f"netbanking.{ROOT}"][0]
    assert tls[f"www.{ROOT}"][0] == shared  # one OV certificate on both
    cert = node_props(new, NodeLabel.TLS_CERTIFICATE, shared, "tls")
    assert cert["pqc_status"] == "classical_only" and cert["subject_org"] == "FinBank Demo Limited"


def test_certificates_merge_with_ct_nodes(replayed):
    new, _ = replayed
    base = build_collector(SCOPE, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("scan-v")
    ct_certs = {o.key for o in base.observations if o.kind == "node" and o.label is NodeLabel.TLS_CERTIFICATE}
    tls_certs = {o.key for o in new if o.kind == "node" and o.label is NodeLabel.TLS_CERTIFICATE}
    assert tls_certs and tls_certs <= ct_certs


def test_http_findings(replayed):
    new, verifier = replayed
    login = node_props(new, NodeLabel.SUBDOMAIN, f"netbanking.{ROOT}", "http_fingerprint")
    assert login["is_login_portal"] is True and login["page_title"] == "FinBank NetBanking | Login"
    assert isinstance(login["favicon_mmh3"], int)
    runs = {o.edge.to_key for o in new if o.kind == "edge" and o.edge.type is EdgeType.RUNS_TECH}
    assert "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*" in runs
    assert "cpe:2.3:a:f5:nginx:1.14.0:*:*:*:*:*:*:*" in runs
    assert "cpe:2.3:a:getbootstrap:bootstrap:4.3.1:*:*:*:*:*:*:*" in runs
    loads = {(o.edge.to_key, o.properties["sri_present"]) for o in new
             if o.kind == "edge" and o.edge.type is EdgeType.LOADS_SCRIPT and o.edge.from_key == f"netbanking.{ROOT}"}
    assert ("jquery.com", False) in loads and ("chatassist-demo.example", False) in loads
    uat = node_props(new, NodeLabel.SUBDOMAIN, f"uat-api.{ROOT}", "http_fingerprint")
    assert uat["security_headers"] == {"x-environment": "UAT"} and "page_title" not in uat
    assert edge_props(new, EdgeType.AUTHENTICATES_VIA, f"mail.{ROOT}", "microsoftonline.com") == [
        {"protocol": "oidc", "redirect_host": "login.microsoftonline.com"}]
    apex = node_props(new, NodeLabel.ROOT_DOMAIN, ROOT, "http_fingerprint")
    assert apex == {"attributes": {"redirects_to": f"https://www.{ROOT}/"}}
    assert verifier.stats.http.technologies >= 5


def test_no_cookie_value_in_any_observation(replayed):
    new, _ = replayed
    text = json.dumps([o.model_dump(mode="json") for o in new])
    assert "demo-session-value" not in text and "node-2" not in text
    assert "FBSESSION=<redacted>" in text


def test_api_inventory(replayed):
    new, verifier = replayed
    eps = {o.key: o.properties for o in new if o.kind == "node" and o.label is NodeLabel.API_ENDPOINT}
    nb, uat = f"https://netbanking.{ROOT}", f"https://uat-api.{ROOT}/accounts-api/v1"
    assert (eps[f"{nb}/api/v1/accounts"]["documented"], eps[f"{nb}/api/v1/accounts"]["auth_scheme"]) == (True, "OAuth2")
    assert eps[f"{nb}/internal/v1/admin/users"]["documented"] is False
    assert eps[f"{nb}/graphql"]["api_type"] == "GraphQL"
    assert eps[f"{nb}/legacy/CustomerService.asmx"]["api_type"] == "SOAP"
    assert eps[f"{uat}/customers/{{customerId}}"]["auth_scheme"] == "Unauthenticated"
    stats = verifier.stats.api
    assert (stats.endpoints, stats.documented, stats.undocumented, stats.third_party_apis) == (11, 7, 4, 1)
    text = json.dumps([o.model_dump(mode="json") for o in new])
    assert "cha_live_9f8e7d6c5b4a3f2e1d0c" not in text  # the hard-coded key in the bundle never reaches evidence


def test_replay_is_deterministic(replayed):
    again, _ = verify()
    assert sorted(o.observation_id for o in again) == sorted(o.observation_id for o in replayed[0])


def test_scope_without_verification_contacts_nothing():
    passive_only = Scope(SCOPE.manifest.model_copy(update={"verification_domains": []}))
    new, verifier = verify(scope=passive_only)
    assert new == [] and verifier.stats.hosts_selected == 0


def test_halt_stops_verification():
    room = ControlRoom()
    room.halt("test", "analyst")
    base = build_collector(SCOPE, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("scan-v")
    verifier = build_verifier(SCOPE, SourceMode.LIVE, None, room=room)

    async def run():
        async with verifier:
            return await verifier.verify(base)

    with pytest.raises(HaltedError):
        anyio.run(run)


def test_unrecorded_hosts_are_reported(tmp_path):
    (tmp_path / "recording.json").write_text(json.dumps({"collected_at": RECORDED_AT.isoformat()}), encoding="utf-8")
    new, verifier = verify(folder=tmp_path)
    assert new == [] and len(verifier.stats.skipped) == 2 + 2 * 5


# --- integration -------------------------------------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_passive_and_verify_scan_lands_in_graph(test_stack):
    from app.layer1_osint.worker import run_passive_scan
    from app.schemas import ScanMode

    graph, store, manifest_id = test_stack
    scope = Scope(store.get_manifest(manifest_id).manifest)
    first, stats = run_passive_scan(scope, graph, store, scan_id="scan-verify", source_mode=SourceMode.REPLAY,
                                    folder=RECORDING, verify=True, room=ControlRoom())
    second, _ = run_passive_scan(scope, graph, store, scan_id="scan-verify", source_mode=SourceMode.REPLAY,
                                 folder=RECORDING, verify=True, room=ControlRoom())
    assert second.new_observations == 0 and first.graph == second.graph
    assert stats.verification.hosts_selected == 5
    with store._connect() as conn:
        mode = conn.execute("SELECT mode FROM scans WHERE scan_id = %s", ("scan-verify",)).fetchone()[0]
    assert mode == ScanMode.PASSIVE_AND_VERIFY.value

    login = graph.node(NodeLabel.SUBDOMAIN, f"netbanking.{ROOT}")
    assert login["page_title"] == "FinBank NetBanking | Login" and login["is_login_portal"] is True
    assert json.loads(login["security_headers"])["strict-transport-security"] == "max-age=31536000"
    jquery = graph.node(NodeLabel.TECHNOLOGY, "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*")
    assert jquery["product"] == "jquery" and jquery["version"] == "1.12.4"
    # The CT replay ran first in the same scan; its certificate facts and the handshake facts coexist.
    with graph._driver.session() as session:
        row = session.run(
            "MATCH (:Subdomain {key: $h})-[r:PROTECTED_BY]->(c:TLSCertificate) "
            "WHERE r.protection_type = 'tls' RETURN r.attributes AS a, c.pqc_status AS p, c.issuer_tier AS t",
            h=f"netbanking.{ROOT}").single()
    attributes = json.loads(row["a"])
    assert attributes["pqc_status"] == "hybrid_pqc" and attributes["basis"] == "tls_handshake"
    assert (row["p"], row["t"]) == ("classical_only", "OV")


@pytest.mark.integration
@integration
def test_api_passive_and_verify_mode(test_stack):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1 import scans
    from app.config import get_settings

    graph, store, manifest_id = test_stack
    app = FastAPI()
    app.include_router(scans.router, prefix="/api/v1")
    app.state.settings = get_settings().model_copy(update={"passive_replay_dir": RECORDING})
    app.state.graph, app.state.store = graph, store
    response = TestClient(app).post("/api/v1/scans/trigger",
                                    json={"manifest_id": manifest_id, "mode": "passive_and_verify"})
    assert response.status_code == 200, response.text
    assert response.json()["mode"] == "passive_and_verify" and response.json()["observation_count"] == 149
    assert graph.node(NodeLabel.SUBDOMAIN, f"netbanking.{ROOT}")["is_login_portal"] is True
