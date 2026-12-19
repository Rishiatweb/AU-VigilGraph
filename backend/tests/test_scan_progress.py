"""Seed scans: live progress by phase, the dry-run plan, and closing connections on any outcome."""

from __future__ import annotations



import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import scans as scans_api
from app.api.v1 import scope as scope_api
from app.config import get_settings
from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer1_osint.progress import ProgressRegistry, ScanProgress
from tests.test_passive_ct_dns import RECORDING, SCOPE

PLAN = {"seeds": ["finbank-demo.internal"], "organisation": "FinBank Demo", "authorised_by": "Asha", "attest": False}


def phases(snapshot):
    return {p["phase"]: p for p in snapshot["phases"]}


def test_progress_counts_phases_and_adds_totals_across_seeds():
    progress = ScanProgress.for_scan("s", verify=False)
    assert phases(progress.snapshot())["active_checks"]["status"] == "skipped"
    progress.begin("certificates", total=3, detail="a.example")
    progress.step("certificates")
    progress.begin("certificates", total=2, detail="b.example")  # a second seed
    progress.step("certificates", detail="cert 9")
    snap = progress.snapshot()
    certs = phases(snap)["certificates"]
    assert (certs["status"], certs["done"], certs["total"], certs["detail"]) == ("running", 2, 5, "cert 9")
    assert snap["current"] == "certificates"
    progress.end("certificates")
    assert phases(progress.snapshot())["certificates"]["status"] == "done" and progress.snapshot()["current"] is None


def test_registry_keeps_recent_scans():
    registry = ProgressRegistry(keep=2)
    for scan in ("a", "b", "c"):
        registry.start(scan, verify=True)
    assert registry.get("a") is None and registry.get("c") is not None


def test_collector_reports_every_passive_phase():
    from app.layer1_osint.passive_ct_dns import build_collector

    collector = build_collector(SCOPE, mode=__import__("app.layer1_osint.base", fromlist=["SourceMode"]).SourceMode.REPLAY,
                                folder=RECORDING, room=ControlRoom())
    progress = ScanProgress.for_scan("s", verify=False)
    collector.progress = progress
    batch = collector.collect("s")
    collector.close()
    snap = phases(progress.snapshot())
    assert snap["certificate_search"]["status"] == "done" and snap["certificate_search"]["done"] == 1
    assert snap["certificates"]["done"] == snap["certificates"]["total"] == collector.stats.certificates + len(
        collector.stats.skipped and [s for s in collector.stats.skipped if s.startswith("cert ")])
    names = {o.key for o in batch.observations if str(o.label) == "Subdomain"}
    assert snap["dns"]["status"] == "done" and snap["dns"]["total"] == snap["dns"]["done"] >= len(names)


def test_halted_scan_closes_its_public_source_connections(monkeypatch):
    from app.layer1_osint import worker

    closed = []

    class Collector:
        progress = None

        def collect(self, scan_id):
            raise HaltedError("stop")

        def close(self):
            closed.append("collector")

    monkeypatch.setattr(worker, "build_collector", lambda *a, **k: Collector())

    class Store:
        def scan_status(self, scan_id):
            return "halted"

    with pytest.raises(HaltedError):
        worker.run_passive_scan(SCOPE, None, Store(), scan_id="s", room=ControlRoom())
    assert closed == ["collector"]


# --- dry run ------------------------------------------------------------------------------------


def plan_client():
    app = FastAPI()
    app.include_router(scope_api.router, prefix="/api/v1")
    app.state.settings = get_settings().model_copy(update={"passive_replay_dir": None})
    return TestClient(app)


def test_dry_run_lists_hosts_for_the_recording_and_sends_nothing(monkeypatch):
    import socket

    connect, sendto = socket.socket.connect, socket.socket.sendto
    local = ("127.0.0.1", "::1", "localhost")

    # Any non-loopback connection (HTTP) or datagram (DNS) fails the test; the test client's own
    # event loop uses a loopback socket pair, which stays allowed.
    def guarded_connect(sock, address):
        assert address[0] in local, f"the dry run tried to connect to {address}"
        return connect(sock, address)

    def guarded_sendto(sock, data, *args):
        address = args[-1]
        assert address[0] in local, f"the dry run tried to send to {address}"
        return sendto(sock, data, *args)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "sendto", guarded_sendto)
    body = plan_client().post("/api/v1/scope/seed/plan", json=PLAN | {"source": "recorded", "verify": True}).json()
    assert body["active_hosts_known"] is True and "netbanking.finbank-demo.internal" in body["active_hosts"]
    assert all(h == "finbank-demo.internal" or h.endswith(".finbank-demo.internal") for h in body["active_hosts"])
    assert body["max_requests_per_host"] == 24 and body["rate_limit_per_host_per_minute"] == 30
    # Exactly the hosts a scan contacts (a recorded scan with active checks reaches these 5): names that
    # passive DNS saw failing are left out, with the reason.
    assert len(body["active_hosts"]) == 5
    left_out = [n for n in body["notes"] if n.startswith("Left out:")]
    assert left_out and not any(n.split(": ")[1] in body["active_hosts"] for n in left_out)
    assert any(n.startswith("Left out:") and "does not resolve" in n for n in body["notes"])
    assert 0 < body["max_active_requests"] <= len(body["active_hosts"]) * 24
    assert any("nothing is sent" in n for n in body["notes"])


def test_dry_run_for_live_sources_gives_upper_bounds_and_passive_only_has_no_active_steps():
    client = plan_client()
    live = client.post("/api/v1/scope/seed/plan", json=PLAN | {"seeds": ["bank.example"], "source": "live",
                                                               "verify": True}).json()
    assert live["active_hosts"] is None and live["active_hosts_known"] is False and live["max_active_requests"] == 870
    assert any("upper bounds" in n for n in live["notes"])
    passive = client.post("/api/v1/scope/seed/plan", json=PLAN | {"seeds": ["bank.example"], "source": "live",
                                                                  "verify": False}).json()
    assert passive["active"] == [] and passive["max_active_requests"] is None
    assert any("no request goes to the domain's hosts" in n for n in passive["notes"])
    # Same validation as a real request; no attestation needed to preview.
    assert client.post("/api/v1/scope/seed/plan", json=PLAN | {"seeds": ["192.0.2.1"]}).status_code == 422


def test_dry_run_says_when_the_recording_does_not_cover_the_seeds():
    body = plan_client().post("/api/v1/scope/seed/plan", json=PLAN | {"seeds": ["other.example"], "source": "recorded",
                                                                      "verify": True}).json()
    assert body["active_hosts_known"] is False and any("does not cover" in n for n in body["notes"])


# --- progress endpoint --------------------------------------------------------------------------


def test_seed_scan_progress_is_served_while_it_runs(tmp_path, monkeypatch):
    from app.layer0_governance.manifest import generate_keypair
    from tests.test_seed_scan import BODY, FakeStore

    private, public = generate_keypair()
    key = tmp_path / "op.key"
    key.write_text(private, encoding="utf-8")
    seen = {}

    def fake_scan(scope, graph, store, **kw):
        kw["progress"].begin("certificate_search", total=1)
        kw["progress"].step("certificate_search", detail="querying crt.sh for finbank-demo.internal", count=0)
        seen["snapshot"] = client.get(f"/api/v1/scans/{kw['scan_id']}/progress").json()

    monkeypatch.setattr(scope_api, "run_passive_scan", fake_scan)
    app = FastAPI()
    app.include_router(scope_api.router, prefix="/api/v1")
    app.include_router(scans_api.router, prefix="/api/v1")
    app.state.store, app.state.graph, app.state.room = FakeStore(), None, ControlRoom()
    app.state.settings = get_settings().model_copy(update={"operator_signing_key_file": key,
                                                            "manifest_trusted_keys": public})
    app.state.run_background = lambda job: job()
    client = TestClient(app)
    scan_id = client.post("/api/v1/scope/seed", json=BODY).json()["scan_id"]
    snap = seen["snapshot"]
    assert snap["scan_id"] == scan_id and snap["current"] == "certificate_search"
    assert phases(snap)["certificate_search"]["detail"] == "querying crt.sh for finbank-demo.internal"
    assert phases(snap)["active_checks"]["status"] == "skipped"
    assert client.get("/api/v1/scans/unknown/progress").status_code == 404




def test_a_halted_scan_shows_its_running_phase_as_stopped_and_later_phases_pending():
    progress = ScanProgress.for_scan("s", verify=True)
    progress.begin("certificate_search", total=1)
    progress.step("certificate_search")
    progress.end("certificate_search")
    progress.begin("certificates", total=100)
    progress.finish("halted")
    snap = progress.snapshot()
    states = {p["phase"]: p["status"] for p in snap["phases"]}
    assert snap["outcome"] == "halted" and snap["current"] is None
    assert states["certificate_search"] == "done" and states["certificates"] == "stopped"
    assert states["dns"] == states["active_checks"] == "pending"


def test_progress_says_stopping_while_a_halt_waits_for_the_request_in_flight(tmp_path, monkeypatch):
    from app.layer0_governance.manifest import generate_keypair
    from tests.test_seed_scan import BODY, FakeStore

    private, public = generate_keypair()
    key = tmp_path / "op.key"
    key.write_text(private, encoding="utf-8")
    room = ControlRoom()
    seen = {}

    def fake_scan(scope, graph, store, **kw):
        kw["progress"].begin("certificates", total=10)
        room.halt("stop", requested_by="test")  # the halt arrives while a crt.sh request is in flight
        seen["during"] = client.get(f"/api/v1/scans/{kw['scan_id']}/progress").json()
        raise HaltedError("Control Room halt active: stop")  # the scan's next check

    monkeypatch.setattr(scope_api, "run_passive_scan", fake_scan)
    app = FastAPI()
    app.include_router(scope_api.router, prefix="/api/v1")
    app.include_router(scans_api.router, prefix="/api/v1")
    app.state.store, app.state.graph, app.state.room = FakeStore(), None, room
    app.state.settings = get_settings().model_copy(update={"operator_signing_key_file": key,
                                                            "manifest_trusted_keys": public})
    app.state.run_background = lambda job: job()
    client = TestClient(app)
    scan_id = client.post("/api/v1/scope/seed", json=BODY).json()["scan_id"]
    assert seen["during"]["stopping"] is True and seen["during"]["outcome"] is None
    after = client.get(f"/api/v1/scans/{scan_id}/progress").json()
    assert after["stopping"] is False and after["outcome"] == "halted"
    assert phases(after)["certificates"]["status"] == "stopped"
