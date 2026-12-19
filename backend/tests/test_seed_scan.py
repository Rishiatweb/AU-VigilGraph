"""Seed-domain scans: authorise seeds, sign a short-lived scope, audit it, scan passively."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import scope as scope_api
from app.config import get_settings
from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.manifest import generate_keypair, verify_manifest
from app.layer1_osint.base import SourceMode

BODY = {"seeds": ["finbank-demo.internal"], "organisation": "FinBank Demo", "authorised_by": "Asha Analyst",
        "authorisation_reference": "TICKET-42", "attest": True, "source": "recorded", "verify": False}


class FakeStore:
    def __init__(self):
        self.manifests, self.events, self.scans = [], [], {}

    def save_manifest(self, signed, sha):
        self.manifests.append(signed)

    def audit(self, actor, action, target=None, detail=None):
        self.events.append((actor, action, target, detail or {}))

    def upsert_scan(self, scan, *, batch=None):
        self.scans[scan.scan_id] = scan

    def last_control_state(self):
        return None


@pytest.fixture
def keys(tmp_path):
    private, public = generate_keypair()
    key = tmp_path / "operator.key"
    key.write_text(private + "\n", encoding="utf-8")
    return key, public


def client(store, settings, room=None, jobs=None):
    app = FastAPI()
    app.include_router(scope_api.router, prefix="/api/v1")
    app.state.store, app.state.settings, app.state.graph = store, settings, None
    app.state.room = room or ControlRoom()
    app.state.run_background = (jobs.append if jobs is not None else (lambda job: None))
    return TestClient(app)


def configured(keys, trusted=True):
    key, public = keys
    return get_settings().model_copy(update={"operator_signing_key_file": key,
                                             "manifest_trusted_keys": public if trusted else "someone-else"})


def test_seed_scope_is_signed_audited_and_the_scan_registered(keys):
    store, jobs = FakeStore(), []
    response = client(store, configured(keys), jobs=jobs).post("/api/v1/scope/seed", json=BODY)
    assert response.status_code == 202, response.text
    body = response.json()
    (signed,) = store.manifests
    manifest = verify_manifest(signed, [keys[1]])
    assert manifest.root_domains == ["finbank-demo.internal"] and manifest.verification_domains == []
    assert manifest.authorised_by == "Asha Analyst" and manifest.authorisation_reference == "TICKET-42"
    assert (manifest.expires_at - manifest.issued_at).total_seconds() == 24 * 3600
    actor, action, target, detail = store.events[0]
    assert (actor, action, target) == ("Asha Analyst", "scope.seed_authorised", manifest.manifest_id)
    assert "confirmed that FinBank Demo authorised assessment of finbank-demo.internal" in detail["attestation"]
    assert store.scans[body["scan_id"]].status == "running" and store.scans[body["scan_id"]].mode == "passive"
    assert len(jobs) == 1 and body["seeds"] == ["finbank-demo.internal"]


@pytest.mark.parametrize(("change", "code", "text"), [
    ({"attest": False}, 422, "authorised"),
    ({"seeds": ["192.0.2.10"]}, 422, "ip address"),
    ({"seeds": ["*.bank.example"]}, 422, "wildcard"),
    ({"seeds": ["localhost"]}, 422, "invalid hostname"),
    ({"seeds": [f"d{i}.example" for i in range(11)]}, 422, ""),
    ({"authorised_by": ""}, 422, ""),
])
def test_bad_requests_are_refused_before_anything_is_signed(keys, change, code, text):
    store = FakeStore()
    response = client(store, configured(keys)).post("/api/v1/scope/seed", json=BODY | change)
    assert response.status_code == code
    assert text in str(response.json()).lower()
    assert store.manifests == [] and store.scans == {}


def test_public_suffix_seed_is_refused_before_signing_or_starting_scan(keys):
    store, jobs = FakeStore(), []
    response = client(store, configured(keys), jobs=jobs).post(
        "/api/v1/scope/seed", json=BODY | {"seeds": ["co.uk"], "verify": True})

    assert response.status_code == 422
    assert "public suffix" in response.json()["detail"].lower()
    assert store.manifests == [] and store.events == [] and store.scans == {} and jobs == []


def test_registrable_domain_seed_can_be_signed_for_active_checks(keys):
    store, jobs = FakeStore(), []
    response = client(store, configured(keys), jobs=jobs).post(
        "/api/v1/scope/seed", json=BODY | {"seeds": ["example.co.uk"], "verify": True})

    assert response.status_code == 202, response.text
    (signed,) = store.manifests
    manifest = verify_manifest(signed, [keys[1]])
    assert manifest.root_domains == ["example.co.uk"]
    assert manifest.verification_domains == ["example.co.uk"]
    assert len(jobs) == 1


def test_no_key_untrusted_key_or_halt_refuse_the_scan(keys):
    store = FakeStore()
    off = get_settings().model_copy(update={"operator_signing_key_file": None})
    assert client(store, off).post("/api/v1/scope/seed", json=BODY).status_code == 503
    untrusted = client(store, configured(keys, trusted=False)).post("/api/v1/scope/seed", json=BODY)
    assert untrusted.status_code == 503 and "not usable" in untrusted.json()["detail"]
    room = ControlRoom()
    room.halt("Demo stop", "operator")
    halted = client(store, configured(keys), room=room).post("/api/v1/scope/seed", json=BODY)
    assert halted.status_code == 409 and "Demo stop" in halted.json()["detail"]
    assert store.manifests == [] and store.scans == {}


def test_recorded_source_replays_the_demo_recording_and_failures_are_recorded(keys, monkeypatch):
    store, jobs, calls = FakeStore(), [], []

    def fake_scan(scope, graph, st, **kw):
        calls.append(kw)
        raise RuntimeError("crt.sh https://crt.sh/?q=finbank&token=SECRET unavailable")

    monkeypatch.setattr(scope_api, "run_passive_scan", fake_scan)
    settings = configured(keys).model_copy(update={"passive_replay_dir": None})
    scan_id = client(store, settings, jobs=jobs).post("/api/v1/scope/seed", json=BODY | {"verify": True}).json()["scan_id"]
    jobs[0]()
    (kw,) = calls
    assert kw["source_mode"] is SourceMode.REPLAY and kw["verify"] is True and kw["scan_id"] == scan_id
    assert Path(kw["folder"]).parts[-2:] == ("recordings", "passive-finbank-demo")
    failed = store.scans[scan_id]
    assert failed.status == "failed" and "unavailable" in failed.error and "SECRET" not in failed.error
    assert store.events[-1][1] == "scan.failed"

    live = client(FakeStore(), settings, jobs=(live_jobs := [])).post("/api/v1/scope/seed", json=BODY | {"source": "live"})
    assert live.status_code == 202
    calls.clear()
    live_jobs[0]()
    assert calls[0]["source_mode"] is SourceMode.LIVE and calls[0]["folder"] is None


integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_recorded_seed_scan_completes_and_appears_in_the_scan_list(test_stack, keys):
    graph, store, _ = test_stack
    room = ControlRoom()
    room.attach(store, sync_every=0)
    app = FastAPI()
    app.include_router(scope_api.router, prefix="/api/v1")
    app.state.store, app.state.graph, app.state.room = store, graph, room
    app.state.settings = configured(keys).model_copy(update={"passive_replay_dir": None})
    app.state.run_background = lambda job: job()  # run the scan inside the request for the test
    response = TestClient(app).post("/api/v1/scope/seed", json=BODY)
    assert response.status_code == 202, response.text
    scan_id = response.json()["scan_id"]
    (row,) = [s for s in store.list_scans() if s.scan_id == scan_id]
    assert row.status == "completed" and row.observation_count > 0 and row.organisation == "FinBank Demo"
    with store._connect() as conn:
        actor, detail = conn.execute("SELECT actor, detail FROM audit_log WHERE action = 'scope.seed_authorised'").fetchone()
    assert actor == "Asha Analyst" and detail["seeds"] == ["finbank-demo.internal"]


def test_blank_path_settings_mean_unset():
    """`PASSIVE_REPLAY_DIR=` in .env must not become Path(".") and silently select replay mode."""
    from app.config import Settings

    cfg = Settings(_env_file=None, passive_replay_dir="", operator_signing_key_file="  ", openssl_bin="")
    assert cfg.passive_replay_dir is None and cfg.operator_signing_key_file is None and cfg.openssl_bin is None
