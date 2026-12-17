"""#18: halt reaches running scans, model calls and scheduled runs; changes are audited and restored."""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import threading
import time
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import control_room as control_room_api
from app.api.v1 import scans as scans_api
from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer1_osint.scheduler import ScanScheduler
from app.layer1_osint.worker import load_batch
from app.schemas import ControlRoomState, ObservationBatch, ScanRecord, ScanStatus

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
T1 = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())


class FakeStore:
    def __init__(self, room: ControlRoom | None = None, halt_on_put: bool = False,
                 last: ControlRoomState | None = None) -> None:
        self.room, self.halt_on_put, self.last = room, halt_on_put, last
        self.scans: dict[str, ScanRecord] = {}
        self.events: list[tuple] = []

    def upsert_scan(self, scan, *, batch=None):
        self.scans[scan.scan_id] = scan

    def scan_status(self, scan_id):
        scan = self.scans.get(scan_id)
        return scan.status if scan else None

    def put_observations(self, observations):
        if self.halt_on_put:
            self.room.halt("Operator stop", "operator")
        return 0, 0

    def audit(self, actor, action, target=None, detail=None):
        self.events.append((actor, action, target, detail or {}))

    def last_control_state(self):
        return self.last


class FakeGraph:
    def __init__(self) -> None:
        self.ingested = 0

    def ingest(self, batch):
        self.ingested += 1

    def counts(self):
        return {}


# --- the Control Room ---------------------------------------------------------------------------


def test_halt_names_running_scans_and_blocks_new_ones():
    room = ControlRoom()
    with room.track_scan("scan-a"):
        assert room.active_scans() == ["scan-a"]
        state = room.halt("Operator stop", "operator")
        assert state.halted_scans == ["scan-a"] and state.reason == "Operator stop"
        with pytest.raises(HaltedError), room.track_scan("scan-b"):
            pass
    assert room.active_scans() == []
    resumed = room.resume("operator")
    assert not resumed.halted and resumed.halted_scans == [] and resumed.revoked_inference_calls == 0
    with room.track_scan("scan-b"):
        pass


def test_halt_from_another_thread_revokes_work_in_flight():
    room = ControlRoom()
    started = threading.Event()

    async def call():
        started.set()
        await asyncio.sleep(30)

    async def main():
        timer = threading.Thread(target=lambda: (started.wait(), time.sleep(0.05), room.halt("Stop", "op")))
        timer.start()
        begun = time.monotonic()
        with pytest.raises(HaltedError):
            await room.run_revocable(call(), kind="inference")
        timer.join()
        return time.monotonic() - begun

    assert asyncio.run(main()) < 5
    assert room.state().revoked_inference_calls == 1
    with pytest.raises(HaltedError):  # nothing new starts while halted
        asyncio.run(room.run_revocable(asyncio.sleep(0)))


def test_revoked_scan_work_is_not_counted_as_inference_and_plain_cancel_stays_a_cancel():
    room = ControlRoom()

    async def main():
        task = asyncio.ensure_future(room.run_revocable(asyncio.sleep(30), kind="scan"))
        await asyncio.sleep(0.01)
        room.halt("Stop", "op")
        with pytest.raises(HaltedError):
            await task

    asyncio.run(main())
    assert room.state().revoked_inference_calls == 0

    other = ControlRoom()

    async def cancelled():
        task = asyncio.ensure_future(other.run_revocable(asyncio.sleep(30)))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancelled())
    assert not other.halted


def test_model_call_in_flight_is_cancelled_and_audited():
    from tests.test_honeytoken import settings

    from app.layer3_ai.llm_gateway import Fact, Gateway, Request

    room, events = ControlRoom(), []
    entered = threading.Event()

    async def slow(request):
        entered.set()
        await asyncio.sleep(30)
        return httpx.Response(503)

    gateway = Gateway(settings(), room=room, transport=httpx.MockTransport(slow),
                      audit=lambda *args: events.append(args))
    threading.Thread(target=lambda: (entered.wait(), time.sleep(0.05), room.halt("Operator stop", "op"))).start()
    begun = time.monotonic()
    with pytest.raises(HaltedError):
        asyncio.run(gateway.review(Request(task="report", facts=[Fact(evidence_id="e", signal="vendor_match")])))
    assert time.monotonic() - begun < 5  # the provider was not waited for
    assert [e[1] for e in events] == ["llm.attempt", "llm.halted"]
    assert events[-1][3]["revoked"] is True and events[-1][3]["reason"] == "Operator stop"
    assert room.state().revoked_inference_calls == 1


# --- workers ------------------------------------------------------------------------------------


def test_scan_halted_mid_load_is_recorded_as_halted_not_failed():
    room = ControlRoom()
    store, graph = FakeStore(room, halt_on_put=True), FakeGraph()
    with pytest.raises(HaltedError):
        load_batch(T1, graph, store, manifest_id="m", room=room)
    assert store.scans[T1.scan_id].status is ScanStatus.HALTED and "Operator stop" in store.scans[T1.scan_id].error
    assert graph.ingested == 0
    assert ("worker", "scan.halted", T1.scan_id) == store.events[-1][:3]
    assert room.state().halted_scans == [T1.scan_id]


def test_passive_scan_started_during_a_halt_is_recorded_as_halted():
    from tests.test_passive_ct_dns import RECORDING, SCOPE

    from app.layer1_osint.passive_ct_dns import SourceMode
    from app.layer1_osint.worker import run_passive_scan

    room, store = ControlRoom(), FakeStore()
    room.halt("Operator stop", "operator")
    with pytest.raises(HaltedError):
        run_passive_scan(SCOPE, FakeGraph(), store, scan_id="scan-p", source_mode=SourceMode.REPLAY,
                         folder=RECORDING, room=room)
    assert store.scans["scan-p"].status is ScanStatus.HALTED
    assert [e[1] for e in store.events] == ["scan.halted"]


# --- API and audit ------------------------------------------------------------------------------


def api(room: ControlRoom, store=None, scheduler=None) -> TestClient:
    app = FastAPI()
    app.include_router(control_room_api.router, prefix="/api/v1")
    app.include_router(scans_api.router, prefix="/api/v1")
    app.state.room, app.state.store, app.state.scheduler = room, store, scheduler
    return TestClient(app)


def test_routes_halt_resume_and_audit_every_change():
    room, store = ControlRoom(), FakeStore()
    control_room_api.connect_audit(room, store)
    client = api(room, store)
    assert client.get("/api/v1/control-room").json()["halted"] is False
    halted = client.post("/api/v1/control-room/halt", json={"reason": "Demo stop", "requested_by": "operator"})
    assert halted.status_code == 200 and halted.json()["halted"] is True
    assert client.get("/api/v1/control-room").json()["reason"] == "Demo stop"  # what the banner polls
    resumed = client.post("/api/v1/control-room/resume", json={"requested_by": "operator"})
    assert resumed.json()["halted"] is False
    assert [(e[1], e[2], e[3]["halted"]) for e in store.events] == [
        ("control_room.halt", "operator", True), ("control_room.resume", "operator", False)]
    for bad in ({"reason": "x", "requested_by": "op"}, {"reason": "Stop now", "requested_by": ""}, {}):
        assert client.post("/api/v1/control-room/halt", json=bad).status_code == 422


def test_halt_survives_a_restart():
    before = ControlRoomState(halted=True, reason="Demo stop", requested_by="operator",
                              changed_at=dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    room, store = ControlRoom(), FakeStore(last=before)
    control_room_api.connect_audit(room, store)
    assert room.halted and room.state().reason == "Demo stop"
    assert store.events == []  # restoring is not a new change
    with pytest.raises(HaltedError):
        room.check()
    resumed = ControlRoom()
    control_room_api.connect_audit(resumed, FakeStore(last=before.model_copy(update={"halted": False})))
    assert not resumed.halted


def test_trigger_during_halt_is_409():
    room = ControlRoom()
    room.halt("Demo stop", "operator")

    class Store(FakeStore):
        def get_manifest(self, manifest_id):
            from app.schemas import SignedManifest

            return SignedManifest.model_validate_json((TWIN / "signed_manifest.json").read_bytes())

    from app.config import get_settings

    client = api(room, Store())
    client.app.state.settings, client.app.state.graph = get_settings(), FakeGraph()
    response = client.post("/api/v1/scans/trigger", json={"manifest_id": "m", "mode": "twin",
                                                         "twin_snapshot": "snapshot_t1_baseline.json"})
    assert response.status_code == 409 and "Demo stop" in response.json()["detail"]


# --- scheduler ----------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.t = dt.datetime(2026, 12, 18, 9, tzinfo=dt.timezone.utc)

    def __call__(self):
        return self.t


def scheduler(job, room, events, clock):
    return ScanScheduler(job, dt.timedelta(minutes=10), room=room, audit=lambda *a: events.append(a),
                         mode="twin", now=clock)


def test_scheduler_runs_when_due_and_skips_while_halted():
    room, events, clock, calls = ControlRoom(), [], Clock(), []
    job = lambda: calls.append(1) or ScanRecord(scan_id=f"s{len(calls)}", manifest_id="m", mode="twin",  # noqa: E731
                                                status="completed")
    s = scheduler(job, room, events, clock)
    assert s.tick() == "completed" and s.state().last_scan_id == "s1"
    assert s.tick() is None  # not due yet
    clock.t += dt.timedelta(minutes=10)
    room.halt("Demo stop", "operator")
    assert s.tick() == "skipped_halted" and len(calls) == 1
    assert events[-1][1] == "schedule.skipped" and events[-1][3]["halt_reason"] == "Demo stop"
    room.resume("operator")
    assert s.tick() is None  # a skipped run is not queued to fire on resume
    clock.t += dt.timedelta(minutes=10)
    assert s.tick() == "completed" and len(calls) == 2
    state = s.state()
    assert (state.runs, state.skipped, state.next_run_at) == (2, 1, clock.t + dt.timedelta(minutes=10))


def test_halt_during_a_scheduled_run_is_halted_and_failures_keep_the_schedule():
    room, events, clock = ControlRoom(), [], Clock()

    def halted_job():
        room.halt("Demo stop", "operator")
        room.check()

    s = scheduler(halted_job, room, events, clock)
    assert s.tick() == "halted" and "Demo stop" in s.state().last_error
    assert events[-1][1] == "schedule.halted"

    def broken():
        raise RuntimeError("source down")

    room.resume("operator")
    s = scheduler(broken, room, events, clock)
    assert s.tick() == "failed" and s.state().last_error == "RuntimeError: source down"
    clock.t += dt.timedelta(minutes=10)
    assert s.tick() == "failed" and s.state().runs == 2


def test_schedule_route():
    room = ControlRoom()
    assert api(room).get("/api/v1/scans/schedule").json() == {
        "enabled": False, "interval_minutes": None, "mode": None, "next_run_at": None, "last_run_at": None,
        "last_outcome": None, "last_scan_id": None, "last_error": None, "runs": 0, "skipped": 0}
    s = scheduler(lambda: ScanRecord(scan_id="s", manifest_id="m", mode="twin", status="completed"), room, [],
                  Clock())
    s.tick()
    body = api(room, scheduler=s).get("/api/v1/scans/schedule").json()
    assert body["enabled"] and body["last_outcome"] == "completed" and body["interval_minutes"] == 10


def test_main_app_serves_the_control_room():
    from app.main import app

    paths = {r.path for r in app.routes}
    assert {"/api/v1/control-room", "/api/v1/control-room/halt", "/api/v1/control-room/resume",
            "/api/v1/scans/schedule"} <= paths


# --- against the databases (integration) -------------------------------------------------------


def rescan(source: ObservationBatch, scan_id: str) -> ObservationBatch:
    from app.schemas import Observation

    observations = [Observation.model_validate({**o.model_dump(exclude={"observation_id"}), "scan_id": scan_id})
                    for o in source.observations]
    return source.model_copy(update={"scan_id": scan_id, "snapshot_id": scan_id, "observations": observations})

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_halt_is_persisted_and_scheduled_twin_scan_respects_it(test_stack):
    from types import SimpleNamespace

    from app.config import get_settings

    graph, store, manifest_id = test_stack
    room = ControlRoom()
    control_room_api.connect_audit(room, store)
    settings = get_settings().model_copy(update={"scan_schedule_minutes": 5, "scan_schedule_mode": "twin",
                                                 "scan_schedule_manifest_id": manifest_id})
    state = SimpleNamespace(settings=settings, graph=graph, store=store, room=room)
    s = scans_api.build_scheduler(state)
    assert s.tick() == "completed" and store.scan_status(T1.scan_id) == "completed"

    room.halt("Demo stop", "operator")
    s._state.next_run_at = None  # due again
    assert s.tick() == "skipped_halted"
    restarted = ControlRoom()
    control_room_api.connect_audit(restarted, store)  # a new process reads the audit log
    assert restarted.halted and restarted.state().reason == "Demo stop"

    room.resume("operator")
    assert store.last_control_state().halted is False

    class HaltingStore:
        """The real store, with an operator halt arriving while observations are written."""

        def __getattr__(self, name):
            return getattr(store, name)

        def put_observations(self, observations):
            room.halt("Stop", "operator")
            return store.put_observations(observations)

    halted = rescan(T1, "scan-halted")
    with pytest.raises(HaltedError):
        load_batch(halted, graph, HaltingStore(), manifest_id=manifest_id, room=room)
    assert store.scan_status("scan-halted") == "halted"
