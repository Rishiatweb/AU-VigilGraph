"""#22: the repeatable two-snapshot demo."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from app.config import Settings
from app.layer3_risk.drift_engine import diff_batches
from app.schemas import ControlRoomState, ObservationBatch, content_hash
from scripts.run_demo import DemoRefused, database_endpoints, egress_guard, offline_fallback, preflight

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
EXPECTED = json.loads((TWIN / "demo_expected.json").read_bytes())


def load(name: str) -> ObservationBatch:
    return ObservationBatch.model_validate_json((TWIN / name).read_bytes())


class Store:
    def __init__(self, last=None):
        self.last = last

    def last_control_state(self):
        return self.last


def test_approved_drift_matches_the_snapshot_files():
    """demo_expected.json stays in step with the twin: regenerate it when T1 or T2 changes."""
    import csv

    with (TWIN / "cmdb_inventory.csv").open(encoding="utf-8") as f:
        cmdb = {r["key"] for r in csv.DictReader(f) if r["organisation"] == "FinBank Demo"}
    changes = diff_batches(load("snapshot_t1_baseline.json"), load("snapshot_t2_drift.json"),
                           cmdb=cmdb).model_dump(mode="json")["changes"]
    assert content_hash(changes) == EXPECTED["drift_digest"]
    assert len(EXPECTED["headline"]) == 7 and EXPECTED["headline"][0].startswith("critical: CVE-2099-41001")
    assert (EXPECTED["t1_graph"]["nodes"], EXPECTED["t1_graph"]["edges"]) == (36, 35)


def test_preflight_refuses_a_halt_or_enabled_inference():
    offline = Settings(_env_file=None, llm_enabled=False)
    preflight(offline, Store())
    preflight(offline, Store(ControlRoomState(halted=False)))
    with pytest.raises(DemoRefused, match="Demo stop"):
        preflight(offline, Store(ControlRoomState(halted=True, reason="Demo stop")))
    with pytest.raises(DemoRefused, match="LLM_ENABLED"):
        preflight(Settings(_env_file=None, llm_enabled=True), Store())


def test_gateway_falls_back_offline():
    assert offline_fallback(Settings(_env_file=None, llm_enabled=False))["provider"] == "offline"


def test_egress_guard_refuses_everything_but_the_databases():
    original = socket.socket.connect
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        allowed = ("127.0.0.1", server.getsockname()[1])
        with egress_guard({allowed}) as refused:
            with socket.create_connection(allowed, timeout=2):
                pass  # a database endpoint
            with pytest.raises(ConnectionRefusedError, match="egress guard"):
                socket.create_connection(("127.0.0.1", 9), timeout=2)
        assert refused == ["127.0.0.1:9"]
    assert socket.socket.connect is original  # restored afterwards


def test_database_endpoints_come_from_settings():
    cfg = Settings(_env_file=None, neo4j_uri="bolt://neo4j:7687", database_url="postgresql://u:p@postgres:5432/db")
    assert database_endpoints(cfg) == {("neo4j", 7687), ("postgres", 5432)}


def test_inputs_are_checked_before_anything_is_wiped(tmp_path):
    """[review #98] a missing manifest refuses the demo with both stores untouched."""
    import shutil

    from scripts.run_demo import run_demo

    for name in ("snapshot_t1_baseline.json", "snapshot_t2_drift.json"):
        shutil.copy(TWIN / name, tmp_path / name)  # no signed_manifest.json

    class Untouched:
        wiped = False

        def wipe(self, **_):
            self.wiped = True

        def last_control_state(self):
            return None

    graph, store = Untouched(), Untouched()
    with pytest.raises(DemoRefused, match="nothing was wiped"):
        run_demo(graph, store, Settings(_env_file=None, llm_enabled=False, twin_dir=tmp_path))
    assert not graph.wiped and not store.wiped


# --- against the test databases (integration) --------------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_two_runs_match_each_other_and_the_approved_result(test_stack):
    from tests.conftest import TEST_DATABASE_URL, TEST_NEO4J_URI

    from app.config import get_settings
    from scripts.run_demo import run_demo

    graph, store, _ = test_stack
    allowed = {(urlsplit(u).hostname, urlsplit(u).port) for u in (TEST_NEO4J_URI, TEST_DATABASE_URL)}
    pauses = []
    out = run_demo(graph, store, get_settings(), runs=2, pause=3, sleep=pauses.append, allowed=allowed)
    assert out["problems"] == [] and out["expected"] == "match" and out["egress_refused"] == []
    assert pauses == [3, 3]
    first, second = out["runs"]
    assert first["t1"]["checkpoint"]["advisory"]["advisory"] == "DEMO-UI-001"
    assert first["drift"] == second["drift"] and first["t2"]["graph"] == second["t2"]["graph"]
    assert out["result"] == EXPECTED

    store.audit("control_room", "control_room.halt", "operator",
                ControlRoomState(halted=True, reason="Demo stop", requested_by="operator").model_dump(mode="json"))
    with pytest.raises(DemoRefused):
        run_demo(graph, store, get_settings(), allowed=allowed)


def twin_copy(tmp_path: Path) -> Path:
    import shutil

    shutil.copytree(TWIN, tmp_path / "twin", ignore=shutil.ignore_patterns("recordings"))
    return tmp_path / "twin"


@pytest.mark.integration
@integration
def test_halt_during_the_pause_stops_the_demo_and_survives_the_reset(test_stack, tmp_path):
    """[review #98] a halt issued (by the API) during the T1 pause stops T2 and is not erased;
    --write-expected keeps the approved file when the run reports problems."""
    from tests.conftest import TEST_DATABASE_URL, TEST_NEO4J_URI

    from app.config import get_settings
    from app.layer0_governance.control_room import ControlRoom
    from scripts.run_demo import run_demo

    graph, store, _ = test_stack
    allowed = {(urlsplit(u).hostname, urlsplit(u).port) for u in (TEST_NEO4J_URI, TEST_DATABASE_URL)}
    twin = twin_copy(tmp_path)
    approved = (twin / "demo_expected.json").read_bytes()
    api_room = ControlRoom()
    api_room.attach(store)

    def operator_halts(_seconds):
        api_room.halt("Demo stop", "operator")

    t2 = load("snapshot_t2_drift.json")
    out = run_demo(graph, store, get_settings().model_copy(update={"twin_dir": twin}), runs=2, pause=5,
                   sleep=operator_halts, write_expected=True, allowed=allowed)
    assert out["halted"] and "Demo stop" in out["halted"] and out["runs"] == []
    assert store.scan_status(t2.scan_id) is None  # T2 never loaded
    assert store.last_control_state().halted  # the halt record is still there
    assert out["expected"].startswith("not written") and (twin / "demo_expected.json").read_bytes() == approved
    with pytest.raises(DemoRefused, match="Demo stop"):  # and the next demo refuses to start
        run_demo(graph, store, get_settings().model_copy(update={"twin_dir": twin}), allowed=allowed)
