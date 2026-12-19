from pathlib import Path
import asyncio

import pytest
from pydantic import ValidationError

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer3_ai.investigation import Investigation, ToolCall
from app.layer3_ai.investigation_reports import baseline_reports
from app.layer3_ai.investigation_agent import run_agent
from app.layer3_ai.investigation_artifacts import export_run
from app.schemas import ObservationBatch


@pytest.fixture
def session():
    batch = ObservationBatch.model_validate_json(
        (Path(__file__).resolve().parents[2] / "demo_twin/snapshot_t1_baseline.json").read_bytes())

    class Store:
        def scan_status(self, scan_id):
            return "completed"

        def scan_batch(self, scan_id):
            return batch

    return Investigation(Store(), ControlRoom(), batch.scan_id, lambda scan: scan == batch.scan_id)


def test_tools_preserve_scan_identity_and_evidence(session):
    inventory = session.call(ToolCall(tool="inventory", limit=1))
    assert len(inventory["items"]) == 1 and inventory["total"] > 1
    edges = session.call(ToolCall(tool="relationships"))
    evidence_id = edges["items"][0]["evidence_ids"][0]
    evidence = session.call(ToolCall(tool="evidence", evidence_id=evidence_id))
    assert evidence["scan_id"] == inventory["scan_id"]
    assert evidence["items"][0]["raw_evidence"]["content_hash"] == evidence_id
    assert session.call(ToolCall(tool="simulation"))["items"][0]["kind"] == "simulated"


def test_unknown_tools_and_cross_scan_references_are_refused(session):
    with pytest.raises(ValidationError):
        ToolCall(tool="shell", command="collect")
    with pytest.raises(ValueError, match="selected scan"):
        session.call(ToolCall(tool="evidence", evidence_id="other-scan-evidence"))
    session.authorize = lambda scan: False
    with pytest.raises(PermissionError):
        session.call(ToolCall(tool="inventory"))


def test_halt_and_budgets(session):
    session.max_calls = 1
    session.call(ToolCall(tool="inventory"))
    with pytest.raises(RuntimeError, match="budget"):
        session.call(ToolCall(tool="inventory"))
    session.room.halt("stop investigation", "test")
    with pytest.raises(HaltedError):
        session.call(ToolCall(tool="inventory"))


def test_report_does_not_present_dependencies_as_incident_spread(session):
    report = baseline_reports(session)
    assert report["execution"] == "deterministic_baseline"
    assert report["correlation"]["relationships"]
    assert report["causal_assessment"]["event_time"] is None
    assert report["causal_assessment"]["status"] == "simulation_only"
    comparison = report["causal_assessment"]["controlled_comparisons"][0]
    assert comparison["assumptions"] and comparison["evidence_ids"]
    assert {row["scenario"] for row in comparison["outcomes"]} == {"baseline", "outage", "fallback"}
    assert report["transcript"]


def test_drift_requires_separately_authorized_baseline(session):
    with pytest.raises(PermissionError, match="baseline"):
        session.call(ToolCall(tool="drift"))
    session.baseline_scan_id = "other-scan"
    with pytest.raises(PermissionError, match="baseline"):
        session.call(ToolCall(tool="drift"))


def test_agent_loop_terminates_and_rejects_uninspected_citations(session):
    async def fabricated(_):
        return {"action": "finish", "cited_evidence_ids": ["invented"]}

    with pytest.raises(ValueError, match="not inspected"):
        asyncio.run(run_agent(session, fabricated))

    async def repeating(_):
        return {"action": "call", "call": {"tool": "inventory", "limit": 1}}

    with pytest.raises(RuntimeError, match="step budget"):
        asyncio.run(run_agent(session, repeating, max_steps=2))


def test_halt_cancels_pending_agent_call(session):
    async def scenario():
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def waiting(_):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        task = asyncio.create_task(run_agent(session, waiting))
        await started.wait()
        session.room.halt("stop pending model", "test")
        with pytest.raises(HaltedError):
            await asyncio.wait_for(task, timeout=1)
        assert cancelled.is_set()

    asyncio.run(scenario())


def test_export_preserves_runs_and_distinguishes_baseline_from_agent(session, tmp_path):
    import json

    folder = tmp_path / "run"
    export_run(folder, session, reports=baseline_reports(session))
    meta = json.loads((folder / "run.json").read_text())
    assert meta["status"] == "completed" and meta["agent_completed"] is False
    assert json.loads((folder / "transcript.json").read_text())
    with pytest.raises(FileExistsError):
        export_run(folder, session)
