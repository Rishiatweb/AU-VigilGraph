from pathlib import Path

import pytest
from pydantic import ValidationError

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer3_ai.investigation import Investigation, ToolCall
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
