"""Bounded, read-only investigation tools. Collected text is data, never a tool instruction."""

import json
import time
from dataclasses import asdict
from typing import Literal, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.api.v1.findings import completed_batch
from app.layer2_graph.graph_view import GraphView
from app.layer3_risk.dependency_simulation import simulate
from app.layer3_risk.drift_engine import diff_batches
from app.layer3_risk.review_findings import is_demo, review_findings
from app.layer3_ai.lead_review import Notice
from app.layer3_ai.threat_review import build_threat_activity


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    tool: Literal["inventory", "relationships", "findings", "evidence", "simulation", "drift",
                  "threat_activity"]
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=25, ge=1, le=100)
    evidence_id: str | None = Field(default=None, max_length=128)


class Investigation:
    """Caller supplies a trusted scan-access decision, never an agent-provided allowlist.

    Each request reloads the completed verified snapshot and rechecks access/halt.
    No tool can collect data, run shell commands, change state, or select a URL.
    """

    def __init__(self, store, room, scan_id, authorize, *, baseline_scan_id=None,
                 max_calls=30, seconds=120, max_bytes=65536, threat_notices: Sequence[Notice] = ()):
        if min(max_calls, seconds, max_bytes) <= 0:
            raise ValueError("Investigation budgets must be positive")
        self.store, self.room, self.scan_id, self.authorize = store, room, scan_id, authorize
        self.max_calls, self.max_bytes = max_calls, max_bytes
        self.deadline = time.monotonic() + seconds
        self.calls = 0
        self.transcript = []
        self.scan_metadata = {}
        self.baseline_scan_id = baseline_scan_id
        self.threat_notices = tuple(Notice.model_validate(notice.model_dump()) for notice in threat_notices)

    def call(self, request: ToolCall) -> dict:
        request = ToolCall.model_validate(request.model_dump())
        self.room.check()
        if self.calls >= self.max_calls or time.monotonic() >= self.deadline:
            raise RuntimeError("Investigation budget exhausted")
        self.calls += 1
        if not self.authorize(self.scan_id):
            raise PermissionError("Scan access denied")
        batch = completed_batch(self.store, self.scan_id)
        self.scan_metadata[self.scan_id] = {
            "scan_id": batch.scan_id, "snapshot_id": batch.snapshot_id,
            "organisation": batch.organisation, "taken_at": batch.taken_at.isoformat(),
        }
        view = GraphView.from_batch(batch)
        if request.tool == "inventory":
            rows = [asdict(node) for node in view.nodes.values()]
        elif request.tool == "relationships":
            rows = [asdict(edge) for edge in view.edges]
        elif request.tool == "evidence":
            if not request.evidence_id:
                raise ValueError("An evidence ID is required")
            rows = [obs.model_dump(mode="json") for obs in batch.observations
                    if obs.evidence_id == request.evidence_id]
            if not rows and is_demo(batch):
                rows = [notice.model_dump(mode="json") for notice in self.threat_notices
                        if notice.evidence_id == request.evidence_id]
            if not rows:
                raise ValueError("Evidence is not in the selected scan")
        elif request.tool == "findings":
            if not is_demo(batch):
                raise ValueError("Only synthetic finding assessment is currently supported")
            rows = [finding.model_dump(mode="json") for finding in review_findings(batch, view)]
        elif request.tool == "threat_activity":
            if not is_demo(batch):
                raise ValueError("Only synthetic threat-source review is currently supported")
            findings = review_findings(batch, view)
            activity = build_threat_activity(batch, findings, self.threat_notices)
            rows = [activity.model_dump(mode="json")]
        elif request.tool == "drift":
            if not self.baseline_scan_id or not self.authorize(self.baseline_scan_id):
                raise PermissionError("An authorized baseline scan is required")
            before = completed_batch(self.store, self.baseline_scan_id)
            self.scan_metadata[self.baseline_scan_id] = {
                "scan_id": before.scan_id, "snapshot_id": before.snapshot_id,
                "organisation": before.organisation, "taken_at": before.taken_at.isoformat(),
            }
            if before.organisation != batch.organisation or before.taken_at >= batch.taken_at:
                raise ValueError("Baseline must precede this scan for the same organisation")
            rows = [change.model_dump(mode="json") for change in diff_batches(before, batch).changes]
        elif request.tool == "simulation":
            if not is_demo(batch):
                raise ValueError("Controlled simulation requires the synthetic twin")
            rows = [simulate(batch).model_dump(mode="json")]
        else:
            raise ValueError("Unsupported investigation tool")
        result = {"version": "investigation/1", "scan_id": self.scan_id,
                  "snapshot_id": batch.snapshot_id, "scan_taken_at": batch.taken_at.isoformat(),
                  "total": len(rows), "offset": request.offset,
                  "items": rows[request.offset:request.offset + request.limit]}
        encoded = json.dumps(result, default=str, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > self.max_bytes:
            raise ValueError("Tool output exceeds budget; request a smaller page")
        self.room.check()
        if time.monotonic() >= self.deadline:
            raise RuntimeError("Investigation deadline exceeded")
        result = json.loads(encoded)
        self.transcript.append({"request": request.model_dump(), "response": result})
        return result
