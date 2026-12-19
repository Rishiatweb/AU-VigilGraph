"""Live progress of a running scan: which phase it is in, how far through, and the current item.

Collectors report through a ``Progress`` (``begin``, ``step``, ``end``); a scan without one gets
``NO_PROGRESS``, which ignores every call. The API keeps one ``ScanProgress`` per scan in a
``ProgressRegistry`` and serves its snapshot, so the New scan screen can say "certificates:
40 of 100" instead of only counting seconds. Progress lives in the API process; it is a view of
work in flight, never evidence, and it is not stored.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal, Protocol

from app.schemas import utcnow

#: Phases in the order a seed scan runs them, with the label the screen shows.
PHASES: dict[str, str] = {
    "certificate_search": "Searching certificate-transparency logs",
    "certificates": "Downloading certificates",
    "dns": "Resolving discovered names",
    "enrichment": "Registry, routing and hosting lookups",
    "active_checks": "Active checks on authorised hosts",
    "storing": "Storing evidence and building the graph",
}
Status = Literal["pending", "running", "done", "skipped", "stopped"]
Outcome = Literal["completed", "halted", "failed"]


class Progress(Protocol):
    def begin(self, phase: str, total: int | None = None, detail: str | None = None) -> None: ...
    def step(self, phase: str, detail: str | None = None, count: int = 1) -> None: ...
    def end(self, phase: str) -> None: ...


class _NoProgress:
    def begin(self, phase: str, total: int | None = None, detail: str | None = None) -> None:
        pass

    def step(self, phase: str, detail: str | None = None, count: int = 1) -> None:
        pass

    def end(self, phase: str) -> None:
        pass


NO_PROGRESS: Progress = _NoProgress()


@dataclass
class PhaseState:
    phase: str
    label: str
    status: Status = "pending"
    done: int = 0
    total: int | None = None
    detail: str | None = None


@dataclass
class ScanProgress:
    scan_id: str
    phases: dict[str, PhaseState]
    started_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    outcome: Outcome | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def for_scan(cls, scan_id: str, *, verify: bool) -> ScanProgress:
        phases = {name: PhaseState(name, label) for name, label in PHASES.items()}
        if not verify:
            phases["active_checks"].status = "skipped"
        return cls(scan_id, phases)

    def begin(self, phase: str, total: int | None = None, detail: str | None = None) -> None:
        with self._lock:
            state = self.phases.setdefault(phase, PhaseState(phase, PHASES.get(phase, phase)))
            if state.status != "running":
                state.status, state.done = "running", 0
                state.total = total
            elif total is not None:  # a second seed adds to the same phase
                state.total = (state.total or 0) + total
            state.detail = detail
            self.updated_at = utcnow()

    def step(self, phase: str, detail: str | None = None, count: int = 1) -> None:
        with self._lock:
            state = self.phases.setdefault(phase, PhaseState(phase, PHASES.get(phase, phase), status="running"))
            state.done += count
            if detail is not None:
                state.detail = detail
            self.updated_at = utcnow()

    def end(self, phase: str) -> None:
        with self._lock:
            state = self.phases.get(phase)
            if state is not None and state.status == "running":
                state.status, state.detail = "done", None
            self.updated_at = utcnow()

    def finish(self, outcome: Outcome) -> None:
        """The scan is over. On a halt or failure the phase that was running is marked stopped and the
        phases after it stay pending, so the screen never shows work that is no longer happening."""
        with self._lock:
            self.outcome = outcome
            for state in self.phases.values():
                if state.status == "running":
                    state.status = "done" if outcome == "completed" else "stopped"
            self.updated_at = utcnow()

    def snapshot(self) -> dict:
        with self._lock:
            running = next((p.phase for p in self.phases.values() if p.status == "running"), None)
            return {"scan_id": self.scan_id, "current": running, "outcome": self.outcome,
                    "started_at": self.started_at,
                    "updated_at": self.updated_at,
                    "phases": [{"phase": p.phase, "label": p.label, "status": p.status, "done": p.done,
                                "total": p.total, "detail": p.detail} for p in self.phases.values()]}


class ProgressRegistry:
    """Progress of the scans this API process runs. Keeps the most recent ``keep`` scans."""

    def __init__(self, keep: int = 50) -> None:
        self._lock = threading.Lock()
        self._scans: dict[str, ScanProgress] = {}
        self._keep = keep

    def start(self, scan_id: str, *, verify: bool) -> ScanProgress:
        progress = ScanProgress.for_scan(scan_id, verify=verify)
        with self._lock:
            self._scans[scan_id] = progress
            while len(self._scans) > self._keep:
                self._scans.pop(next(iter(self._scans)))
        return progress

    def get(self, scan_id: str) -> ScanProgress | None:
        with self._lock:
            return self._scans.get(scan_id)
