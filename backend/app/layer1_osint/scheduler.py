"""Scheduled scans (#18).

One job, run every ``interval``: by default the configured scan of the signed manifest. The
Control Room governs it like any other worker:

* while halted, a due run is skipped (and audited), never queued to fire on resume;
* a halt during a run stops it through the same checks as a triggered scan, and the outcome
  is ``halted``, not ``failed``.

``tick`` does one step and is what the tests drive; ``serve`` is the background loop the API
starts, running each scan in a worker thread so the event loop stays responsive.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Literal

from pydantic import AwareDatetime, Field

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.schemas import ScanRecord, utcnow
from app.schemas.common import Contract

Outcome = Literal["completed", "skipped_halted", "skipped_running", "halted", "failed"]


class ScheduleState(Contract):
    enabled: bool
    interval_minutes: float | None = None
    mode: str | None = None
    next_run_at: AwareDatetime | None = None
    last_run_at: AwareDatetime | None = None
    last_outcome: Outcome | None = None
    last_scan_id: str | None = None
    last_error: str | None = None
    runs: int = Field(default=0, description="Runs started, whatever their outcome.")
    skipped: int = Field(default=0, description="Due runs skipped because of a halt or a run still going.")


class ScanScheduler:
    def __init__(self, job: Callable[[], ScanRecord], interval: timedelta, *, room: ControlRoom,
                 audit: Callable[..., object], mode: str, now: Callable[[], datetime] = utcnow) -> None:
        if interval <= timedelta(0):
            raise ValueError("interval must be positive")
        self.job, self.interval, self.room, self.audit, self.now = job, interval, room, audit, now
        self._running = threading.Lock()
        self._state = ScheduleState(enabled=True, interval_minutes=interval.total_seconds() / 60, mode=mode,
                                    next_run_at=now())

    def state(self) -> ScheduleState:
        return self._state.model_copy(deep=True)

    def tick(self) -> Outcome | None:
        """Run the job if it is due. Returns the outcome, or None when nothing was due."""
        now = self.now()
        state = self._state
        if state.next_run_at is not None and now < state.next_run_at:
            return None
        state.next_run_at = now + self.interval
        self.room.refresh()  # a halt issued by another process counts too
        if self.room.halted:
            state.skipped += 1
            self._audit("schedule.skipped", {"reason": "halted", "halt_reason": self.room.state().reason})
            return self._finish("skipped_halted", now)
        if not self._running.acquire(blocking=False):
            state.skipped += 1
            self._audit("schedule.skipped", {"reason": "previous run still going"})
            return self._finish("skipped_running", now)
        try:
            # No unaudited scan: if the start cannot be recorded, skip this run and retry next interval.
            try:
                self.audit("scheduler", "schedule.started", state.mode, {})
            except Exception as exc:
                return self._finish("failed", now, error=f"start not audited, run skipped: {type(exc).__name__}: {exc}")
            state.runs += 1
            try:
                record = self.job()
            except HaltedError as exc:
                return self._finish("halted", now, error=str(exc))
            except Exception as exc:  # report and keep the schedule alive
                return self._finish("failed", now, error=f"{type(exc).__name__}: {exc}")
            return self._finish("completed", now, scan_id=record.scan_id)
        finally:
            self._running.release()

    def _audit(self, action: str, detail: dict) -> str | None:
        """Best-effort audit of the schedule's own bookkeeping; returns the error, if any."""
        try:
            self.audit("scheduler", action, self._state.mode, detail)
        except Exception as exc:
            return f"audit of {action} failed: {type(exc).__name__}: {exc}"
        return None

    def _finish(self, outcome: Outcome, at: datetime, *, scan_id: str | None = None,
                error: str | None = None) -> Outcome:
        state = self._state
        state.last_run_at, state.last_outcome, state.last_error = at, outcome, error
        if scan_id is not None:
            state.last_scan_id = scan_id
        if outcome not in ("skipped_halted", "skipped_running"):
            failed = self._audit(f"schedule.{outcome}", {"scan_id": scan_id, "error": error})
            if failed:
                state.last_error = "; ".join(filter(None, (error, failed)))
        return outcome

    async def serve(self, poll_seconds: float = 5.0) -> None:
        """Background loop: wake up, run the job in a thread when due, repeat until cancelled.
        An unexpected error is reported in the state and the loop carries on; cancelling the
        task (API shutdown) still stops it."""
        while True:
            try:
                await asyncio.to_thread(self.tick)
            except Exception as exc:
                self._state.last_outcome = "failed"
                self._state.last_error = f"scheduler tick failed: {type(exc).__name__}: {exc}"
            await asyncio.sleep(poll_seconds)
