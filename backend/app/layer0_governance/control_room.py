"""Control Room halt flag (Layer 0).

Shared state checked by every worker before it acts: the request guard, scan workers, the
scheduler and the LLM gateway. A halt also reaches work already running:

* scans register with ``track_scan`` and get a ticket. A halt cancels every ticket, and a
  cancelled ticket stays cancelled even if the room resumes, so an interrupted scan never
  carries on; workers check their ticket before ingesting and before recording completion;
* in-flight awaitables (model calls, active verification) run through ``run_revocable``; a halt
  cancels them at once and they raise ``HaltedError``. Revoked model calls are counted.

Persistence (``attach``): the room shares its state through the append-only audit log, so the
API and standalone workers obey one halt.

* A halt takes effect locally at once, then is written. If the write fails the room stays
  halted (stopping is the safe direction) and the error is raised.
* A resume is written first and applied only after the write succeeds; a halt that arrives
  meanwhile wins. Writes are serialised, so they land in the order the changes were made.
* ``refresh`` (called by ``check`` and ``track_scan``, at most every ``sync_every`` seconds)
  adopts a newer persisted state, so a halt issued by the API reaches a worker process
  mid-scan, and a halt from before a restart is restored.
"""

from __future__ import annotations

import asyncio
import itertools
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Literal, TypeVar

from app.schemas import ControlRoomState, utcnow

T = TypeVar("T")
WorkKind = Literal["inference", "scan"]

#: Audit actions for Control Room changes; the latest one is the shared state.
CONTROL_HALT, CONTROL_RESUME = "control_room.halt", "control_room.resume"


class HaltedError(RuntimeError):
    """Raised when work is attempted while the Control Room halt is active."""


@dataclass
class ScanTicket:
    """One running scan. ``check`` raises once the scan was interrupted, even after a resume."""

    scan_id: str
    room: ControlRoom
    cancelled: bool = False
    reason: str | None = None
    _id: int = field(default=0, repr=False)

    def check(self) -> None:
        if self.cancelled:
            raise HaltedError(f"Control Room halt interrupted scan {self.scan_id}: {self.reason}")
        self.room.check()


class ControlRoom:
    def __init__(self) -> None:
        self._lock = threading.Lock()        # guards the in-memory state
        self._write_lock = threading.Lock()  # serialises persisted changes
        self._sync_lock = threading.Lock()
        self._state = ControlRoomState(halted=False)
        self._generation = 0
        self._listeners: list[Callable[[ControlRoomState], None]] = []
        self._tickets: dict[int, ScanTicket] = {}
        self._inflight: dict[int, tuple[WorkKind, Callable[[], None]]] = {}
        self._revoked: set[int] = set()
        self._ids = itertools.count(1)
        self._persist: Callable[[ControlRoomState], None] | None = None
        self._load: Callable[[], ControlRoomState | None] | None = None
        self._sync_every = 1.0
        self._last_sync = float("-inf")

    @property
    def halted(self) -> bool:
        return self._state.halted

    def state(self) -> ControlRoomState:
        return self._state.model_copy(deep=True)

    def active_scans(self) -> list[str]:
        with self._lock:
            return sorted({t.scan_id for t in self._tickets.values()})

    # -- persistence ----------------------------------------------------------------------------

    def attach(self, store: Any, *, sync_every: float = 1.0) -> None:
        """Share state through ``store`` (``audit`` + ``last_control_state``) and adopt the
        persisted state now (a halt from before a restart, or one issued by another process)."""
        def persist(state: ControlRoomState) -> None:
            store.audit("control_room", CONTROL_HALT if state.halted else CONTROL_RESUME, state.requested_by,
                        state.model_dump(mode="json"))

        self._persist, self._load, self._sync_every = persist, store.last_control_state, sync_every
        self._last_sync = float("-inf")
        self.refresh(force=True)

    def detach(self) -> None:
        self._persist = self._load = None

    def refresh(self, *, force: bool = False) -> None:
        """Adopt a persisted state newer than the local one. Read failures keep the local state."""
        if self._load is None or (not force and time.monotonic() - self._last_sync < self._sync_every):
            return
        if not self._sync_lock.acquire(blocking=False):
            return  # another thread is already reading it
        try:
            self._last_sync = time.monotonic()
            try:
                persisted = self._load()
            except Exception:
                return
            local = self._state
            if persisted is None or persisted.halted == local.halted:
                return
            newer = local.changed_at is None or (persisted.changed_at is not None
                                                 and persisted.changed_at > local.changed_at)
            if not newer:
                return  # e.g. a local halt whose write failed: keep it
            if persisted.halted:
                self._apply_halt(persisted)
            else:
                with self._lock:
                    self._state = persisted.model_copy(deep=True)
                    self._generation += 1
                self._notify(self.state())
        finally:
            self._sync_lock.release()

    # -- halt and resume ------------------------------------------------------------------------

    def halt(self, reason: str, requested_by: str) -> ControlRoomState:
        """Stop now, then persist. A failed write is raised; the room stays halted."""
        state = self._apply_halt(ControlRoomState(halted=True, reason=reason, requested_by=requested_by,
                                                  changed_at=utcnow()))
        if self._persist is not None:
            with self._write_lock:
                self._persist(state)
        return state

    def resume(self, requested_by: str) -> ControlRoomState:
        """Persist, then allow new work. A failed write is raised and the room stays halted."""
        with self._write_lock:
            with self._lock:
                generation = self._generation
            state = ControlRoomState(halted=False, requested_by=requested_by, changed_at=utcnow())
            if self._persist is not None:
                self._persist(state)
            with self._lock:
                if self._generation != generation:
                    return self.state()  # a halt arrived while writing; it is persisted after this
                self._state = state
                self._generation += 1
        self._notify(state)
        return state

    def _apply_halt(self, incoming: ControlRoomState) -> ControlRoomState:
        with self._lock:
            revoked = list(self._inflight.items())
            self._inflight.clear()
            self._revoked.update(token for token, _ in revoked)
            for ticket in self._tickets.values():
                ticket.cancelled, ticket.reason = True, incoming.reason
            previous = self._state if self._state.halted else ControlRoomState(halted=True)
            self._state = incoming.model_copy(update={
                "halted_scans": sorted({*previous.halted_scans, *incoming.halted_scans,
                                        *(t.scan_id for t in self._tickets.values())}),
                "revoked_inference_calls": previous.revoked_inference_calls + incoming.revoked_inference_calls
                + sum(1 for _, (kind, _) in revoked if kind == "inference"),
            })
            self._generation += 1
            state = self.state()
        for _, (_, cancel) in revoked:
            try:
                cancel()
            except RuntimeError:  # its event loop already finished: nothing left to stop
                pass
        self._notify(state)
        return state

    def on_change(self, listener: Callable[[ControlRoomState], None]) -> None:
        self._listeners.append(listener)

    def remove_listener(self, listener: Callable[[ControlRoomState], None]) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def _notify(self, state: ControlRoomState) -> None:
        for listener in list(self._listeners):
            listener(state)

    def check(self) -> None:
        """Raise HaltedError if halted. Call this before every outbound action."""
        self.refresh()
        if self._state.halted:
            raise HaltedError(f"Control Room halt active: {self._state.reason}")

    # -- running work ---------------------------------------------------------------------------

    @contextmanager
    def track_scan(self, scan_id: str) -> Iterator[ScanTicket]:
        """Register a running scan so a halt can name and cancel it. Refuses to start while halted."""
        self.refresh()
        ticket = ScanTicket(scan_id, self, _id=next(self._ids))
        with self._lock:
            if self._state.halted:
                raise HaltedError(f"Control Room halt active: {self._state.reason}")
            self._tickets[ticket._id] = ticket
        try:
            yield ticket
        finally:
            with self._lock:
                self._tickets.pop(ticket._id, None)

    async def run_revocable(self, work: Awaitable[T], kind: WorkKind = "inference") -> T:
        """Await ``work``; a halt (from any thread) cancels it and this raises ``HaltedError``."""
        loop = asyncio.get_running_loop()
        task = asyncio.ensure_future(work)
        token = next(self._ids)
        with self._lock:
            if self._state.halted:
                task.cancel()
                raise HaltedError(f"Control Room halt active: {self._state.reason}")
            self._inflight[token] = (kind, lambda: loop.call_soon_threadsafe(task.cancel))
        try:
            return await task
        except asyncio.CancelledError:
            with self._lock:
                revoked = token in self._revoked
            if revoked:
                raise HaltedError(f"Control Room halt active: {self._state.reason}") from None
            raise
        finally:
            with self._lock:
                self._inflight.pop(token, None)
                self._revoked.discard(token)


#: Process-wide instance used by the API, workers and gateway.
control_room = ControlRoom()
