"""Control Room halt flag (Layer 0).

Shared state checked by every worker before it acts: the request guard, scan workers, the
scheduler and the LLM gateway. A halt also reaches work already running:

* scans register with ``track_scan``; the halt state lists the scans it interrupted, and each
  stops at its next ``check`` (the HTTP guard checks before every request);
* in-flight awaitables (model calls, active verification) run through ``run_revocable``; a halt
  cancels them at once and they raise ``HaltedError``. Revoked model calls are counted.

Listeners (``on_change``) hear every halt and resume; the API persists them to the audit log,
and ``restore`` re-applies the last persisted state after a restart, so a halt survives one.
"""

from __future__ import annotations

import asyncio
import itertools
import threading
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from typing import Literal, TypeVar

from app.schemas import ControlRoomState, utcnow

T = TypeVar("T")
WorkKind = Literal["inference", "scan"]


class HaltedError(RuntimeError):
    """Raised when work is attempted while the Control Room halt is active."""


class ControlRoom:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = ControlRoomState(halted=False)
        self._listeners: list[Callable[[ControlRoomState], None]] = []
        self._scans: dict[str, int] = {}
        self._inflight: dict[int, tuple[WorkKind, Callable[[], None]]] = {}
        self._revoked: set[int] = set()
        self._ids = itertools.count(1)

    @property
    def halted(self) -> bool:
        return self._state.halted

    def state(self) -> ControlRoomState:
        return self._state.model_copy(deep=True)

    def active_scans(self) -> list[str]:
        with self._lock:
            return sorted(self._scans)

    # -- halt and resume ------------------------------------------------------------------------

    def halt(self, reason: str, requested_by: str) -> ControlRoomState:
        with self._lock:
            revoked = list(self._inflight.items())
            self._inflight.clear()
            self._revoked.update(token for token, _ in revoked)
            previous = self._state if self._state.halted else ControlRoomState(halted=True)
            self._state = ControlRoomState(
                halted=True, reason=reason, requested_by=requested_by, changed_at=utcnow(),
                halted_scans=sorted({*previous.halted_scans, *self._scans}),
                revoked_inference_calls=previous.revoked_inference_calls
                + sum(1 for _, (kind, _) in revoked if kind == "inference"),
            )
            state = self.state()
        for _, (_, cancel) in revoked:
            try:
                cancel()
            except RuntimeError:  # its event loop already finished: nothing left to stop
                pass
        self._notify(state)
        return state

    def resume(self, requested_by: str) -> ControlRoomState:
        with self._lock:
            self._state = ControlRoomState(halted=False, requested_by=requested_by, changed_at=utcnow())
            state = self.state()
        self._notify(state)
        return state

    def restore(self, state: ControlRoomState) -> None:
        """Re-apply a persisted state (after a restart) without notifying listeners."""
        with self._lock:
            self._state = state.model_copy(deep=True)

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
        if self._state.halted:
            raise HaltedError(f"Control Room halt active: {self._state.reason}")

    # -- running work ---------------------------------------------------------------------------

    @contextmanager
    def track_scan(self, scan_id: str) -> Iterator[None]:
        """Register a running scan so a halt can name it. Refuses to start while halted."""
        with self._lock:
            if self._state.halted:
                raise HaltedError(f"Control Room halt active: {self._state.reason}")
            self._scans[scan_id] = self._scans.get(scan_id, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._scans[scan_id] -= 1
                if not self._scans[scan_id]:
                    del self._scans[scan_id]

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
