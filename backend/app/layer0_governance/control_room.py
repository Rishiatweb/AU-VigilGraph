"""Control Room halt flag (Layer 0).

Minimal shared state checked by every worker before it acts: the request
guard, scan workers and the LLM gateway. #18 adds the API route, scan
revocation and audit persistence on top of this object.
"""

from __future__ import annotations

import threading
from collections.abc import Callable

from app.schemas import ControlRoomState, utcnow


class HaltedError(RuntimeError):
    """Raised when work is attempted while the Control Room halt is active."""


class ControlRoom:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = ControlRoomState(halted=False)
        self._listeners: list[Callable[[ControlRoomState], None]] = []

    @property
    def halted(self) -> bool:
        return self._state.halted

    def state(self) -> ControlRoomState:
        return self._state.model_copy(deep=True)

    def halt(self, reason: str, requested_by: str) -> ControlRoomState:
        with self._lock:
            self._state = ControlRoomState(halted=True, reason=reason, requested_by=requested_by, changed_at=utcnow())
            state = self.state()
        for listener in list(self._listeners):
            listener(state)
        return state

    def resume(self, requested_by: str) -> ControlRoomState:
        with self._lock:
            self._state = ControlRoomState(halted=False, requested_by=requested_by, changed_at=utcnow())
            return self.state()

    def on_change(self, listener: Callable[[ControlRoomState], None]) -> None:
        self._listeners.append(listener)

    def check(self) -> None:
        """Raise HaltedError if halted. Call this before every outbound action."""
        if self._state.halted:
            raise HaltedError(f"Control Room halt active: {self._state.reason}")


#: Process-wide instance used by the API, workers and gateway.
control_room = ControlRoom()
