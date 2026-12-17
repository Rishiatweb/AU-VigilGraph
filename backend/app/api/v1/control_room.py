"""Control Room routes (#18): read, halt and resume.

A halt stops new work at once and reaches work already running: scans in progress stop at their
next check and are recorded as ``halted``; model calls in flight are cancelled; scheduled runs are
skipped until resume. Every change is written to the append-only audit log, and the last one is
restored when the API restarts, so a halt survives a restart.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, Request

from app.api.v1.scans import room_of
from app.layer0_governance.control_room import ControlRoom
from app.layer2_graph.evidence_store import CONTROL_HALT, CONTROL_RESUME, EvidenceStore
from app.schemas import ControlRoomState, HaltRequest, ResumeRequest

router = APIRouter(prefix="/control-room", tags=["control-room"])


@router.get("", response_model=ControlRoomState)
def get_state(request: Request) -> ControlRoomState:
    """The current halt state, polled by the dashboard banner."""
    return room_of(request.app.state).state()


@router.post("/halt", response_model=ControlRoomState)
def halt(body: HaltRequest, request: Request) -> ControlRoomState:
    """Halt every worker, scheduled run and model call. Halting again updates the reason."""
    return room_of(request.app.state).halt(body.reason, body.requested_by)


@router.post("/resume", response_model=ControlRoomState)
def resume(body: ResumeRequest, request: Request) -> ControlRoomState:
    """Allow new work again. Interrupted scans are not restarted; trigger them again."""
    return room_of(request.app.state).resume(body.requested_by)


def connect_audit(room: ControlRoom, store: EvidenceStore) -> Callable[[ControlRoomState], None]:
    """Restore the last persisted state, then audit every later change. Returns the listener so
    the caller can remove it on shutdown."""
    last = store.last_control_state()
    if last is not None and last.halted:
        room.restore(last)

    def persist(state: ControlRoomState) -> None:
        action = CONTROL_HALT if state.halted else CONTROL_RESUME
        store.audit("control_room", action, state.requested_by, state.model_dump(mode="json"))

    room.on_change(persist)
    return persist
