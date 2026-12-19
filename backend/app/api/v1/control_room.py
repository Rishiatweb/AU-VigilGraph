"""Control Room routes (#18): read, halt and resume.

A halt stops new work at once and reaches work already running: scans in progress stop at their
next check and are recorded as ``halted``; model calls in flight are cancelled; scheduled runs are
skipped until resume. Every change is written to the append-only audit log, and the last one is
shared with standalone workers and restored when the API restarts (``ControlRoom.attach``).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from app.api.v1.scans import room_of
from app.layer0_governance.access import require_operator
from app.schemas import ControlRoomState, HaltRequest, ResumeRequest

router = APIRouter(prefix="/control-room", tags=["control-room"])


@router.get("", response_model=ControlRoomState)
def get_state(request: Request) -> ControlRoomState:
    """The current halt state, polled by the dashboard banner."""
    room = room_of(request.app.state)
    room.refresh()
    return room.state()


@router.post("/halt", response_model=ControlRoomState, dependencies=[Depends(require_operator)])
def halt(body: HaltRequest, request: Request) -> ControlRoomState:
    """Halt every worker, scheduled run and model call. Halting again updates the reason.
    The halt applies at once; if it cannot be written to the audit log the response is 503,
    and the room stays halted."""
    room = room_of(request.app.state)
    try:
        return room.halt(body.reason, body.requested_by)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"halted, but not recorded: {type(exc).__name__}") from exc


@router.post("/resume", response_model=ControlRoomState, dependencies=[Depends(require_operator)])
def resume(body: ResumeRequest, request: Request) -> ControlRoomState:
    """Allow new work again once the resume is recorded; if it cannot be written the response is
    503 and the room stays halted. Interrupted scans are not restarted; trigger them again."""
    room = room_of(request.app.state)
    try:
        return room.resume(body.requested_by)
    except Exception as exc:
        raise HTTPException(status_code=503,
                            detail=f"still halted: resume not recorded ({type(exc).__name__})") from exc

