"""Stop the shared Control Room before a canary leaves this process."""

from app.layer0_governance.control_room import ControlRoom, HaltedError


class CanaryDetected(HaltedError):
    """This request triggered the halt."""


def check_prompt(text: str, canaries: str, room: ControlRoom) -> None:
    room.check()
    markers = [value.strip() for value in canaries.split(",") if value.strip()]
    if not markers:
        raise ValueError("Configure at least one LLM canary")
    if any(marker.casefold() in text.casefold() for marker in markers):
        room.halt("LLM canary detected", "llm-gateway")
        raise CanaryDetected("LLM canary detected")
