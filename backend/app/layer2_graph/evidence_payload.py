"""Preserve evidence identity across PostgreSQL JSONB round trips."""

from __future__ import annotations

from collections.abc import Iterator
from copy import deepcopy
from itertools import product
from typing import Any

from app.schemas import content_hash


class EvidenceIntegrityError(RuntimeError):
    """The stored payload cannot be verified against its immutable evidence ID."""


def needs_original_json(value: Any) -> bool:
    """JSONB removes the minus sign on zero and expands large floats into integers."""
    if isinstance(value, float):
        spelling = repr(value)
        return spelling == "-0.0" or "e+" in spelling
    if isinstance(value, dict):
        return any(needs_original_json(v) for v in value.values())
    if isinstance(value, list):
        return any(needs_original_json(v) for v in value)
    return False


def _number_slots(value: dict | list) -> Iterator[tuple[dict | list, str | int, int | float, float]]:
    """Locate JSONB numbers that could have had a different canonical representation."""
    for key, number in (value.items() if isinstance(value, dict) else enumerate(value)):
        if isinstance(number, (dict, list)):
            yield from _number_slots(number)
        elif isinstance(number, float) and number == 0.0:
            yield value, key, number, -0.0
        elif isinstance(number, int) and abs(number) >= 10**16:
            try:
                expanded = float(number)
            except OverflowError:
                continue
            yield value, key, number, expanded


def _legacy_candidates(payload: dict | list) -> Iterator[dict | list]:
    """Recover mixed signed zeros or exponents in old evidence, with bounded work."""
    candidate = deepcopy(payload)
    slots = list(_number_slots(candidate))
    if not slots:
        return
    # Limit recovery to 64 hash attempts per record. Larger records can still be
    # recovered when all zeros or all expanded exponents used the same spelling.
    if len(slots) <= 6:
        choices = product((True, False), repeat=len(slots))
    else:
        choices = ([zero if isinstance(old, float) else exponent for _, _, old, _ in slots]
                   for zero, exponent in ((True, True), (True, False), (False, True)))
    for choice in choices:
        for (container, key, old, restored), replace in zip(slots, choice):
            container[key] = restored if replace else old
        yield candidate


def verified_payload(evidence_id: str, payload: Any, original: Any) -> Any:
    """Read current and legacy rows without changing an ID or accepting a guessed payload."""
    if original is not None:
        if content_hash(original) == evidence_id:
            return original
    elif content_hash(payload) == evidence_id:
        # A literal {"__text__": ...} object must survive as an object.
        return payload
    else:
        if isinstance(payload, dict) and set(payload) == {"__text__"}:
            text = payload["__text__"]
            if isinstance(text, str) and content_hash(text) == evidence_id:
                return text
        # Legacy JSONB lost the spelling of some numbers. Only the stored digest
        # can establish which representation was originally collected.
        if isinstance(payload, (dict, list)):
            for candidate in _legacy_candidates(payload):
                if content_hash(candidate) == evidence_id:
                    return candidate
    raise EvidenceIntegrityError(f"stored evidence {evidence_id} does not match its ID")
