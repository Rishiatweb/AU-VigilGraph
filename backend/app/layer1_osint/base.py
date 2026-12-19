"""Shared helpers for collectors: deterministic observation IDs and domain utilities.

Observation IDs are UUIDv5 over the observation's content, so replaying the same
recorded responses into the same scan produces the same IDs and the store
treats the replay as a no-op.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
import tldextract

from app.schemas import EdgeType, NodeLabel, Observation, Source, canonical_json

_NAMESPACE = uuid.UUID("6f1d3b1e-6a59-4a5e-9a51-0b4a1c9e2f00")
# Bundled public-suffix snapshot only: no network fetch at runtime.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_domain(host: str) -> str:
    """'a.b.example.co.uk' -> 'example.co.uk'. Unknown suffixes (e.g. '.internal') use the last two labels."""
    host = host.strip().rstrip(".").lower()
    parts = _EXTRACT(host)
    if parts.suffix and parts.domain:
        return f"{parts.domain}.{parts.suffix}"
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def is_public_suffix(host: str) -> bool:
    """Whether ``host`` is itself a known public suffix in the bundled PSL snapshot."""
    parts = _EXTRACT(host.strip().rstrip(".").lower())
    return bool(parts.suffix and not parts.domain)


class ObservationFactory:
    """Builds Observations for one scan with a fixed collection time."""

    def __init__(self, scan_id: str, observed_at: datetime) -> None:
        self.scan_id = scan_id
        self.observed_at = observed_at

    def _id(self, body: dict[str, Any]) -> str:
        return str(uuid.uuid5(_NAMESPACE, canonical_json({"scan": self.scan_id, **body})))

    def node(
        self,
        source: Source,
        label: NodeLabel,
        key: str,
        properties: dict[str, Any],
        evidence: dict[str, Any],
        confidence: float,
    ) -> Observation:
        body = {"source": source, "kind": "node", "label": label, "key": key, "properties": properties,
                "raw_evidence": evidence}
        return Observation.model_validate(
            {**body, "observation_id": self._id(body), "scan_id": self.scan_id, "confidence": confidence,
             "evidence_status": "Observed", "observed_at": self.observed_at}
        )

    def edge(
        self,
        source: Source,
        edge_type: EdgeType,
        from_label: NodeLabel,
        from_key: str,
        to_label: NodeLabel,
        to_key: str,
        properties: dict[str, Any],
        evidence: dict[str, Any],
        confidence: float,
    ) -> Observation:
        edge = {"type": edge_type, "from_label": from_label, "from_key": from_key, "to_label": to_label,
                "to_key": to_key}
        body = {"source": source, "kind": "edge", "edge": edge, "properties": properties, "raw_evidence": evidence}
        return Observation.model_validate(
            {**body, "observation_id": self._id(body), "scan_id": self.scan_id, "confidence": confidence,
             "evidence_status": "Observed", "observed_at": self.observed_at}
        )


# ---------------------------------------------------------------------------
# Recording and replay (shared by all passive collectors)
# ---------------------------------------------------------------------------


class SourceMode(StrEnum):
    LIVE = "live"
    RECORD = "record"
    REPLAY = "replay"


class ReplayMissError(LookupError):
    """Replay mode asked for a response that was never recorded."""


# ---------------------------------------------------------------------------


class Recorder:
    """Stores raw responses as files so a scan can be replayed byte for byte."""

    def __init__(self, folder: Path | None, mode: SourceMode) -> None:
        if mode is not SourceMode.LIVE and folder is None:
            raise ValueError(f"{mode} mode needs a folder")
        self.folder, self.mode = folder, mode

    def _path(self, name: str) -> Path:
        assert self.folder is not None
        safe = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
        return self.folder / safe

    def get(self, name: str, fetch: Callable[[], str]) -> str:
        if self.mode is SourceMode.REPLAY:
            path = self._path(name)
            if not path.is_file():
                raise ReplayMissError(f"not recorded: {name}")
            return path.read_text(encoding="utf-8")
        text = fetch()
        self._save(name, text)
        return text

    async def aget(self, name: str, fetch: Callable[[], Awaitable[str]]) -> str:
        """``get`` for async fetchers (active probes). Replay never calls ``fetch``."""
        if self.mode is SourceMode.REPLAY:
            return self.get(name, _never)
        text = await fetch()
        self._save(name, text)
        return text

    def _save(self, name: str, text: str) -> None:
        if self.mode is SourceMode.RECORD:
            path = self._path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")


def _never() -> str:
    raise AssertionError("replay must not fetch")


RECORDING_META = "recording.json"


def write_recording_meta(folder: Path, collected_at: datetime) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / RECORDING_META).write_text(
        json.dumps({"collected_at": collected_at.isoformat()}, indent=2) + "\n", encoding="utf-8"
    )


def read_recording_time(folder: Path) -> datetime:
    path = folder / RECORDING_META
    if not path.is_file():
        raise ReplayMissError(f"not recorded: {RECORDING_META} (collection time) in {folder}")
    return datetime.fromisoformat(json.loads(path.read_text(encoding="utf-8"))["collected_at"])




# ---------------------------------------------------------------------------
# HTTP for public sources (registries, CT indexes, provider lists; never target hosts)
# ---------------------------------------------------------------------------


def http_get_text(
    client: httpx.Client,
    url: str,
    params: dict[str, str] | None = None,
    *,
    retries: int = 3,
    backoff_seconds: float = 5.0,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    """GET with exponential backoff on 429, 5xx and transport errors. Other 4xx fail at once."""
    last: Exception | None = None
    for attempt in range(retries):
        try:
            response = client.get(url, params=params)
        except httpx.TransportError as exc:
            last = exc
        else:
            if response.status_code == 200:
                return response.text
            last = RuntimeError(f"{url} returned HTTP {response.status_code}")
            if 400 <= response.status_code < 500 and response.status_code != 429:
                break
        if attempt < retries - 1:
            sleep(backoff_seconds * (2**attempt))
    raise RuntimeError(f"{url} unavailable: {last}")


def safe_url(url: str | None) -> str | None:
    """A URL fit for storage: query values replaced, credentials and fragment dropped.

    Signed URLs carry tokens in the query (``?sig=...``, ``?token=...``); the parameter
    names stay so the evidence still reads, valueless flags such as ``?wsdl`` are kept.
    """
    if not url:
        return url
    try:
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit("@", 1)[-1]
    except ValueError:
        return "[unparseable url]"
    query = "&".join(p if "=" not in p else p.split("=", 1)[0] + "=[redacted]"
                     for p in parts.query.split("&") if p)
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


# Match the authority too when a scheme is omitted (//user:pass@host). For a
# relative path, only its query or fragment needs to pass through safe_url.
_URL_IN_TEXT = re.compile(r'(?:(?:https?|wss?):)?//[^\s"<>]+|\?[^\s"<>]+|(?<=\S)#[^\s"<>]*', re.I)


def safe_text(text: str) -> str:
    """Sanitise absolute and relative URL references embedded in a message."""
    def replace(match: re.Match[str]) -> str:
        # An apostrophe is legal inside a URL. Only preserve a closing quote at the end.
        ref = match[0]
        if ref.endswith("'"):
            return (safe_url(ref[:-1]) or "") + "'"
        return safe_url(ref) or ""

    return _URL_IN_TEXT.sub(replace, text)
