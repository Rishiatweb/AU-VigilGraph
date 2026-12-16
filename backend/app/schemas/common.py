"""Shared primitives for every AU-VigilGraph contract.

Every node, edge, finding and evidence record carries provenance
(where it came from, how confident we are, and whether it was observed,
inferred or verified) and temporal metadata (when it was first and last seen).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import StrEnum
from typing import Annotated, Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

# ---------------------------------------------------------------------------
# Scalar types
# ---------------------------------------------------------------------------

Confidence = Annotated[float, Field(ge=0.0, le=1.0, description="Calibrated confidence in [0, 1].")]
UnitScore = Annotated[float, Field(ge=0.0, le=1.0, description="Normalised score in [0, 1].")]
RiskScore = Annotated[float, Field(ge=0.0, le=100.0, description="Composite risk score in [0, 100].")]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", description="Lower-case SHA-256 hex digest.")]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def canonical_json(value: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8 kept as-is."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _without_negative_zero(value: Any) -> Any:
    if isinstance(value, float) and value == 0.0:
        return 0.0
    if isinstance(value, dict):
        return {k: _without_negative_zero(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_negative_zero(v) for v in value]
    return value


def content_hash(value: Any) -> str:
    """SHA-256 of the canonical JSON form (strings are hashed as-is).

    -0.0 hashes as 0.0: Postgres JSONB keeps no sign on zero, and an evidence ID must still match
    its payload after the evidence store round trip.
    """
    data = value if isinstance(value, str) else canonical_json(_without_negative_zero(value))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class EvidenceStatus(StrEnum):
    """Epistemic provenance (proposal Section 2.2).

    OBSERVED: directly captured source artefact (DNS record, certificate, JS reference).
    INFERRED: produced by deterministic rules, ML models or LLM reasoning.
    VERIFIED: confirmed by an authorised non-intrusive check or analyst review.
    LLM-generated conclusions stay INFERRED until independently verified.
    """

    OBSERVED = "Observed"
    INFERRED = "Inferred"
    VERIFIED = "Verified"


class Source(StrEnum):
    """Producer of an observation or evidence record."""

    # Passive collectors (never touch target hosts)
    CRT_SH = "crt_sh"
    PASSIVE_DNS = "passive_dns"
    DNS = "dns"
    RDAP = "rdap"
    BGP_ASN = "bgp_asn"
    CLOUD_PREFIX = "cloud_prefix"
    SCAN_DATASET = "scan_dataset"  # licensed internet-scan data; evidence only
    THREAT_FEED = "threat_feed"  # NVD, CVE.org, Vulnrichment, EPSS, KEV
    # Manifest-gated non-intrusive verification (GET/HEAD, TLS handshake)
    HTTP_FINGERPRINT = "http_fingerprint"
    TLS = "tls"
    JS_PARSE = "js_parse"
    API_DOC = "api_doc"
    # Reasoning layers
    RULE = "rule"
    ML = "ml"
    LLM = "llm"
    ANALYST = "analyst"
    # Inventory and fixtures
    CMDB = "cmdb"
    TWIN = "twin"  # Synthetic Banking Twin fixture data


#: Sources whose output is a conclusion, not a captured artefact.
REASONING_SOURCES: frozenset[Source] = frozenset({Source.RULE, Source.ML, Source.LLM})


class Environment(StrEnum):
    PRODUCTION = "Production"
    UAT = "UAT"
    QA = "QA"
    DEVELOPMENT = "Development"
    TESTING = "Testing"
    SANDBOX = "Sandbox"
    UNKNOWN = "Unknown"


NON_PRODUCTION_ENVIRONMENTS: frozenset[Environment] = frozenset(
    {Environment.UAT, Environment.QA, Environment.DEVELOPMENT, Environment.TESTING, Environment.SANDBOX}
)


# ---------------------------------------------------------------------------
# Base models
# ---------------------------------------------------------------------------


class Contract(BaseModel):
    """Base for all contract models: strict field names, frozen enums as values."""

    model_config = ConfigDict(extra="forbid", use_enum_values=False, populate_by_name=True)


class Provenance(Contract):
    """Where a fact came from and how much to trust it."""

    evidence_id: str = Field(description="ID of the immutable evidence record backing this fact.")
    source: Source
    collected_at: AwareDatetime
    confidence: Confidence
    evidence_status: EvidenceStatus


class Temporal(Contract):
    """Temporal metadata carried by every graph node and relationship."""

    first_seen: AwareDatetime
    last_seen: AwareDatetime
    valid_from: AwareDatetime
    valid_to: AwareDatetime | None = Field(default=None, description="None while the fact is still current.")
    content_hash: Sha256Hex
