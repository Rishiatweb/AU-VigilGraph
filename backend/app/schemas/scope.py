"""Signed target manifest and Control Room contracts (Layer 0 governance)."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .common import Contract, canonical_json
from .nodes import normalise_asn, normalise_hostname


class ScopeManifest(Contract):
    """Authorised scope. Passive collection may cover ``root_domains``, ``cidrs`` and ``asns``;
    active non-intrusive verification (TLS handshake, GET/HEAD) is limited to ``verification_hosts``,
    hosts under ``verification_domains``, and IP literals inside ``verification_cidrs``. Passive
    ``cidrs`` never authorise active contact on their own."""

    manifest_id: str
    organisation: str
    root_domains: list[str] = Field(min_length=1)
    cidrs: list[str] = Field(default_factory=list, description="Passive scope only.")
    verification_cidrs: list[str] = Field(
        default_factory=list, description="IP ranges allowed for GET/HEAD/TLS by IP literal; must lie within cidrs."
    )
    asns: list[str] = Field(default_factory=list)
    verification_hosts: list[str] = Field(default_factory=list, description="Exact hosts allowed for GET/HEAD/TLS.")
    verification_domains: list[str] = Field(
        default_factory=list, description="Any host at or under these domains is allowed for GET/HEAD/TLS."
    )
    allowed_methods: list[Literal["GET", "HEAD"]] = Field(default_factory=lambda: ["GET", "HEAD"])
    max_requests_per_host_per_minute: int = Field(default=30, gt=0, le=600)
    authorised_by: str = Field(description="Person or document that authorised this scope.")
    authorisation_reference: str | None = Field(default=None, description="e.g. signed letter or ticket ID.")
    issued_at: AwareDatetime
    expires_at: AwareDatetime

    @field_validator("root_domains", "verification_hosts", "verification_domains", mode="before")
    @classmethod
    def _hosts(cls, values: list[str]) -> list[str]:
        # Reject wildcards before normalisation: the hostname normaliser strips a leading
        # "*.", which would silently turn "*.bank.example" into the apex "bank.example".
        # Domain-wide grants belong in verification_domains, stated without a wildcard.
        if not isinstance(values, list):
            raise ValueError("expected a list of hostnames")
        wildcards = [v for v in values if "*" in str(v)]
        if wildcards:
            raise ValueError(f"wildcards are not allowed in scope entries: {wildcards}")
        return sorted({normalise_hostname(str(v)) for v in values})

    @field_validator("cidrs", "verification_cidrs")
    @classmethod
    def _cidrs(cls, values: list[str]) -> list[str]:
        # strict=True rejects host bits (e.g. 192.0.2.17/24) so a typo cannot widen scope;
        # authorise a single host as /32 (IPv4) or /128 (IPv6).
        return sorted({str(ipaddress.ip_network(v.strip(), strict=True)) for v in values})

    @field_validator("asns")
    @classmethod
    def _asns(cls, values: list[str]) -> list[str]:
        return sorted({normalise_asn(v) for v in values})

    @model_validator(mode="after")
    def _window(self) -> ScopeManifest:
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        passive = [ipaddress.ip_network(c) for c in self.cidrs]
        for c in self.verification_cidrs:
            net = ipaddress.ip_network(c)
            if not any(net.version == p.version and net.subnet_of(p) for p in passive):  # type: ignore[arg-type]
                raise ValueError(f"verification CIDR {c} is not inside the passive cidrs")
        return self

    def is_valid_at(self, moment: datetime) -> bool:
        return self.issued_at <= moment < self.expires_at

    def signing_payload(self) -> bytes:
        """Canonical bytes that the Ed25519 signature covers."""
        return canonical_json(self.model_dump(mode="json")).encode("utf-8")


class SignedManifest(Contract):
    manifest: ScopeManifest
    algorithm: Literal["ed25519"] = "ed25519"
    public_key: str = Field(description="Base64 Ed25519 public key of the signer.")
    signature: str = Field(description="Base64 signature over manifest.signing_payload().")


class SeedScanRequest(Contract):
    """Start a passive scan from seed domains (#roadmap MVP: seed-to-asset discovery under authorised scope)."""

    seeds: list[str] = Field(min_length=1, max_length=10, description="Registrable domains, one per entry.")
    organisation: str = Field(min_length=2, max_length=120)
    authorised_by: str = Field(min_length=2, max_length=120, description="The person attesting the authorisation.")
    authorisation_reference: str | None = Field(default=None, max_length=200)
    attest: bool = Field(description="Must be true: the organisation has authorised assessment of these domains.")
    source: Literal["recorded", "live"] = Field(default="recorded",
                                               description="recorded: offline demo recording; live: public passive sources.")
    verify: bool = Field(default=False, description="Also run non-intrusive TLS/HTTP checks on the seed domains.")


class SeedScanResponse(Contract):
    scan_id: str
    manifest_id: str
    seeds: list[str]
    source: str
    verify: bool
    expires_at: AwareDatetime


class ManifestUploadResponse(Contract):
    manifest_id: str
    verified: bool
    organisation: str
    expires_at: AwareDatetime


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


class ScanMode(StrEnum):
    PASSIVE = "passive"  # public sources only; no connection to target hosts
    PASSIVE_AND_VERIFY = "passive_and_verify"  # plus manifest-gated GET/HEAD/TLS
    TWIN = "twin"  # load a Synthetic Banking Twin snapshot


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    HALTED = "halted"  # stopped by the Control Room


class ScanTriggerRequest(Contract):
    manifest_id: str
    mode: ScanMode = ScanMode.PASSIVE
    twin_snapshot: str | None = Field(default=None, description="Snapshot file name when mode is 'twin'.")

    @model_validator(mode="after")
    def _twin(self) -> ScanTriggerRequest:
        if (self.mode is ScanMode.TWIN) != (self.twin_snapshot is not None):
            raise ValueError("twin_snapshot is required for mode 'twin' and only allowed there")
        return self


class ScanRecord(Contract):
    scan_id: str
    manifest_id: str
    mode: ScanMode
    status: ScanStatus
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    observation_count: int = 0
    error: str | None = None


# ---------------------------------------------------------------------------
# Control Room
# ---------------------------------------------------------------------------


class HaltRequest(Contract):
    reason: str = Field(min_length=3)
    requested_by: str = Field(min_length=1)


class ResumeRequest(Contract):
    requested_by: str = Field(min_length=1)


class ControlRoomState(Contract):
    halted: bool
    reason: str | None = None
    requested_by: str | None = None
    changed_at: AwareDatetime | None = None
    halted_scans: list[str] = Field(default_factory=list)
    revoked_inference_calls: int = 0
