"""Signed target manifest: signing, verification and scope decisions (Layer 0).

A manifest is trusted only when all of these hold:

1. it is signed with Ed25519 by a key in the configured trusted-key set
   (a manifest that carries its own key proves nothing on its own);
2. the signature covers the canonical JSON of the manifest;
3. the current time is inside ``issued_at`` .. ``expires_at``.

``Scope`` then answers the two questions every worker asks:

* ``allows_passive(host)``: may public sources be queried about this host?
* ``allows_verification(host)``: may we open a TLS handshake or send GET/HEAD to it?
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.schemas import ScopeManifest, SignedManifest, utcnow
from app.schemas.nodes import normalise_hostname


class ManifestError(Exception):
    """The manifest is untrusted, invalid or outside its validity window."""


# ---------------------------------------------------------------------------
# Keys and signatures
# ---------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def generate_keypair() -> tuple[str, str]:
    """Return (private_key_b64, public_key_b64) as raw 32-byte Ed25519 keys."""
    private = Ed25519PrivateKey.generate()
    raw_private = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    raw_public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _b64(raw_private), _b64(raw_public)


def sign_manifest(manifest: ScopeManifest, private_key_b64: str) -> SignedManifest:
    private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64))
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    signature = private.sign(manifest.signing_payload())
    return SignedManifest(manifest=manifest, public_key=_b64(public), signature=_b64(signature))


def manifest_sha256(signed: SignedManifest) -> str:
    """Digest of the signed payload; recorded with every scan for audit."""
    return hashlib.sha256(signed.manifest.signing_payload()).hexdigest()


def verify_manifest(
    signed: SignedManifest, trusted_public_keys: Iterable[str], *, now: datetime | None = None
) -> ScopeManifest:
    """Return the manifest if it is trusted, signed and currently valid; raise ManifestError otherwise."""
    trusted = {k.strip() for k in trusted_public_keys if k and k.strip()}
    if not trusted:
        raise ManifestError("no trusted manifest signing keys are configured")
    if signed.public_key not in trusted:
        raise ManifestError("manifest is signed by an untrusted key")
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(signed.public_key, validate=True))
        key.verify(base64.b64decode(signed.signature, validate=True), signed.manifest.signing_payload())
    except (InvalidSignature, ValueError) as exc:
        raise ManifestError("manifest signature is invalid") from exc

    moment = now or utcnow()
    m = signed.manifest
    if moment < m.issued_at:
        raise ManifestError(f"manifest is not valid until {m.issued_at.isoformat()}")
    if moment >= m.expires_at:
        raise ManifestError(f"manifest expired at {m.expires_at.isoformat()}")
    return m


# ---------------------------------------------------------------------------
# Scope decisions
# ---------------------------------------------------------------------------


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _as_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


@dataclass(frozen=True)
class Scope:
    """Scope decisions for one verified manifest. Build it only from ``verify_manifest`` output."""

    manifest: ScopeManifest

    def _in(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, cidrs: list[str]) -> bool:
        return any(ip in ipaddress.ip_network(c) for c in cidrs)

    def check_valid(self, now: datetime | None = None) -> None:
        """Raise ManifestError if the manifest is not valid at ``now``. Call before every outbound action."""
        moment = now or utcnow()
        if not self.manifest.is_valid_at(moment):
            raise ManifestError(
                f"manifest {self.manifest.manifest_id} is not valid at {moment.isoformat()} "
                f"(valid {self.manifest.issued_at.isoformat()} to {self.manifest.expires_at.isoformat()})"
            )

    def allows_passive(self, host: str) -> bool:
        """Public-source lookups (CT logs, passive DNS, RDAP) about ``host``."""
        ip = _as_ip(host)
        if ip is not None:
            return self._in(ip, self.manifest.cidrs)
        try:
            name = normalise_hostname(host)
        except ValueError:
            return False
        return any(_under(name, d) for d in self.manifest.root_domains)

    def allows_verification(self, host: str) -> bool:
        """Active non-intrusive contact (TLS handshake, GET/HEAD) with ``host``.

        Hostnames must be listed exactly in ``verification_hosts`` or sit at or under a
        ``verification_domains`` entry. IP literals must fall inside ``verification_cidrs``;
        passive ``cidrs`` alone never authorise contact. Wildcards are never accepted.
        """
        if not host or "*" in host:
            return False
        ip = _as_ip(host)
        if ip is not None:
            return self._in(ip, self.manifest.verification_cidrs)
        try:
            name = normalise_hostname(host)
        except ValueError:
            return False
        if name in self.manifest.verification_hosts:
            return True
        return any(_under(name, d) for d in self.manifest.verification_domains)

    def allows_method(self, method: str) -> bool:
        return method.upper() in self.manifest.allowed_methods
