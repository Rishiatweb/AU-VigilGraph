"""TLS handshake and post-quantum readiness audit (#8, part 3).

Active, non-intrusive: for each manifest-authorised host it opens at most three TLS
connections to port 443 and sends no application data.

1. A normal handshake with certificate verification, to read the protocol version,
   cipher and served certificate and to learn whether the certificate validates
   for the host name.
2. If verification fails, the same handshake without verification (and with legacy
   protocols allowed), so an expired, self-signed or mismatched certificate is still
   read and reported instead of being lost.
3. A probe with ``openssl s_client -groups X25519MLKEM768 -tls1_3``. Only the hybrid
   ML-KEM group is offered, so the server either negotiates it or refuses.

PQC verdicts follow one rule: **unknown stays unknown**. ``hybrid_pqc`` needs a
completed handshake on the ML-KEM group. ``classical_only`` needs positive evidence
that the server cannot use it: its best protocol is below TLS 1.3 (ML-KEM key
exchange requires TLS 1.3), or it answered the ML-KEM-only offer with a handshake
alert while the classical TLS 1.3 handshake to the same address and name succeeded.
Timeouts, resets, a missing or too-old OpenSSL, or output we cannot read give
``unknown`` with a reason, and an unknown result never overwrites a known one in the
graph (it is simply not asserted).

Safety: every connection rechecks the Control Room halt and the manifest window,
takes a slot from the shared per-host rate limiter and is reported to ``on_event``
for the audit log. The host is resolved once through ``AddressPolicy`` and every
connection, including the OpenSSL probe, goes to that checked address with the host
name as SNI, so DNS rebinding cannot redirect a probe to an internal address.

Raw outcomes (resolution, handshakes, OpenSSL output, served certificate) are
recorded per host, so ``replay`` reproduces the same observations offline.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any

import anyio

from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.http_guard import (
    AddressPolicy,
    GuardError,
    GuardEvent,
    HostRateLimiter,
    ManifestExpiredError,
)
from app.layer0_governance.manifest import ManifestError, Scope
from app.schemas import EdgeType, NodeLabel, Observation, Source, utcnow
from app.schemas.nodes import PqcStatus

from .base import ObservationFactory, Recorder, SourceMode

PQC_GROUP = "X25519MLKEM768"
MIN_OPENSSL = (3, 5)  # first OpenSSL release with ML-KEM hybrid groups
PORT = 443
CONNECT_TIMEOUT = 5.0
HANDSHAKE_TIMEOUT = 10.0
PROBE_TIMEOUT = 15.0
MAX_CAPTURE = 8 * 1024  # bytes of OpenSSL stdout/stderr kept as evidence
WEAK_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
#: TLS alerts a server sends when it cannot agree on the offered parameters:
#: handshake_failure, illegal_parameter, protocol_version, insufficient_security.
REJECTION_ALERTS = frozenset({40, 47, 70, 71})
CONF_TLS = 0.95


# ---------------------------------------------------------------------------
# Handshake (blocking; run in a worker thread)
# ---------------------------------------------------------------------------


def _verified_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def _legacy_context() -> ssl.SSLContext:
    """No verification and the widest protocol range the local OpenSSL allows."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():  # deliberately allowing old protocols, to report them
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass  # the local build refuses legacy settings; keep its defaults
    return ctx


def tls_handshake(host: str, ip: str, port: int = PORT, *, verify: bool) -> dict[str, Any]:
    """One TLS handshake to ``ip`` with SNI ``host``. Never raises; the outcome is data."""
    ctx = _verified_context() if verify else _legacy_context()
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as sock:
            sock.settimeout(HANDSHAKE_TIMEOUT)
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher()
                return {
                    "ok": True,
                    "verify": verify,
                    "tls_version": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "cert_der_b64": base64.b64encode(der).decode("ascii") if der else None,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "verify": verify, "stage": "verify",
                "error": exc.verify_message or str(exc), "verify_code": exc.verify_code}
    except ssl.SSLError as exc:
        return {"ok": False, "verify": verify, "stage": "tls", "error": f"{exc.reason or exc}"}
    except (TimeoutError, socket.timeout):
        return {"ok": False, "verify": verify, "stage": "connect", "error": "timeout"}
    except OSError as exc:
        return {"ok": False, "verify": verify, "stage": "connect", "error": exc.strerror or str(exc)}


# ---------------------------------------------------------------------------
# OpenSSL probe
# ---------------------------------------------------------------------------


def _parse_openssl_version(text: str) -> tuple[int, int] | None:
    match = re.match(r"\s*OpenSSL\s+(\d+)\.(\d+)", text)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _probe_env() -> dict[str, str]:
    """The caller's environment without OPENSSL_CONF: a stale config path (common on
    Windows installs that ship their own OpenSSL) must not change the probe."""
    return {k: v for k, v in os.environ.items() if k.upper() != "OPENSSL_CONF"}


def _cap(data: bytes) -> str:
    return data[:MAX_CAPTURE].decode("utf-8", errors="replace")


class OpenSslProbe:
    """Runs the ML-KEM-only handshake with the OpenSSL command line tool."""

    def __init__(self, binary: str | None = None) -> None:
        self.binary = binary or shutil.which("openssl")
        self._version: str | None = None
        self._checked = False

    def version(self) -> str | None:
        """``openssl version`` output, or None if the tool cannot run."""
        if not self._checked:
            self._checked = True
            if self.binary:
                try:
                    done = subprocess.run([self.binary, "version"], capture_output=True, timeout=10,
                                          env=_probe_env(), check=False)
                    self._version = _cap(done.stdout).strip() or None
                except (OSError, subprocess.SubprocessError):
                    self._version = None
        return self._version

    def unavailable_reason(self) -> str | None:
        version = self.version()
        if version is None:
            return "openssl_not_available"
        parsed = _parse_openssl_version(version)
        if parsed is None or parsed < MIN_OPENSSL:
            return "openssl_lacks_mlkem"  # LibreSSL, or OpenSSL older than 3.5
        return None

    @staticmethod
    def command(binary: str, host: str, ip: str, port: int = PORT) -> list[str]:
        target = f"[{ip}]:{port}" if ipaddress.ip_address(ip).version == 6 else f"{ip}:{port}"
        return [binary, "s_client", "-connect", target, "-servername", host,
                "-groups", PQC_GROUP, "-tls1_3", "-brief"]

    async def run(self, host: str, ip: str, port: int = PORT) -> dict[str, Any]:
        reason = self.unavailable_reason()
        if reason:
            return {"ran": False, "reason": reason, "openssl_version": self.version()}
        assert self.binary is not None
        cmd = self.command(self.binary, host, ip, port)
        result: dict[str, Any] = {"ran": True, "openssl_version": self.version(), "command": cmd[1:]}
        try:
            with anyio.fail_after(PROBE_TIMEOUT):
                done = await anyio.run_process(cmd, input=b"", check=False, env=_probe_env())
        except TimeoutError:
            return {**result, "timed_out": True}
        except OSError as exc:
            return {"ran": False, "reason": f"openssl_failed_to_start: {exc}", "openssl_version": self.version()}
        return {**result, "timed_out": False, "returncode": done.returncode,
                "stdout": _cap(done.stdout), "stderr": _cap(done.stderr)}


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PqcVerdict:
    status: PqcStatus
    group: str | None
    reason: str


_GROUP_LINE = re.compile(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)|(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_-]+)")
_ALERT = re.compile(r"alert number (\d+)", re.I)


def pqc_verdict(record: dict[str, Any]) -> PqcVerdict:
    """Decide PQC readiness from one host's raw record (see module docstring for the rules)."""
    handshake = served_handshake(record)
    if handshake is None:
        return PqcVerdict(PqcStatus.UNKNOWN, None, "no_tls_handshake")
    version = handshake.get("tls_version")
    if version and version != "TLSv1.3":
        return PqcVerdict(PqcStatus.CLASSICAL_ONLY, None, f"max_protocol_{version}")
    probe = record.get("probe") or {}
    if not probe.get("ran"):
        return PqcVerdict(PqcStatus.UNKNOWN, None, probe.get("reason") or "probe_not_run")
    if probe.get("timed_out"):
        return PqcVerdict(PqcStatus.UNKNOWN, None, "probe_timeout")
    out = f"{probe.get('stdout', '')}\n{probe.get('stderr', '')}"
    if "SSL_CONF_cmd(-groups" in out:
        return PqcVerdict(PqcStatus.UNKNOWN, None, "openssl_lacks_mlkem")
    match = _GROUP_LINE.search(out)
    group = (match.group(1) or match.group(2)) if match else None
    if probe.get("returncode") == 0 and "CONNECTION ESTABLISHED" in out:
        if group and "MLKEM" in group.upper():
            return PqcVerdict(PqcStatus.HYBRID_PQC, group, "mlkem_group_negotiated")
        if group:
            return PqcVerdict(PqcStatus.CLASSICAL_ONLY, group, "classical_group_negotiated")
        return PqcVerdict(PqcStatus.UNKNOWN, None, "group_not_reported")
    alert = _ALERT.search(out)
    if alert and int(alert.group(1)) in REJECTION_ALERTS and version == "TLSv1.3":
        # Same address, same SNI, classical TLS 1.3 worked: the offered group is what failed.
        return PqcVerdict(PqcStatus.CLASSICAL_ONLY, None, f"mlkem_offer_rejected_alert_{alert.group(1)}")
    return PqcVerdict(PqcStatus.UNKNOWN, None, "probe_failed")


def served_handshake(record: dict[str, Any]) -> dict[str, Any] | None:
    """The successful handshake in a record (verified first, else the unverified retry)."""
    for key in ("handshake", "handshake_unverified"):
        hs = record.get(key)
        if hs and hs.get("ok"):
            return hs
    return None


# ---------------------------------------------------------------------------
# Auditor
# ---------------------------------------------------------------------------


@dataclass
class TlsStats:
    hosts: int = 0
    handshakes: int = 0
    pqc: dict[str, int] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)


class TlsAuditor:
    def __init__(
        self,
        scope: Scope,
        room: ControlRoom,
        limiter: HostRateLimiter,
        address_policy: AddressPolicy,
        mode: SourceMode = SourceMode.LIVE,
        folder: Path | None = None,
        *,
        probe: OpenSslProbe | None = None,
        handshake: Callable[..., dict[str, Any]] = tls_handshake,
        on_event: Callable[[GuardEvent], None] | None = None,
        now: Callable[[], datetime] = utcnow,
        port: int = PORT,
    ) -> None:
        self.port = port
        self.scope, self.room, self.limiter, self.address_policy = scope, room, limiter, address_policy
        self.recorder = Recorder(folder / "tls" if folder else None, mode)
        self.probe = probe or OpenSslProbe()
        self._handshake = handshake
        self._on_event = on_event or (lambda _e: None)
        self._now = now
        self.stats = TlsStats()

    def _check_live(self, url: str) -> None:
        self.room.check()
        try:
            self.scope.check_valid(self._now())
        except ManifestError as exc:
            self._on_event(GuardEvent("refused", "TLS", url, str(exc)))
            raise ManifestExpiredError(str(exc)) from exc

    async def _slot(self, host: str, url: str) -> None:
        """Rate limit, then recheck halt and validity (they may change while waiting)."""
        self._check_live(url)
        waited = await self.limiter.acquire(host)
        if waited:
            self._on_event(GuardEvent("throttled", "TLS", url, f"waited {waited:.1f}s"))
        self._check_live(url)
        self._on_event(GuardEvent("allowed", "TLS", url))

    async def _live(self, host: str) -> str:
        url = f"tls://{host}:{self.port}"
        record: dict[str, Any] = {"host": host, "port": self.port}
        self._check_live(url)
        try:
            addresses = await self.address_policy.resolve(host, self.port)
        except GuardError as exc:
            self._on_event(GuardEvent("refused", "TLS", url, str(exc)))
            return json.dumps({**record, "error": {"type": type(exc).__name__, "message": str(exc)}})
        ip = addresses[0]
        record.update(addresses=addresses, ip=ip)

        await self._slot(host, url)
        first = await anyio.to_thread.run_sync(partial(self._handshake, host, ip, self.port, verify=True))
        record["handshake"] = first
        if not first["ok"] and first.get("stage") in ("verify", "tls"):
            await self._slot(host, url)
            record["handshake_unverified"] = await anyio.to_thread.run_sync(
                partial(self._handshake, host, ip, self.port, verify=False))
        served = served_handshake(record)
        if served and served.get("tls_version") == "TLSv1.3":
            await self._slot(host, url)
            record["probe"] = await self.probe.run(host, ip, self.port)
        elif served:
            record["probe"] = {"ran": False, "reason": "not_needed_below_tls13"}
        return json.dumps(record, sort_keys=True)

    async def audit(self, host: str) -> dict[str, Any] | None:
        """Raw record for ``host`` (live, recorded or replayed). None if not authorised."""
        if not self.scope.allows_verification(host):
            self.stats.skipped.append(f"tls {host}: not authorised for verification")
            return None
        self.stats.hosts += 1
        text = await self.recorder.aget(f"{host}.json", lambda: self._live(host))
        record = json.loads(text)
        if "error" in record:
            self.stats.skipped.append(f"tls {host}: {record['error']['message']}")
        elif served_handshake(record) is None:
            hs = record.get("handshake") or {}
            self.stats.skipped.append(f"tls {host}: no handshake ({hs.get('stage')}: {hs.get('error')})")
        else:
            self.stats.handshakes += 1
            verdict = pqc_verdict(record)
            self.stats.pqc[verdict.status.value] = self.stats.pqc.get(verdict.status.value, 0) + 1
        return record


# ---------------------------------------------------------------------------
# Observations
# ---------------------------------------------------------------------------

_PQC_ORDER = {PqcStatus.CLASSICAL_ONLY: 0, PqcStatus.UNKNOWN: 1, PqcStatus.HYBRID_PQC: 2}


def tls_observations(
    f: ObservationFactory,
    records: dict[str, dict[str, Any]],
    host_label: Callable[[str], NodeLabel],
    parse_certificate: Callable[[str], dict[str, Any]],
) -> list[Observation]:
    """Per-host PROTECTED_BY edges to the served certificate, and certificate nodes.

    Endpoint facts (protocol, cipher, group, PQC status, validation) live on the
    host -> certificate edge, because one certificate can be served by different TLS
    stacks (CDN edge vs origin). The certificate node gets the weakest PQC status
    across the hosts that served it in this scan, and only when that is known.
    """
    out: list[Observation] = []
    by_cert: dict[str, list[tuple[str, PqcVerdict, dict[str, Any], dict[str, Any]]]] = {}
    for host in sorted(records):
        record = records[host]
        served = served_handshake(record)
        if not served or not served.get("cert_der_b64"):
            continue
        der = base64.b64decode(served["cert_der_b64"])
        parsed = parse_certificate(ssl.DER_cert_to_PEM_cert(der))
        verdict = pqc_verdict(record)
        verified = bool((record.get("handshake") or {}).get("ok"))
        attributes: dict[str, Any] = {
            "basis": "tls_handshake",
            "ip": record.get("ip"),
            "tls_version": served.get("tls_version"),
            "cipher": served.get("cipher"),
            "cert_valid_for_host": verified,
            "pqc_reason": verdict.reason,
        }
        if not verified:
            attributes["verify_error"] = (record.get("handshake") or {}).get("error")
        if served.get("tls_version") in WEAK_PROTOCOLS:
            attributes["weak_protocol"] = True
        if verdict.status is not PqcStatus.UNKNOWN:  # unknown is never asserted
            attributes["pqc_status"] = verdict.status.value
        if verdict.group:
            attributes["negotiated_group"] = verdict.group
        evidence = {"type": "tls_handshake", "payload": record, "source_url": f"tls://{host}:{record.get('port', PORT)}"}
        out.append(f.edge(Source.TLS, EdgeType.PROTECTED_BY, host_label(host), host, NodeLabel.TLS_CERTIFICATE,
                          parsed["fingerprint"],
                          {"protection_type": "tls",
                           "attributes": {k: v for k, v in attributes.items() if v is not None}},
                          evidence, CONF_TLS))
        by_cert.setdefault(parsed["fingerprint"], []).append((host, verdict, served, parsed))

    for fingerprint, served_by in sorted(by_cert.items()):
        parsed = served_by[0][3]
        props = dict(parsed["properties"])
        props.pop("pqc_status", None)
        weakest = min((v for _, v, _, _ in served_by), key=lambda v: _PQC_ORDER[v.status])
        if weakest.status is not PqcStatus.UNKNOWN:
            props["pqc_status"] = weakest.status.value
            groups = {v.group for _, v, _, _ in served_by}
            if weakest.status is PqcStatus.HYBRID_PQC and len(groups) == 1:
                props["negotiated_group"] = groups.pop()
        versions = {s.get("tls_version") for _, _, s, _ in served_by}
        if len(versions) == 1 and None not in versions:
            props["tls_version"] = versions.pop()
        evidence = {"type": "tls_certificate", "source_url": None, "payload": {
            "fingerprint_sha256": fingerprint,
            "cert_der_b64": served_by[0][2]["cert_der_b64"],
            "served_by": {h: {"pqc_status": v.status.value, "reason": v.reason, "tls_version": s.get("tls_version")}
                          for h, v, s, _ in served_by},
        }}
        out.append(f.node(Source.TLS, NodeLabel.TLS_CERTIFICATE, fingerprint, props, evidence, CONF_TLS))
    return out
