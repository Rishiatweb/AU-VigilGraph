"""Manifest-gated, read-only HTTP client (Layer 0).

Every outbound HTTP request from a collector goes through ``HttpGuard.fetch``.
It enforces, before every request and every redirect hop:

* the Control Room halt flag and the manifest's validity window (re-checked after
  any rate-limit wait, so a manifest that expires mid-scan stops the scan);
* method is GET or HEAD (and in the manifest's ``allowed_methods``);
* scheme is http or https, with no credentials in the URL;
* the host is authorised for verification by the signed manifest;
* a per-host rate limit (``max_requests_per_host_per_minute``);
* optionally, an address check (``AddressPolicy``): the host must resolve only to
  public addresses or to addresses inside the manifest's CIDRs, so a scoped name
  that points at loopback or an internal network is never contacted.

Redirects are never followed automatically. Each ``Location`` is resolved and
re-checked; an out-of-scope hop stops the chain before any connection is made.
The address check resolves the name before httpx connects, and httpx resolves it again,
so a name that changes its answer within that window (DNS rebinding) is not fully
covered here. The TLS auditor connects to the checked address itself and is fully
pinned. Response bodies are capped. No cookies, credentials or request bodies are sent:
the Cookie header is stripped from every request and the cookie jar is cleared
after every response, so a Set-Cookie can never be replayed.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import anyio
import httpx

from app.schemas import utcnow

from .control_room import ControlRoom
from .manifest import ManifestError, Scope

USER_AGENT = "AU-VigilGraph-verifier/0.1 (authorised non-intrusive verification)"
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 10.0
_REDIRECT_CODES = {301, 302, 303, 307, 308}


class GuardError(Exception):
    """Base class: the request was refused before any connection was made."""


class MethodNotAllowedError(GuardError):
    pass


class OutOfScopeError(GuardError):
    pass


class OutOfScopeRedirectError(OutOfScopeError):
    """A redirect pointed outside the manifest. ``target`` and ``chain`` say where, for evidence."""

    def __init__(self, message: str, *, target: str = "", chain: list[str] | None = None) -> None:
        super().__init__(message)
        self.target = target
        self.chain = list(chain or [])


class UnsafeAddressError(OutOfScopeError):
    """The host resolves to a non-public address outside the manifest's CIDRs."""


class UnresolvableHostError(GuardError):
    """The host does not resolve; nothing was contacted."""


class TooManyRedirectsError(GuardError):
    pass


class ManifestExpiredError(GuardError):
    pass


@dataclass(frozen=True)
class GuardEvent:
    """Audit record for every allowed or refused request."""

    action: str  # "allowed" | "refused" | "throttled"
    method: str
    url: str
    reason: str | None = None


@dataclass
class GuardedResponse:
    url: str  # final URL after redirects
    status_code: int
    headers: dict[str, str]
    body: bytes
    truncated: bool
    redirect_chain: list[str] = field(default_factory=list)
    #: Every header line in order, repeats kept (``headers`` joins repeated ones).
    header_items: list[tuple[str, str]] = field(default_factory=list)


class HostRateLimiter:
    """Sliding one-minute window per host. ``acquire`` waits until a slot is free."""

    def __init__(
        self,
        per_minute: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[Any]] = anyio.sleep,
    ) -> None:
        self.per_minute = per_minute
        self._clock = clock
        self._sleep = sleep
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def wait_time(self, host: str) -> float:
        now = self._clock()
        hits = self._hits[host]
        while hits and now - hits[0] >= 60.0:
            hits.popleft()
        return 0.0 if len(hits) < self.per_minute else 60.0 - (now - hits[0])

    async def acquire(self, host: str) -> float:
        waited = 0.0
        while (delay := self.wait_time(host)) > 0:
            await self._sleep(delay)
            waited += delay
        self._hits[host].append(self._clock())
        return waited


Resolver = Callable[[str, int], Awaitable[list[str]]]


async def system_resolver(host: str, port: int) -> list[str]:
    """All addresses ``host`` resolves to (IPv4 and IPv6), via the operating system."""
    infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]).split("%")[0] for info in infos})


class AddressPolicy:
    """Decides which resolved addresses of a scoped host may be contacted.

    Public (globally routable) addresses are allowed: the manifest authorises the name.
    Anything else (loopback, RFC 1918, link-local, documentation ranges, ...) is allowed
    only inside the manifest's own ``cidrs`` or ``verification_cidrs``. Returns the allowed
    addresses, IPv4 first, so callers can connect to a checked address.
    """

    def __init__(self, scope: Scope, resolver: Resolver = system_resolver) -> None:
        self.scope = scope
        self._resolver = resolver
        self._networks = [ipaddress.ip_network(c) for c in
                          (*scope.manifest.cidrs, *scope.manifest.verification_cidrs)]

    def allowed(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        return ip.is_global or any(ip in net for net in self._networks if net.version == ip.version)

    async def resolve(self, host: str, port: int = 443) -> list[str]:
        literal = host.strip("[]")
        try:
            addresses = [str(ipaddress.ip_address(literal))]
        except ValueError:
            try:
                addresses = await self._resolver(host, port)
            except (OSError, socket.gaierror) as exc:
                raise UnresolvableHostError(f"{host!r} does not resolve: {exc}") from exc
        if not addresses:
            raise UnresolvableHostError(f"{host!r} has no addresses")
        allowed = [a for a in addresses if self.allowed(a)]
        if not allowed:
            raise UnsafeAddressError(
                f"{host!r} resolves only to non-public addresses outside the manifest: {', '.join(addresses)}"
            )
        return sorted(allowed, key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))


class HttpGuard:
    def __init__(
        self,
        scope: Scope,
        control_room: ControlRoom,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        rate_limiter: HostRateLimiter | None = None,
        on_event: Callable[[GuardEvent], None] | None = None,
        now: Callable[[], datetime] = utcnow,
        address_policy: AddressPolicy | None = None,
        verify_tls: bool = True,
    ) -> None:
        """``address_policy``: check every hop's resolved addresses before connecting.
        ``verify_tls=False`` reads pages behind invalid certificates (the TLS auditor
        reports certificate problems separately); nothing is ever sent but GET/HEAD."""
        self.scope = scope
        self.address_policy = address_policy
        self._now = now
        self.control_room = control_room
        self.rate_limiter = rate_limiter or HostRateLimiter(scope.manifest.max_requests_per_host_per_minute)
        self._on_event = on_event or (lambda _e: None)
        self._client = httpx.AsyncClient(
            transport=transport,
            follow_redirects=False,
            verify=verify_tls,
            timeout=TIMEOUT_SECONDS,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            trust_env=False,  # never pick up proxy credentials or netrc from the environment
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> HttpGuard:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    # -- checks ------------------------------------------------------------

    def _refuse(self, exc: GuardError, method: str, url: str) -> GuardError:
        self._on_event(GuardEvent("refused", method, url, str(exc)))
        return exc

    def _check_live(self, method: str, url: str) -> None:
        """Conditions that can change while we wait: halt flag and manifest validity."""
        self.control_room.check()
        try:
            self.scope.check_valid(self._now())
        except ManifestError as exc:
            raise self._refuse(ManifestExpiredError(str(exc)), method, url) from exc

    def _check(self, method: str, url: str, *, redirect: bool, chain: list[str] | None = None) -> str:
        """Validate one hop. Returns the host. Raises GuardError (or HaltedError)."""
        self._check_live(method, url)
        if method not in ("GET", "HEAD") or not self.scope.allows_method(method):
            raise self._refuse(MethodNotAllowedError(f"method {method} is not allowed"), method, url)
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise self._refuse(OutOfScopeError(f"scheme {parts.scheme!r} is not allowed"), method, url)
        if parts.username or parts.password:
            raise self._refuse(OutOfScopeError("credentials in URL are not allowed"), method, url)
        host = parts.hostname or ""
        if not self.scope.allows_verification(host):
            if redirect:
                error: GuardError = OutOfScopeRedirectError(
                    f"redirect target {host!r} is not in the signed manifest", target=url, chain=chain)
            else:
                error = OutOfScopeError(f"host {host!r} is not in the signed manifest")
            raise self._refuse(error, method, url)
        return host

    async def _check_address(self, method: str, url: str, host: str) -> None:
        if self.address_policy is None:
            return
        port = urlsplit(url).port or (443 if url.startswith("https") else 80)
        try:
            await self.address_policy.resolve(host, port)
        except GuardError as exc:
            raise self._refuse(exc, method, url) from exc

    # -- request -----------------------------------------------------------

    async def fetch(self, url: str, method: str = "GET") -> GuardedResponse:
        method = method.upper()
        chain: list[str] = []
        current = url
        for hop in range(MAX_REDIRECTS + 1):
            host = self._check(method, current, redirect=hop > 0, chain=chain)
            await self._check_address(method, current, host)
            waited = await self.rate_limiter.acquire(host)
            if waited:
                self._on_event(GuardEvent("throttled", method, current, f"waited {waited:.1f}s"))
            self._check_live(method, current)  # a halt or expiry may have arrived while throttled
            self._on_event(GuardEvent("allowed", method, current))

            body, truncated, response = await self._send(method, current)
            location = response.headers.get("location")
            if response.status_code in _REDIRECT_CODES and location:
                chain.append(current)
                current = urljoin(current, location)
                continue
            return GuardedResponse(
                url=current,
                status_code=response.status_code,
                headers=dict(response.headers),
                body=body,
                truncated=truncated,
                redirect_chain=chain,
                header_items=list(response.headers.multi_items()),
            )
        raise self._refuse(TooManyRedirectsError(f"more than {MAX_REDIRECTS} redirects"), method, current)

    async def _send(self, method: str, url: str) -> tuple[bytes, bool, httpx.Response]:
        request = self._client.build_request(method, url)
        request.headers.pop("cookie", None)
        self._client.cookies.clear()
        response = await self._client.send(request, stream=True)
        try:
            chunks: list[bytes] = []
            size = 0
            truncated = False
            if method != "HEAD":
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_BODY_BYTES:
                        chunks.append(chunk[: MAX_BODY_BYTES - (size - len(chunk))])
                        truncated = True
                        break
                    chunks.append(chunk)
            return b"".join(chunks), truncated, response
        finally:
            await response.aclose()
            self._client.cookies.clear()
