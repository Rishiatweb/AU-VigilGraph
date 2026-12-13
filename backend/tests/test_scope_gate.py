"""#5: signed scope, read-only methods, redirect re-validation and per-host throttling."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer0_governance.http_guard import (
    HostRateLimiter,
    HttpGuard,
    MethodNotAllowedError,
    OutOfScopeError,
    OutOfScopeRedirectError,
    ManifestExpiredError,
    TooManyRedirectsError,
)
from app.layer0_governance.manifest import (
    ManifestError,
    Scope,
    generate_keypair,
    manifest_sha256,
    sign_manifest,
    verify_manifest,
)
from app.schemas import ScopeManifest

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
PRIVATE, PUBLIC = generate_keypair()


@pytest.fixture
def anyio_backend():
    return "asyncio"


def manifest(**kw) -> ScopeManifest:
    data = dict(
        manifest_id="m-demo",
        organisation="FinBank Demo",
        root_domains=["finbank-demo.internal"],
        cidrs=["203.0.113.0/24"],
        verification_cidrs=["203.0.113.0/25"],
        verification_hosts=["portal.partner-demo.internal"],
        verification_domains=["finbank-demo.internal"],
        max_requests_per_host_per_minute=2,
        authorised_by="AUreka organisers",
        issued_at=NOW - timedelta(hours=1),
        expires_at=NOW + timedelta(days=7),
    )
    data.update(kw)
    return ScopeManifest.model_validate(data)


SCOPE = Scope(manifest())

# --- signature and validity window -----------------------------------------


def test_valid_manifest_verifies():
    signed = sign_manifest(manifest(), PRIVATE)
    assert verify_manifest(signed, [PUBLIC], now=NOW).manifest_id == "m-demo"
    assert len(manifest_sha256(signed)) == 64


def test_untrusted_key_rejected_even_if_self_consistent():
    other_private, other_public = generate_keypair()
    signed = sign_manifest(manifest(), other_private)
    with pytest.raises(ManifestError, match="untrusted"):
        verify_manifest(signed, [PUBLIC], now=NOW)


def test_no_trusted_keys_rejected():
    with pytest.raises(ManifestError, match="no trusted"):
        verify_manifest(sign_manifest(manifest(), PRIVATE), [], now=NOW)


def test_tampered_scope_rejected():
    signed = sign_manifest(manifest(), PRIVATE)
    widened = signed.model_copy(update={"manifest": manifest(verification_domains=["finbank-demo.internal", "attacker.example"])})
    with pytest.raises(ManifestError, match="signature"):
        verify_manifest(widened, [PUBLIC], now=NOW)


def test_garbage_signature_rejected():
    signed = sign_manifest(manifest(), PRIVATE).model_copy(update={"signature": "not-base64!"})
    with pytest.raises(ManifestError, match="signature"):
        verify_manifest(signed, [PUBLIC], now=NOW)


@pytest.mark.parametrize("now", [NOW - timedelta(hours=2), NOW + timedelta(days=7)])
def test_outside_validity_window_rejected(now):
    with pytest.raises(ManifestError):
        verify_manifest(sign_manifest(manifest(), PRIVATE), [PUBLIC], now=now)


# --- scope decisions --------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("finbank-demo.internal", True),
        ("uat-api.FinBank-Demo.internal.", True),
        ("portal.partner-demo.internal", True),  # exact host grant
        ("other.partner-demo.internal", False),  # exact grant does not cover siblings
        ("evilfinbank-demo.internal", False),  # suffix lookalike
        ("finbank-demo.internal.attacker.example", False),
        ("*.finbank-demo.internal", False),
        ("203.0.113.44", True),  # inside verification_cidrs
        ("203.0.113.200", False),  # passive cidrs only: no active contact
        ("198.51.100.1", False),
        ("", False),
    ],
)
def test_verification_scope(host, expected):
    assert SCOPE.allows_verification(host) is expected


def test_passive_scope_covers_root_domains_only():
    assert SCOPE.allows_passive("cdn.finbank-demo.internal")
    assert not SCOPE.allows_passive("portal.partner-demo.internal")
    assert SCOPE.allows_passive("203.0.113.200")


def test_passive_cidrs_alone_never_allow_ip_verification():
    passive_only = Scope(manifest(verification_cidrs=[]))
    assert passive_only.allows_passive("203.0.113.44")
    assert not passive_only.allows_verification("203.0.113.44")


def test_verification_cidrs_must_lie_inside_passive_cidrs():
    with pytest.raises(ValueError):
        manifest(verification_cidrs=["198.51.100.0/24"])


# --- request guard ----------------------------------------------------------


class Recorder:
    """Mock transport that records every request that actually reached the network layer."""

    def __init__(self, routes):
        self.routes = routes
        self.seen: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(f"{request.method} {request.url}")
        return self.routes.get(str(request.url), httpx.Response(404))


def guard(recorder, *, room=None, limiter=None, events=None, now=lambda: NOW, scope=SCOPE):
    return HttpGuard(
        scope,
        room or ControlRoom(),
        transport=httpx.MockTransport(recorder),
        rate_limiter=limiter,
        on_event=(events.append if events is not None else None),
        now=now,
    )


@pytest.mark.anyio
async def test_in_scope_get_and_head_allowed():
    rec = Recorder({"https://www.finbank-demo.internal/": httpx.Response(200, text="hello",
                                                                           headers={"server": "nginx"})})
    async with guard(rec) as g:
        r = await g.fetch("https://www.finbank-demo.internal/")
        h = await g.fetch("https://www.finbank-demo.internal/", method="head")
    assert (r.status_code, r.body, r.headers["server"]) == (200, b"hello", "nginx")
    assert h.body == b""
    assert rec.seen == ["GET https://www.finbank-demo.internal/", "HEAD https://www.finbank-demo.internal/"]


@pytest.mark.anyio
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def test_disallowed_method_refused_before_sending(method):
    rec, events = Recorder({}), []
    async with guard(rec, events=events) as g:
        with pytest.raises(MethodNotAllowedError):
            await g.fetch("https://www.finbank-demo.internal/login", method=method)
    assert rec.seen == []
    assert events[-1].action == "refused"


@pytest.mark.anyio
@pytest.mark.parametrize(
    "url",
    [
        "https://attacker.example/",
        "ftp://www.finbank-demo.internal/",
        "https://user:pass@www.finbank-demo.internal/",
        "https://198.51.100.1/",
    ],
)
async def test_out_of_scope_target_refused(url):
    rec = Recorder({})
    async with guard(rec) as g:
        with pytest.raises(OutOfScopeError):
            await g.fetch(url)
    assert rec.seen == []


@pytest.mark.anyio
async def test_out_of_scope_redirect_blocked_before_contact():
    rec, events = Recorder({
        "https://login.finbank-demo.internal/": httpx.Response(302, headers={"location": "https://sso.attacker.example/x"}),
    }), []
    async with guard(rec, events=events) as g:
        with pytest.raises(OutOfScopeRedirectError):
            await g.fetch("https://login.finbank-demo.internal/")
    assert rec.seen == ["GET https://login.finbank-demo.internal/"]
    assert "sso.attacker.example" in events[-1].url and events[-1].action == "refused"


@pytest.mark.anyio
async def test_relative_in_scope_redirect_followed():
    rec = Recorder({
        "http://www.finbank-demo.internal/": httpx.Response(301, headers={"location": "https://www.finbank-demo.internal/home"}),
        "https://www.finbank-demo.internal/home": httpx.Response(302, headers={"location": "/app"}),
        "https://www.finbank-demo.internal/app": httpx.Response(200, text="ok"),
    })
    async with guard(rec, limiter=HostRateLimiter(100)) as g:
        r = await g.fetch("http://www.finbank-demo.internal/")
    assert r.url == "https://www.finbank-demo.internal/app"
    assert r.redirect_chain == ["http://www.finbank-demo.internal/", "https://www.finbank-demo.internal/home"]


@pytest.mark.anyio
async def test_redirect_loop_stops():
    rec = Recorder({"https://a.finbank-demo.internal/": httpx.Response(302, headers={"location": "/"})})
    async with guard(rec, limiter=HostRateLimiter(100)) as g:
        with pytest.raises(TooManyRedirectsError):
            await g.fetch("https://a.finbank-demo.internal/")


@pytest.mark.anyio
async def test_control_room_halt_blocks_requests():
    room, rec = ControlRoom(), Recorder({})
    room.halt("demo kill switch", "analyst-1")
    async with guard(rec, room=room) as g:
        with pytest.raises(HaltedError):
            await g.fetch("https://www.finbank-demo.internal/")
    assert rec.seen == []


@pytest.mark.anyio
async def test_per_host_throttling_waits_for_window():
    clock = {"t": 0.0}
    slept: list[float] = []

    async def fake_sleep(seconds):
        slept.append(seconds)
        clock["t"] += seconds

    limiter = HostRateLimiter(2, clock=lambda: clock["t"], sleep=fake_sleep)
    rec, events = Recorder({}), []
    async with guard(rec, limiter=limiter, events=events) as g:
        for _ in range(3):
            await g.fetch("https://www.finbank-demo.internal/")
        await g.fetch("https://api.finbank-demo.internal/")  # other host: own budget
    assert slept == [60.0]
    assert [e.action for e in events].count("throttled") == 1
    assert len(rec.seen) == 4


@pytest.mark.anyio
async def test_large_body_truncated():
    big = b"x" * (2 * 1024 * 1024 + 10)
    rec = Recorder({"https://www.finbank-demo.internal/big.js": httpx.Response(200, content=big)})
    async with guard(rec) as g:
        r = await g.fetch("https://www.finbank-demo.internal/big.js")
    assert r.truncated and len(r.body) == 2 * 1024 * 1024


def test_committed_demo_manifest_verifies():
    from pathlib import Path

    from app.schemas import SignedManifest

    root = Path(__file__).resolve().parents[2] / "demo_twin"
    signed = SignedManifest.model_validate_json((root / "signed_manifest.json").read_text(encoding="utf-8"))
    trusted = (root / "manifest_signing_key.pub").read_text(encoding="utf-8").split()
    m = verify_manifest(signed, trusted, now=NOW)
    assert m.allowed_methods == ["GET", "HEAD"]
    assert Scope(m).allows_verification("uat-api.finbank-demo.internal")


@pytest.mark.anyio
async def test_manifest_expiring_during_throttle_wait_stops_request():
    clock = {"t": 0.0}
    times = {"now": NOW + timedelta(days=7) - timedelta(seconds=30)}  # 30 s before expiry

    async def fake_sleep(seconds):
        clock["t"] += seconds
        times["now"] += timedelta(seconds=seconds)

    limiter = HostRateLimiter(1, clock=lambda: clock["t"], sleep=fake_sleep)
    rec, events = Recorder({}), []
    async with guard(rec, limiter=limiter, events=events, now=lambda: times["now"]) as g:
        await g.fetch("https://www.finbank-demo.internal/")
        with pytest.raises(ManifestExpiredError):
            await g.fetch("https://www.finbank-demo.internal/")  # waits 60 s, manifest expires meanwhile
    assert len(rec.seen) == 1
    assert events[-1].action == "refused"


@pytest.mark.anyio
async def test_expired_manifest_checked_on_redirect_hop():
    times = {"now": NOW}

    def handler(request):
        times["now"] = NOW + timedelta(days=8)  # expires while the first response is in flight
        return httpx.Response(302, headers={"location": "/next"})

    async with guard(handler, limiter=HostRateLimiter(100), now=lambda: times["now"]) as g:
        with pytest.raises(ManifestExpiredError):
            await g.fetch("https://www.finbank-demo.internal/")


@pytest.mark.anyio
async def test_set_cookie_is_never_replayed():
    seen_cookies = []

    def handler(request):
        seen_cookies.append(request.headers.get("cookie"))
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/app", "set-cookie": "session=abc; Path=/"})
        return httpx.Response(200, headers={"set-cookie": "other=1; Path=/"})

    async with guard(handler, limiter=HostRateLimiter(100)) as g:
        await g.fetch("https://www.finbank-demo.internal/")
        await g.fetch("https://www.finbank-demo.internal/app")
        assert not g._client.cookies
    assert seen_cookies == [None, None, None]
