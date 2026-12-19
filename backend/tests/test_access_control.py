"""Role-based access control on the v1 API (roadmap safety-and-governance gate).

Covers the two roles, the operator-over-analyst ordering, the open-mode
behaviour the demo and the rest of this suite rely on, the production
refusal, and the audit attribution that makes a manifest upload traceable to
a person rather than to "api".
"""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from starlette.datastructures import State

from app.config import get_settings
from app.layer0_governance.access import (
    ANONYMOUS,
    AccessConfigError,
    Principal,
    Role,
    check_startup,
    parse_tokens,
    require_analyst,
    require_operator,
)
from app.main import app

OPERATOR_TOKEN = "operator-token-value"
ANALYST_TOKEN = "analyst-token-value"
TOKENS = f"asha:operator:{OPERATOR_TOKEN},ravi:analyst:{ANALYST_TOKEN}"


@pytest.fixture(autouse=True)
def _clear_settings_cache():
    """get_settings is lru_cached; each test needs its own configuration."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def configure(monkeypatch, *, tokens: str = "", app_env: str = "dev") -> None:
    """Set the real environment variables, so the settings path under test is the real one."""
    monkeypatch.setenv("API_TOKENS", tokens)
    monkeypatch.setenv("APP_ENV", app_env)
    get_settings.cache_clear()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Token parsing
# ---------------------------------------------------------------------------


def test_tokens_parse_into_named_principals():
    principals = parse_tokens(TOKENS)
    assert principals[OPERATOR_TOKEN] == Principal("asha", Role.OPERATOR, authenticated=True)
    assert principals[ANALYST_TOKEN].audit_actor == "ravi:analyst"
    assert parse_tokens("") == {}
    assert parse_tokens("  ,  ") == {}


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("asha:operator", "must be 'name:role:token'"),
        ("asha:operator:tok:extra", "must be 'name:role:token'"),
        ("asha:admin:tok", "unknown role"),
        (":operator:tok", "non-empty name and token"),
        ("asha:operator:", "non-empty name and token"),
        ("asha:operator:same,ravi:analyst:same", "reuses one token"),
    ],
)
def test_malformed_token_configuration_is_rejected(raw, expected):
    """Serving with a credential the operator thinks exists is worse than not starting."""
    with pytest.raises(AccessConfigError, match=expected):
        parse_tokens(raw)


# ---------------------------------------------------------------------------
# Role ordering
# ---------------------------------------------------------------------------


def test_operator_satisfies_analyst_but_not_the_reverse():
    operator = Principal("asha", Role.OPERATOR, authenticated=True)
    analyst = Principal("ravi", Role.ANALYST, authenticated=True)
    assert operator.can(Role.ANALYST) and operator.can(Role.OPERATOR)
    assert analyst.can(Role.ANALYST)
    assert not analyst.can(Role.OPERATOR)


# ---------------------------------------------------------------------------
# Enforcement on a minimal app, so the dependency is tested on its own
# ---------------------------------------------------------------------------


def guarded_app() -> TestClient:
    probe = FastAPI()

    @probe.get("/read")
    def read(principal: Principal = Depends(require_analyst)):
        return {"actor": principal.audit_actor}

    @probe.post("/write")
    def write(principal: Principal = Depends(require_operator)):
        return {"actor": principal.audit_actor}

    return TestClient(probe)


def test_roles_are_enforced_per_endpoint(monkeypatch):
    configure(monkeypatch, tokens=TOKENS)
    client = guarded_app()

    assert client.get("/read", headers=bearer(ANALYST_TOKEN)).json() == {"actor": "ravi:analyst"}
    assert client.get("/read", headers=bearer(OPERATOR_TOKEN)).json() == {"actor": "asha:operator"}
    assert client.post("/write", headers=bearer(OPERATOR_TOKEN)).json() == {"actor": "asha:operator"}

    forbidden = client.post("/write", headers=bearer(ANALYST_TOKEN))
    assert forbidden.status_code == 403
    assert "operator role" in forbidden.json()["detail"]


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Bearer wrong-token"}, {"Authorization": OPERATOR_TOKEN},
     {"Authorization": "Basic " + OPERATOR_TOKEN}, {"Authorization": "Bearer "}],
    ids=["none", "wrong", "no-scheme", "wrong-scheme", "empty"],
)
def test_missing_or_bad_credentials_are_401_with_a_challenge(monkeypatch, headers):
    configure(monkeypatch, tokens=TOKENS)
    response = guarded_app().get("/read", headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Bearer")


# ---------------------------------------------------------------------------
# Open mode and the production refusal
# ---------------------------------------------------------------------------


def test_open_mode_outside_prod_attributes_requests_to_anonymous(monkeypatch):
    """No tokens in dev: the demo and the rest of this suite keep working."""
    configure(monkeypatch, tokens="", app_env="dev")
    client = guarded_app()
    assert client.get("/read").json() == {"actor": "anonymous:operator"}
    assert client.post("/write").json() == {"actor": ANONYMOUS.audit_actor}
    assert ANONYMOUS.authenticated is False


def test_open_mode_logs_a_warning_at_startup(monkeypatch, caplog):
    configure(monkeypatch, tokens="", app_env="demo")
    with caplog.at_level("WARNING"):
        check_startup(get_settings())
    assert "access control is OFF" in caplog.text


def test_production_without_tokens_refuses_to_start(monkeypatch):
    configure(monkeypatch, tokens="", app_env="prod")
    with pytest.raises(AccessConfigError, match="refusing to start"):
        check_startup(get_settings())


def test_production_without_tokens_serves_503_not_open(monkeypatch):
    """Backstop if startup validation is ever bypassed: closed, never open."""
    configure(monkeypatch, tokens="", app_env="prod")
    assert guarded_app().get("/read").status_code == 503


def test_production_with_tokens_starts(monkeypatch):
    configure(monkeypatch, tokens=TOKENS, app_env="prod")
    check_startup(get_settings())  # does not raise


# ---------------------------------------------------------------------------
# Wiring on the real application
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method, path",
    [
        ("post", "/api/v1/scope/manifest"),
        # Signs a short-lived scope and launches a passive scan against real domains.
        ("post", "/api/v1/scope/seed"),
        ("post", "/api/v1/scans/trigger"),
        ("post", "/api/v1/control-room/halt"),
        ("post", "/api/v1/control-room/resume"),
    ],
)
def test_state_changing_routes_reject_an_analyst(monkeypatch, method, path):
    configure(monkeypatch, tokens=TOKENS)
    monkeypatch.setattr(app, "state", State({}))
    client = TestClient(app)
    assert getattr(client, method)(path, json={}, headers=bearer(ANALYST_TOKEN)).status_code == 403
    # Unauthenticated is rejected before any body validation.
    assert getattr(client, method)(path, json={}).status_code == 401


@pytest.mark.parametrize(
    "path",
    ["/api/v1/findings", "/api/v1/graph/subgraph", "/api/v1/drift/diff",
     "/api/v1/overview", "/api/v1/control-room", "/api/v1/scans/schedule"],
)
def test_read_routes_require_a_credential(monkeypatch, path):
    configure(monkeypatch, tokens=TOKENS)
    monkeypatch.setattr(app, "state", State({}))
    assert TestClient(app).get(path).status_code == 401


def test_healthz_stays_open_for_probes(monkeypatch):
    """A liveness probe should not need a bank credential."""
    configure(monkeypatch, tokens=TOKENS)

    class Dead:
        def ping(self):
            raise RuntimeError("down")

    monkeypatch.setattr(app, "state", State({"graph": Dead(), "store": Dead()}))
    response = TestClient(app).get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
