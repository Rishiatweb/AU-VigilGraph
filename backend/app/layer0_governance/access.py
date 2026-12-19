"""Role-based access control for the v1 API (Layer 0 governance).

The bank's roadmap lists access controls in its safety-and-governance
evaluation gate, alongside authorization enforcement, passive-first
collection, source provenance and auditability. The other four are enforced
elsewhere in this layer (``manifest.py``, ``http_guard.py``,
``control_room.py``); this module is the fifth.

Two roles, split by blast radius rather than by screen:

* ``analyst`` reads. Findings, evidence, the graph, drift, the overview, and
  the Control Room's current state.
* ``operator`` additionally changes what the system does to the outside world:
  uploads a signed manifest, triggers a scan, halts and resumes.

``operator`` satisfies an ``analyst`` requirement; the reverse is a 403. There
is deliberately no role that can read evidence but not know who it belongs to,
and no role between the two: a third role would need a reason, and there is
not one yet.

Configuration
-------------
``API_TOKENS`` holds ``name:role:token`` triples, comma-separated::

    API_TOKENS=asha:operator:s3cr3t-one,ravi:analyst:s3cr3t-two

``name`` lands in the audit log as the actor, so a manifest upload is
attributable to a person rather than to "api".

When ``API_TOKENS`` is empty:

* ``APP_ENV=prod`` refuses to serve. An unauthenticated production API is not
  a degraded mode, it is a different product.
* any other environment runs open, with every request attributed to the
  ``anonymous`` principal and a warning logged once at startup. This keeps the
  demo and the test suite working without credentials while leaving the
  enforcement path itself always compiled in and tested.

Tokens are compared with :func:`secrets.compare_digest`, and the configured
value is a ``SecretStr`` so it does not surface in settings repr or logs.
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from enum import StrEnum

from fastapi import Depends, HTTPException, Request

from app.config import Settings, get_settings

log = logging.getLogger(__name__)

#: Sent with a 401 so a client knows which scheme to use.
_CHALLENGE = {"WWW-Authenticate": 'Bearer realm="au-vigilgraph"'}


class Role(StrEnum):
    ANALYST = "analyst"
    OPERATOR = "operator"


#: Roles that satisfy a given requirement. Operator is a superset of analyst.
_SATISFIES: dict[Role, frozenset[Role]] = {
    Role.ANALYST: frozenset({Role.ANALYST, Role.OPERATOR}),
    Role.OPERATOR: frozenset({Role.OPERATOR}),
}


@dataclass(frozen=True)
class Principal:
    """Who is making this request."""

    name: str
    role: Role
    authenticated: bool

    @property
    def audit_actor(self) -> str:
        """Actor string for :meth:`EvidenceStore.audit`, e.g. ``asha:operator``."""
        return f"{self.name}:{self.role.value}"

    def can(self, required: Role) -> bool:
        return self.role in _SATISFIES[required]


#: Used when no tokens are configured outside production. Named so that an
#: audit log full of ``anonymous:operator`` is self-explaining.
ANONYMOUS = Principal(name="anonymous", role=Role.OPERATOR, authenticated=False)


class AccessConfigError(RuntimeError):
    """``API_TOKENS`` is unusable, or missing where it is mandatory."""


def parse_tokens(raw: str) -> dict[str, Principal]:
    """Parse ``name:role:token`` triples into a token -> principal mapping.

    Raises:
        AccessConfigError: on a malformed entry, an unknown role, a blank
            field or a duplicate token. Failing here beats serving with a
            credential the operator thinks exists but does not.
    """
    principals: dict[str, Principal] = {}
    for entry in (e.strip() for e in raw.split(",")):
        if not entry:
            continue
        parts = entry.split(":")
        if len(parts) != 3:
            raise AccessConfigError(
                "API_TOKENS entries must be 'name:role:token'; got {} field(s)".format(len(parts))
            )
        name, role_name, token = (p.strip() for p in parts)
        if not name or not token:
            raise AccessConfigError("API_TOKENS entries need a non-empty name and token")
        try:
            role = Role(role_name)
        except ValueError:
            raise AccessConfigError(
                "unknown role {!r}; expected one of {}".format(
                    role_name, ", ".join(r.value for r in Role)
                )
            ) from None
        if token in principals:
            raise AccessConfigError("API_TOKENS reuses one token for two principals")
        principals[token] = Principal(name=name, role=role, authenticated=True)
    return principals


def configured_principals(settings: Settings | None = None) -> dict[str, Principal]:
    settings = settings or get_settings()
    return parse_tokens(settings.api_tokens.get_secret_value())


def check_startup(settings: Settings) -> None:
    """Validate access configuration before the app serves traffic.

    Raises:
        AccessConfigError: in production with no tokens configured.
    """
    principals = configured_principals(settings)
    if principals:
        roles = sorted({p.role.value for p in principals.values()})
        log.info("API access control enabled: %d principal(s), roles %s", len(principals), roles)
        return
    if settings.app_env == "prod":
        raise AccessConfigError(
            "APP_ENV=prod requires API_TOKENS; refusing to start an unauthenticated production API"
        )
    log.warning(
        "API access control is OFF (APP_ENV=%s, no API_TOKENS): every request runs as "
        "'%s' with the %s role. Set API_TOKENS before exposing this API.",
        settings.app_env, ANONYMOUS.name, ANONYMOUS.role.value,
    )


def _bearer(request: Request) -> str | None:
    header = request.headers.get("Authorization")
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def authenticate(request: Request) -> Principal:
    """Resolve the caller. Open mode yields :data:`ANONYMOUS`.

    Raises:
        HTTPException: 401 when tokens are configured and none matches,
            503 in production with no tokens (``check_startup`` should have
            caught it first; this is the backstop).
    """
    settings = get_settings()
    principals = configured_principals(settings)

    if not principals:
        if settings.app_env == "prod":
            raise HTTPException(status_code=503, detail="access control is not configured")
        return ANONYMOUS

    presented = _bearer(request)
    if presented is not None:
        for token, principal in principals.items():
            if secrets.compare_digest(presented, token):
                return principal
    raise HTTPException(
        status_code=401, detail="a valid bearer token is required", headers=_CHALLENGE
    )


def require(role: Role):
    """FastAPI dependency enforcing ``role`` (operator satisfies analyst)."""

    def dependency(principal: Principal = Depends(authenticate)) -> Principal:
        if not principal.can(role):
            raise HTTPException(
                status_code=403,
                detail="this endpoint requires the {} role; you have {}".format(
                    role.value, principal.role.value
                ),
            )
        return principal

    return dependency


#: Read access: findings, evidence, graph, drift, overview, Control Room state.
require_analyst = require(Role.ANALYST)

#: Change access: manifest upload, scan trigger, halt and resume.
require_operator = require(Role.OPERATOR)
