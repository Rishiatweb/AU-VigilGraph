"""FastAPI application entry point.

    uvicorn app.main:app --reload
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from app.api.v1 import control_room as control_room_api
from app.api.v1 import drift, findings, graph, overview, scans, scope
from app.config import get_settings
from app.layer0_governance.access import check_startup, require_analyst
from app.layer0_governance.control_room import control_room
from app.layer1_osint.worker import clients
from app.layer3_ai.cve_applicability import ApplicabilityReview
from app.layer3_ai.llm_gateway import Gateway


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    check_startup(settings)  # refuses to serve an unauthenticated prod API
    graph, store = clients(settings)  # also applies Neo4j constraints
    app.state.settings, app.state.graph, app.state.store = settings, graph, store
    app.state.room = control_room
    control_room.attach(store)  # shares halts with workers; restores one from before a restart
    app.state.llm = Gateway(settings, room=control_room, audit=store.audit)
    app.state.applicability = ApplicabilityReview(app.state.llm)
    app.state.scheduler = scans.build_scheduler(app.state)
    schedule = asyncio.create_task(app.state.scheduler.serve()) if app.state.scheduler else None
    try:
        yield
    finally:
        if schedule is not None:
            schedule.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await schedule
        control_room.detach()
        graph.close()


app = FastAPI(
    title="AU-VigilGraph",
    version="0.1.0",
    description="Passive-first external attack surface and supply-chain intelligence API.",
    lifespan=lifespan,
)
# Access control (roadmap safety-and-governance gate). Routers that only read take
# the analyst role; scope.py and control_room.py change what the system does to the
# outside world, so their routes carry require_operator individually. /healthz stays
# open so a probe needs no credential.
_READ = [Depends(require_analyst)]
app.include_router(scope.router, prefix="/api/v1")
app.include_router(scans.router, prefix="/api/v1", dependencies=_READ)
app.include_router(drift.router, prefix="/api/v1", dependencies=_READ)
app.include_router(control_room_api.router, prefix="/api/v1", dependencies=_READ)
app.include_router(graph.router, prefix="/api/v1", dependencies=_READ)
app.include_router(findings.router, prefix="/api/v1", dependencies=_READ)
app.include_router(overview.router, prefix="/api/v1", dependencies=_READ)


@app.get("/healthz", tags=["ops"])
def healthz() -> dict[str, object]:
    checks: dict[str, str] = {}
    for name, component in (("neo4j", app.state.graph), ("postgres", app.state.store)):
        try:
            component.ping()
            checks[name] = "ok"
        except Exception as exc:  # report, do not crash the probe
            checks[name] = f"error: {type(exc).__name__}"
    return {"status": "ok" if all(v == "ok" for v in checks.values()) else "degraded", "checks": checks}
