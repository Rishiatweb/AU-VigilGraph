"""FastAPI application entry point.

    uvicorn app.main:app --reload
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.v1 import drift, scans, scope
from app.config import get_settings
from app.layer1_osint.worker import clients
from app.layer3_ai.cve_applicability import ApplicabilityReview
from app.layer3_ai.llm_gateway import Gateway


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    graph, store = clients(settings)  # also applies Neo4j constraints
    app.state.settings, app.state.graph, app.state.store = settings, graph, store
    app.state.llm = Gateway(settings, audit=store.audit)
    app.state.applicability = ApplicabilityReview(app.state.llm)
    try:
        yield
    finally:
        graph.close()


app = FastAPI(
    title="AU-VigilGraph",
    version="0.1.0",
    description="Passive-first external attack surface and supply-chain intelligence API.",
    lifespan=lifespan,
)
app.include_router(scope.router, prefix="/api/v1")
app.include_router(scans.router, prefix="/api/v1")
app.include_router(drift.router, prefix="/api/v1")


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
