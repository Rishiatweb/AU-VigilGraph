"""Graph routes (#19): the dashboard's subgraph, supply-chain paths and dangling CNAMEs.

Every route reads one ``GraphView``: the cumulative graph when ``scan_id`` is omitted, otherwise
that scan alone, rebuilt from its stored observations (``layer2_graph.queries.graph_view``), so a
later scan never changes what an earlier one shows.

Risk filtering needs the risk scorer's findings. Until findings are stored, a ``min_risk`` filter
is refused rather than answered with an empty graph that would look like "nothing risky".
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from fastapi import APIRouter, HTTPException, Query, Request

from app.layer2_graph.evidence_store import EvidenceIntegrityError
from app.layer2_graph.graph_view import GraphView
from app.layer2_graph.queries import (
    DEFAULT_VENDOR_HOPS,
    MAX_NODES,
    MAX_VENDOR_HOPS,
    DanglingCname,
    SupplyChainPath,
    UnknownScanError,
    dangling_cnames,
    graph_view,
    subgraph,
    supply_chain_paths,
)
from app.schemas import Environment, Finding, ScanStatus, SubgraphResponse

router = APIRouter(prefix="/graph", tags=["graph"])

ScanQuery = Query(default=None, description="Scan to show; omit for the cumulative graph of every scan.")

#: ``app.state.findings``, when set: scan ID (or None for all scans) -> the risk scorer's findings.
FindingsSource = Callable[[str | None], Iterable[Finding]]


def _view(request: Request, scan_id: str | None) -> GraphView:
    """The requested view, with the drift endpoint's checks: 404 for an unknown scan, 409 for a
    scan that did not complete (it holds only part of what it would have observed, so an empty
    or partial graph would mislead) and 409 when its stored evidence fails verification."""
    state = request.app.state
    if scan_id is not None:
        status = state.store.scan_status(scan_id)
        if status is None:
            raise HTTPException(status_code=404, detail=f"unknown scan: {scan_id}")
        if status != ScanStatus.COMPLETED:
            raise HTTPException(status_code=409, detail=f"scan not completed: {scan_id} ({status})")
    try:
        return graph_view(state.graph, state.store, scan_id)
    except UnknownScanError:
        raise HTTPException(status_code=404, detail=f"unknown scan: {scan_id}") from None
    except EvidenceIntegrityError as exc:
        raise HTTPException(status_code=409, detail="stored scan evidence failed integrity verification") from exc


def _findings(request: Request, scan_id: str | None) -> list[Finding] | None:
    source: FindingsSource | None = getattr(request.app.state, "findings", None)
    return None if source is None else list(source(scan_id))


@router.get("/subgraph", response_model=SubgraphResponse)
def get_subgraph(
    request: Request,
    scan_id: str | None = ScanQuery,
    organisation: str | None = Query(default=None, description="Only hosts this organisation owns."),
    environment: Environment | None = Query(default=None, description="Only hosts in this environment."),
    min_risk: float | None = Query(default=None, ge=0, le=100, description="Only hosts scored at least this."),
    depth: int = Query(default=4, ge=1, le=4, description="Outgoing hops from each host."),
    limit: int = Query(default=500, ge=1, le=MAX_NODES, description="Most nodes returned."),
) -> SubgraphResponse:
    """Cytoscape elements: the organisation's hosts and what they reach within ``depth`` hops."""
    findings = _findings(request, scan_id)
    if min_risk is not None and findings is None:
        raise HTTPException(status_code=409, detail="risk scores are not available yet; omit min_risk")
    view = _view(request, scan_id)
    return subgraph(view, organisation=organisation, environment=environment, min_risk=min_risk,
                    findings=findings or (), depth=depth, limit=limit)


@router.get("/supply-chain", response_model=list[SupplyChainPath])
def get_supply_chain(
    request: Request,
    scan_id: str | None = ScanQuery,
    vendor_hops: int = Query(default=DEFAULT_VENDOR_HOPS, ge=0, le=MAX_VENDOR_HOPS,
                             description="Vendor chain length; 0 keeps first-party paths only."),
    kev_only: bool = Query(default=False, description="Only paths ending in a KEV-listed vulnerability."),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[SupplyChainPath]:
    """Host -> vendors -> technology -> vulnerability paths, KEV first, each with its evidence."""
    return supply_chain_paths(_view(request, scan_id), vendor_hops=vendor_hops, kev_only=kev_only, limit=limit)


@router.get("/dangling-cnames", response_model=list[DanglingCname])
def get_dangling_cnames(request: Request, scan_id: str | None = ScanQuery) -> list[DanglingCname]:
    """CNAMEs from the organisation's hosts whose target no longer resolves."""
    return dangling_cnames(_view(request, scan_id))
