"""Read-only graph queries for the dashboard and drift views (#14).

* ``supply_chain_paths``: organisation host -> (third-party -> fourth-party ...) vendor ->
  Technology -> Vulnerability, at most 4 hops with the default vendor depth of 2. Follows the
  #62 convention (script origins are ``LOADS_SCRIPT`` -> ThirdPartyVendor, software is
  ``RUNS_TECH`` -> Technology) and still reads T1's legacy ``LOADS_SCRIPT`` -> Technology.
* ``dangling_cnames``: ``CNAME_DELEGATES`` edges whose target no longer resolves.
* ``subgraph``: Cytoscape elements around the organisation's hosts, filtered by
  environment, risk and vendor depth.

Every query runs on a ``GraphView``; ``graph_view`` builds one. Without a scan ID it is the
cumulative Neo4j graph (an element stays after it stops being observed). With a scan ID it is
that scan alone, rebuilt from its stored observations, so loading a later scan never changes
what an earlier scan shows.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from datetime import datetime, timezone

from pydantic import Field

from app.layer3_risk.risk_scorer import highest_by_asset
from app.schemas import (
    CyEdge,
    CyEdgeData,
    CyElements,
    CyNode,
    CyNodeData,
    Finding,
    NodeLabel,
    SubgraphResponse,
    node_id,
    severity_for,
)
from app.schemas.common import Contract

from .evidence_store import EvidenceStore
from .graph_view import GraphView, NodeRef, ViewEdge
from .neo4j_client import GraphClient

MAX_VENDOR_HOPS = 3
DEFAULT_VENDOR_HOPS = 2
MAX_NODES = 2000
_HOSTS = {NodeLabel.ROOT_DOMAIN.value, NodeLabel.SUBDOMAIN.value}
_VENDOR = NodeLabel.THIRD_PARTY_VENDOR.value
_CHAIN_EDGES = {"LOADS_SCRIPT", "DEPENDS_ON"}
_TECH_EDGES = {"RUNS_TECH", "LOADS_SCRIPT"}


class UnknownScanError(LookupError):
    pass


def graph_view(graph: GraphClient, store: EvidenceStore | None = None, scan_id: str | None = None) -> GraphView:
    """The cumulative graph, or one stored scan when ``scan_id`` is given (needs ``store``)."""
    if scan_id is None:
        return GraphView.from_graph(graph)
    if store is None:
        raise ValueError("a scan view is rebuilt from the evidence store; pass store")
    batch = store.scan_batch(scan_id)
    if batch is None:
        raise UnknownScanError(scan_id)
    return GraphView.from_batch(batch)


# ---------------------------------------------------------------------------
# Supply-chain paths
# ---------------------------------------------------------------------------


class SupplyChainPath(Contract):
    host: str
    host_label: NodeLabel
    is_login_portal: bool = False
    vendors: list[str] = Field(description="Script / dependency chain from the host, third party first.")
    technology: str
    product: str | None = None
    version: str | None = None
    vulnerability: str
    kev: bool = False
    cvss_score: float | None = None
    epss_percentile: float | None = None
    hops: int
    evidence_ids: list[str] = Field(description="Evidence of every relationship on the path.")


def _vendor_chains(view: GraphView, host: NodeRef, hops: int):
    """Vendor chains from ``host`` of 0..``hops`` edges, without revisiting a node."""
    stack: list[tuple[tuple[NodeRef, ...], tuple[ViewEdge, ...]]] = [((host,), ())]
    while stack:
        nodes, rels = stack.pop()
        yield nodes, rels
        if len(rels) == hops:
            continue
        for e in view.out.get(nodes[-1], ()):
            if e.type in _CHAIN_EDGES and e.target[0] == _VENDOR and e.target not in nodes:
                stack.append(((*nodes, e.target), (*rels, e)))


def supply_chain_paths(view: GraphView, *, vendor_hops: int = DEFAULT_VENDOR_HOPS, kev_only: bool = False,
                       limit: int = 200) -> list[SupplyChainPath]:
    """Paths from an organisation host to a vulnerability through vendors and a technology.

    ``vendor_hops`` = 0 keeps first-party paths only (host -> Technology -> Vulnerability).
    A path is identified by its host, vendor chain, technology and vulnerability: when several
    relationships connect the same nodes (``LOADS_SCRIPT`` and ``DEPENDS_ON`` to one vendor),
    they form one path citing the evidence of all of them. Ordered KEV first, then login
    portals, then CVSS; ``limit`` applies to distinct paths.
    """
    if not 0 <= vendor_hops <= MAX_VENDOR_HOPS:
        raise ValueError(f"vendor_hops must be between 0 and {MAX_VENDOR_HOPS}")
    found: dict[tuple, tuple[dict, set[str]]] = {}
    for ref in sorted(r for r in view.nodes if r[0] in _HOSTS):
        host = view.nodes[ref]
        for chain, rels in _vendor_chains(view, ref, vendor_hops):
            for rt in view.out.get(chain[-1], ()):
                if rt.type not in _TECH_EDGES or rt.target[0] != NodeLabel.TECHNOLOGY.value:
                    continue
                tech = view.nodes[rt.target]
                for ab in view.out.get(rt.target, ()):
                    if ab.type != "AFFECTED_BY" or ab.target[0] != NodeLabel.VULNERABILITY.value:
                        continue
                    vuln = view.nodes[ab.target]
                    if kev_only and vuln.props.get("kev") is not True:
                        continue
                    vendors = [n[1] for n in chain[1:]]
                    ident = (host.key, tuple(vendors), tech.key, vuln.key)
                    evidence = {e for r in (*rels, rt, ab) for e in r.evidence_ids}
                    if ident in found:
                        found[ident][1].update(evidence)
                        continue
                    found[ident] = ({
                        "host": host.key, "host_label": host.label,
                        "is_login_portal": host.props.get("is_login_portal") is True, "vendors": vendors,
                        "technology": tech.key, "product": tech.props.get("product"),
                        "version": tech.props.get("version"), "vulnerability": vuln.key,
                        "kev": vuln.props.get("kev") is True, "cvss_score": vuln.props.get("cvss_score"),
                        "epss_percentile": vuln.props.get("epss_percentile"), "hops": len(rels) + 2,
                    }, evidence)
    paths = [SupplyChainPath(**fields, evidence_ids=sorted(evidence)) for fields, evidence in found.values()]
    paths.sort(key=lambda p: (not p.kev, not p.is_login_portal, -(p.cvss_score or 0), p.host, p.vulnerability,
                              p.hops, p.vendors, p.technology))
    return paths[:limit]


# ---------------------------------------------------------------------------
# Dangling CNAMEs
# ---------------------------------------------------------------------------


class DanglingCname(Contract):
    host: str
    target: str | None = None
    target_label: NodeLabel
    target_key: str
    reason: str | None = None
    last_seen: datetime
    evidence_ids: list[str]


def dangling_cnames(view: GraphView) -> list[DanglingCname]:
    out = [DanglingCname(host=e.source[1], target=e.props.get("target"), target_label=e.target[0],
                         target_key=e.target[1], reason=e.props.get("dangling_reason"), last_seen=e.last_seen,
                         evidence_ids=sorted(e.evidence_ids))
           for e in view.edges
           if e.type == "CNAME_DELEGATES" and e.props.get("dangling") is True and e.source[0] in _HOSTS]
    return sorted(out, key=lambda d: (d.host, d.target_key))


# ---------------------------------------------------------------------------
# Subgraph
# ---------------------------------------------------------------------------


def _owned_hosts(view: GraphView, organisation: str) -> set[NodeRef]:
    """Hosts reached from the organisation node through one or two ``OWNS`` edges."""
    frontier: set[NodeRef] = {(NodeLabel.ORGANISATION.value, organisation)}
    reached: set[NodeRef] = set()
    for _ in range(2):
        frontier = {e.target for ref in frontier for e in view.out.get(ref, ()) if e.type == "OWNS"}
        reached |= frontier
    return {r for r in reached if r[0] in _HOSTS}


def subgraph(view: GraphView, *, organisation: str | None = None, environment: str | None = None,
             min_risk: float | None = None, findings: Iterable[Finding] = (), depth: int = 4,
             limit: int = 500) -> SubgraphResponse:
    """The organisation's hosts (optionally filtered) and what they reach within ``depth`` outgoing
    hops, without following ``OWNS`` into other hosts. The default depth of 4 reaches a vulnerability
    through a fourth-party script (host -> vendor -> vendor -> technology -> vulnerability).
    ``truncated`` is set when ``limit`` cut nodes.

    Risk is the risk scorer's per-asset score (``highest_by_asset`` over ``findings``); nodes carry
    no risk property. ``min_risk`` keeps hosts whose score reaches it, so an unscored host is left out.
    """
    if not 1 <= depth <= 4:
        raise ValueError("depth must be between 1 and 4")
    limit = max(1, min(limit, MAX_NODES))
    # Choose the winner *within* the requested scan. A later result for this asset
    # must not change either the historical risk filter or the displayed score.
    scores = highest_by_asset(f for f in findings if view.scan_id is None or f.scan_id == view.scan_id)
    owned = _owned_hosts(view, organisation.lower()) if organisation else None
    seeds = [ref for ref, n in view.nodes.items() if ref[0] in _HOSTS
             and (owned is None or ref in owned)
             and (environment is None or n.props.get("environment") == environment)
             and (min_risk is None or (node_id(*ref) in scores and scores[node_id(*ref)].risk_score >= min_risk))]
    distance = {ref: 0 for ref in seeds}
    queue = deque(seeds)
    while queue:
        ref = queue.popleft()
        if distance[ref] == depth:
            continue
        for e in view.out.get(ref, ()):
            if e.type != "OWNS" and e.target not in distance:
                distance[e.target] = distance[ref] + 1
                queue.append(e.target)
    found = sorted(distance, key=lambda r: (r[1], r[0]))
    truncated = len(found) > limit
    kept = found[:limit]
    kept_set = set(kept)

    nodes = []
    for ref in kept:
        n = view.nodes[ref]
        score = scores.get(node_id(n.label, n.key))
        nodes.append(CyNode(data=CyNodeData(
            id=node_id(n.label, n.key), label=n.label, key=n.key, display=n.props.get("name") or n.key,
            risk_score=score.risk_score if score else None,
            severity=(score.severity or severity_for(score.risk_score)) if score else None,
            environment=n.props.get("environment"), is_shadow=n.is_shadow, confidence=n.confidence,
            evidence_status=n.evidence_status, first_seen=n.first_seen, last_seen=n.last_seen,
            properties={**n.props, "evidence_ids": list(n.evidence_ids)},
        ), classes="shadow" if n.is_shadow else ""))
    edges = []
    for e in view.edges:
        if e.source not in kept_set or e.target not in kept_set:
            continue
        source, target = node_id(*e.source), node_id(*e.target)
        edges.append(CyEdge(data=CyEdgeData(
            id=f"{e.type}:{source}->{target}", source=source, target=target, type=e.type,
            confidence=e.confidence, evidence_status=e.evidence_status,
            properties={**e.props, "evidence_ids": list(e.evidence_ids)},
        )))
    edges.sort(key=lambda c: c.data.id)
    return SubgraphResponse(elements=CyElements(nodes=nodes, edges=edges), scan_id=view.scan_id or "all",
                            truncated=truncated, generated_at=datetime.now(timezone.utc))
