"""Read-only graph queries for the dashboard and drift views (#14).

* ``supply_chain_paths``: organisation host -> (third-party -> fourth-party ...) vendor ->
  Technology -> Vulnerability, at most 4 hops with the default vendor depth of 2. Follows the
  #62 convention (script origins are ``LOADS_SCRIPT`` -> ThirdPartyVendor, software is
  ``RUNS_TECH`` -> Technology) and still reads T1's legacy ``LOADS_SCRIPT`` -> Technology.
* ``dangling_cnames``: ``CNAME_DELEGATES`` edges whose target no longer resolves.
* ``subgraph``: Cytoscape elements around the organisation's hosts, filtered by
  environment, risk and vendor depth.

The graph is cumulative: an element stays after it stops being observed, with its
``last_scan_id`` frozen. Pass ``scan_id`` to keep only elements seen in that scan.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from pydantic import Field

from app.schemas import (
    CyEdge,
    CyEdgeData,
    CyElements,
    CyNode,
    CyNodeData,
    NodeLabel,
    SubgraphResponse,
    node_id,
)
from app.schemas.common import Contract

from .neo4j_client import META_KEYS, GraphClient

MAX_VENDOR_HOPS = 3
DEFAULT_VENDOR_HOPS = 2
MAX_NODES = 2000
_HOST_LABELS = ("RootDomain", "Subdomain")


def _seen_in(var: str) -> str:
    return f"($scan IS NULL OR {var}.last_scan_id = $scan)"


def _decode(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in "{[":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _time(value: Any) -> datetime:
    if value is None:
        return datetime.fromtimestamp(0, tz=timezone.utc)
    native = value.to_native() if hasattr(value, "to_native") else value
    return native.astimezone(timezone.utc)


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


def supply_chain_paths(graph: GraphClient, *, scan_id: str | None = None, vendor_hops: int = DEFAULT_VENDOR_HOPS,
                       kev_only: bool = False, limit: int = 200) -> list[SupplyChainPath]:
    """Paths from an organisation host to a vulnerability through vendors and a technology.

    ``vendor_hops`` = 0 keeps first-party paths only (host -> Technology -> Vulnerability).
    Ordered KEV first, then login portals, then CVSS.
    """
    if not 0 <= vendor_hops <= MAX_VENDOR_HOPS:
        raise ValueError(f"vendor_hops must be between 0 and {MAX_VENDOR_HOPS}")
    query = f"""
    MATCH chain = (h)-[:LOADS_SCRIPT|DEPENDS_ON*0..{vendor_hops}]->(v)
    WHERE (h:RootDomain OR h:Subdomain) AND {_seen_in('h')}
      AND all(x IN nodes(chain)[1..] WHERE x:ThirdPartyVendor AND {_seen_in('x')})
      AND all(r IN relationships(chain) WHERE {_seen_in('r')})
    MATCH (v)-[rt:RUNS_TECH|LOADS_SCRIPT]->(t:Technology)-[ab:AFFECTED_BY]->(c:Vulnerability)
    WHERE {_seen_in('rt')} AND {_seen_in('t')} AND {_seen_in('ab')} AND {_seen_in('c')}
      AND ($kev_only = false OR c.kev = true)
    WITH h, chain, rt, t, ab, c, [x IN nodes(chain)[1..] | x.key] AS vendors,
         [r IN relationships(chain) | r.evidence_ids] + [rt.evidence_ids, ab.evidence_ids] AS evidence
    RETURN h.key AS host, [l IN labels(h) WHERE l IN $hosts][0] AS host_label,
           coalesce(h.is_login_portal, false) AS login, vendors, t.key AS technology, t.product AS product,
           t.version AS version, c.key AS vulnerability, coalesce(c.kev, false) AS kev, c.cvss_score AS cvss,
           c.epss_percentile AS epss, length(chain) + 2 AS hops, evidence
    ORDER BY kev DESC, login DESC, coalesce(cvss, 0) DESC, host, vulnerability, hops
    LIMIT $limit
    """
    with graph._driver.session() as session:
        rows = session.run(query, scan=scan_id, kev_only=kev_only, limit=limit, hosts=list(_HOST_LABELS)).data()
    out, seen = [], set()
    for r in rows:
        ident = (r["host"], tuple(r["vendors"]), r["technology"], r["vulnerability"])
        if ident in seen:
            continue
        seen.add(ident)
        evidence = sorted({e for group in r["evidence"] for e in (group or [])})
        out.append(SupplyChainPath(
            host=r["host"], host_label=r["host_label"], is_login_portal=r["login"], vendors=r["vendors"],
            technology=r["technology"], product=r["product"], version=r["version"],
            vulnerability=r["vulnerability"], kev=r["kev"], cvss_score=r["cvss"], epss_percentile=r["epss"],
            hops=r["hops"], evidence_ids=evidence,
        ))
    return out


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


def dangling_cnames(graph: GraphClient, *, scan_id: str | None = None) -> list[DanglingCname]:
    query = f"""
    MATCH (h)-[r:CNAME_DELEGATES]->(t)
    WHERE r.dangling = true AND (h:RootDomain OR h:Subdomain) AND {_seen_in('r')}
    RETURN h.key AS host, r.target AS target, labels(t)[0] AS target_label, t.key AS target_key,
           r.dangling_reason AS reason, r.last_seen AS last_seen, r.evidence_ids AS evidence
    ORDER BY host
    """
    with graph._driver.session() as session:
        rows = session.run(query, scan=scan_id).data()
    return [DanglingCname(host=r["host"], target=r["target"], target_label=r["target_label"],
                          target_key=r["target_key"], reason=r["reason"], last_seen=_time(r["last_seen"]),
                          evidence_ids=sorted(r["evidence"] or [])) for r in rows]


# ---------------------------------------------------------------------------
# Subgraph
# ---------------------------------------------------------------------------


def subgraph(graph: GraphClient, *, scan_id: str | None = None, organisation: str | None = None,
             environment: str | None = None, min_risk: float | None = None, depth: int = 4,
             limit: int = 500) -> SubgraphResponse:
    """The organisation's hosts (optionally filtered) and what they reach within ``depth`` outgoing
    hops, without following ``OWNS`` into other hosts. The default depth of 4 reaches a vulnerability
    through a fourth-party script (host -> vendor -> vendor -> technology -> vulnerability).
    ``truncated`` is set when ``limit`` cut nodes."""
    if not 1 <= depth <= 4:
        raise ValueError("depth must be between 1 and 4")
    limit = max(1, min(limit, MAX_NODES))
    seeds = f"""
    MATCH (h) WHERE (h:RootDomain OR h:Subdomain) AND {_seen_in('h')}
      AND ($org IS NULL OR EXISTS {{ MATCH (:Organisation {{key: $org}})-[:OWNS*1..2]->(h) }})
      AND ($env IS NULL OR h.environment = $env)
      AND ($min_risk IS NULL OR coalesce(h.risk_score, 0) >= $min_risk)
    """
    reach = f"""
    {seeds}
    OPTIONAL MATCH p = (h)-[rels*1..{depth}]->(n)
    WHERE none(r IN rels WHERE type(r) = 'OWNS') AND all(r IN rels WHERE {_seen_in('r')})
      AND all(x IN nodes(p) WHERE {_seen_in('x')})
    WITH collect(DISTINCT h) + collect(DISTINCT n) AS found
    UNWIND found AS node
    WITH DISTINCT node WHERE node IS NOT NULL
    RETURN elementId(node) AS id, labels(node) AS labels, properties(node) AS p
    ORDER BY p.key
    """
    params = {"scan": scan_id, "org": organisation.lower() if organisation else None, "env": environment,
              "min_risk": min_risk}
    with graph._driver.session() as session:
        rows = session.run(reach, **params).data()
        truncated = len(rows) > limit
        rows = rows[:limit]
        ids = [r["id"] for r in rows]
        rels = session.run(
            f"""MATCH (a)-[r]->(b) WHERE elementId(a) IN $ids AND elementId(b) IN $ids AND {_seen_in('r')}
                RETURN elementId(a) AS a, elementId(b) AS b, type(r) AS type, properties(r) AS p""",
            ids=ids, scan=scan_id,
        ).data()

    cy_id: dict[str, str] = {}
    nodes = []
    for r in rows:
        labels = [label for label in r["labels"] if label != NodeLabel.SHADOW_ASSET.value]
        if not labels:
            continue
        p = r["p"]
        cy_id[r["id"]] = node_id(labels[0], p["key"])
        nodes.append(CyNode(data=CyNodeData(
            id=cy_id[r["id"]], label=labels[0], key=p["key"], display=p.get("name") or p["key"],
            risk_score=p.get("risk_score"), severity=p.get("severity"), environment=p.get("environment"),
            is_shadow=NodeLabel.SHADOW_ASSET.value in r["labels"],
            confidence=p.get("confidence", 0.0), evidence_status=p.get("evidence_status", "Observed"),
            first_seen=_time(p.get("first_seen")), last_seen=_time(p.get("last_seen")),
        ), classes="shadow" if NodeLabel.SHADOW_ASSET.value in r["labels"] else ""))
    edges = []
    for r in rels:
        if r["a"] not in cy_id or r["b"] not in cy_id:
            continue
        p = r["p"]
        props = {k: _decode(v) for k, v in p.items() if k not in META_KEYS or k == "evidence_ids"}
        props = {k: v for k, v in props.items() if k not in ("first_seen", "last_seen", "valid_from")}
        source, target = cy_id[r["a"]], cy_id[r["b"]]
        edges.append(CyEdge(data=CyEdgeData(
            id=f"{r['type']}:{source}->{target}", source=source, target=target, type=r["type"],
            confidence=p.get("confidence", 0.0), evidence_status=p.get("evidence_status", "Observed"),
            properties=props,
        )))
    edges.sort(key=lambda e: e.data.id)
    return SubgraphResponse(elements=CyElements(nodes=nodes, edges=edges), scan_id=scan_id or "all",
                            truncated=truncated, generated_at=datetime.now(timezone.utc))
