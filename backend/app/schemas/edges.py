"""Directed relationship types, the node-label pairs they may connect, and their properties.

The ten edge types come from proposal Section 2.2. ``ANNOUNCED_BY`` is a
contract extension: the proposal keeps the BGP ASN as a time-versioned
attribute of an IP address, and this edge lets the graph traverse
IP -> ASN for blast-radius and ASN-proximity attribution.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field

from .common import Confidence, Contract
from .nodes import ASSET_LABELS, NodeLabel, VendorDiscoveryMethod

L = NodeLabel


class EdgeType(StrEnum):
    OWNS = "OWNS"
    RESOLVES_TO = "RESOLVES_TO"
    CNAME_DELEGATES = "CNAME_DELEGATES"
    EXPOSES_API = "EXPOSES_API"
    RUNS_TECH = "RUNS_TECH"
    AFFECTED_BY = "AFFECTED_BY"
    PROTECTED_BY = "PROTECTED_BY"
    DEPENDS_ON = "DEPENDS_ON"
    LOADS_SCRIPT = "LOADS_SCRIPT"
    AUTHENTICATES_VIA = "AUTHENTICATES_VIA"
    ANNOUNCED_BY = "ANNOUNCED_BY"  # extension, see module docstring


_HOSTS = frozenset({L.ROOT_DOMAIN, L.SUBDOMAIN})

#: Allowed (from_label, to_label) pairs per edge type. The ingester rejects anything else.
ALLOWED_EDGES: dict[EdgeType, frozenset[tuple[NodeLabel, NodeLabel]]] = {
    EdgeType.OWNS: frozenset(
        {(L.ORGANISATION, to) for to in (L.ROOT_DOMAIN, L.ASN, L.CLOUD_ASSET, L.IP_ADDRESS)}
        | {(L.ROOT_DOMAIN, L.SUBDOMAIN)}
    ),
    EdgeType.RESOLVES_TO: frozenset({(h, to) for h in _HOSTS for to in (L.IP_ADDRESS, L.CLOUD_ASSET)}),
    EdgeType.CNAME_DELEGATES: frozenset(
        {(h, to) for h in _HOSTS for to in (L.SUBDOMAIN, L.ROOT_DOMAIN, L.CLOUD_ASSET, L.THIRD_PARTY_VENDOR)}
    ),
    EdgeType.EXPOSES_API: frozenset({(h, L.API_ENDPOINT) for h in _HOSTS}),
    EdgeType.RUNS_TECH: frozenset(
        {(a, L.TECHNOLOGY) for a in (*_HOSTS, L.IP_ADDRESS, L.API_ENDPOINT, L.CLOUD_ASSET)}
        | {(L.THIRD_PARTY_VENDOR, L.TECHNOLOGY)}
    ),
    # Technology -> CVE is the generic CPE match; Asset -> CVE carries the per-asset applicability verdict.
    EdgeType.AFFECTED_BY: frozenset(
        {(L.TECHNOLOGY, L.VULNERABILITY)}
        | {(a, L.VULNERABILITY) for a in ASSET_LABELS}
        | {(L.THIRD_PARTY_VENDOR, L.VULNERABILITY)}
    ),
    EdgeType.PROTECTED_BY: frozenset(
        {(a, to) for a in (*_HOSTS, L.IP_ADDRESS, L.API_ENDPOINT) for to in (L.TLS_CERTIFICATE, L.THIRD_PARTY_VENDOR)}
    ),
    EdgeType.DEPENDS_ON: frozenset(
        {(a, L.THIRD_PARTY_VENDOR) for a in (L.ORGANISATION, *_HOSTS, L.API_ENDPOINT, L.CLOUD_ASSET)}
        | {(L.THIRD_PARTY_VENDOR, L.THIRD_PARTY_VENDOR)}  # fourth-party dependency
        | {(L.API_ENDPOINT, L.API_ENDPOINT)}
    ),
    EdgeType.LOADS_SCRIPT: frozenset(
        {(h, to) for h in _HOSTS for to in (L.THIRD_PARTY_VENDOR, L.TECHNOLOGY)}
        | {(L.THIRD_PARTY_VENDOR, L.THIRD_PARTY_VENDOR), (L.THIRD_PARTY_VENDOR, L.TECHNOLOGY)}
    ),
    EdgeType.AUTHENTICATES_VIA: frozenset(
        {(a, to) for a in (*_HOSTS, L.API_ENDPOINT) for to in (L.THIRD_PARTY_VENDOR, L.SUBDOMAIN)}
    ),
    EdgeType.ANNOUNCED_BY: frozenset({(L.IP_ADDRESS, L.ASN)}),
}


def is_allowed_edge(edge_type: EdgeType | str, from_label: NodeLabel | str, to_label: NodeLabel | str) -> bool:
    return (NodeLabel(from_label), NodeLabel(to_label)) in ALLOWED_EDGES[EdgeType(edge_type)]


# ---------------------------------------------------------------------------
# Edge properties
# ---------------------------------------------------------------------------


class EdgeProperties(Contract):
    attributes: dict[str, Any] = Field(default_factory=dict, description="Escape hatch for uncontracted fields.")


class ResolvesToProps(EdgeProperties):
    record_type: str | None = Field(default=None, pattern=r"^(A|AAAA)$")
    ttl: int | None = Field(default=None, ge=0)


class CnameDelegatesProps(EdgeProperties):
    target: str | None = Field(default=None, description="Raw CNAME target as resolved.")
    dangling: bool = Field(default=False, description="Target NXDOMAIN or unclaimed SaaS fingerprint.")
    dangling_reason: str | None = None


class AffectedByProps(EdgeProperties):
    matched_cpe: str | None = None
    applicability_verdict: str | None = Field(default=None, pattern=r"^(applies|not_applies|uncertain)$")
    applicability_confidence: Confidence | None = None
    finding_id: str | None = None


class ProtectedByProps(EdgeProperties):
    protection_type: str | None = Field(default=None, pattern=r"^(tls|waf|cdn|ddos)$")


class DependsOnProps(EdgeProperties):
    discovered_via: list[VendorDiscoveryMethod] = Field(default_factory=list)
    dependency_type: str | None = Field(default=None, description="e.g. 'payment_gateway', 'email_relay'.")


class LoadsScriptProps(EdgeProperties):
    script_url: str | None = None
    page_url: str | None = None
    sri_present: bool | None = Field(default=None, description="Subresource Integrity attribute present.")


class AuthenticatesViaProps(EdgeProperties):
    protocol: str | None = Field(default=None, pattern=r"^(oauth2|oidc|saml|other)$")
    redirect_host: str | None = None


PROPERTIES_BY_EDGE: dict[EdgeType, type[EdgeProperties]] = {
    EdgeType.OWNS: EdgeProperties,
    EdgeType.RESOLVES_TO: ResolvesToProps,
    EdgeType.CNAME_DELEGATES: CnameDelegatesProps,
    EdgeType.EXPOSES_API: EdgeProperties,
    EdgeType.RUNS_TECH: EdgeProperties,
    EdgeType.AFFECTED_BY: AffectedByProps,
    EdgeType.PROTECTED_BY: ProtectedByProps,
    EdgeType.DEPENDS_ON: DependsOnProps,
    EdgeType.LOADS_SCRIPT: LoadsScriptProps,
    EdgeType.AUTHENTICATES_VIA: AuthenticatesViaProps,
    EdgeType.ANNOUNCED_BY: EdgeProperties,
}


def validate_edge_properties(edge_type: EdgeType | str, properties: dict[str, Any]) -> EdgeProperties:
    return PROPERTIES_BY_EDGE[EdgeType(edge_type)].model_validate(properties)


class EdgeRef(Contract):
    """Pointer to an edge by type and endpoint keys."""

    type: EdgeType
    from_label: NodeLabel
    from_key: str
    to_label: NodeLabel
    to_key: str
