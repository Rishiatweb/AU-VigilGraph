"""Graph node labels, canonical deduplication keys and per-label properties.

Canonical keys (proposal Section 2.2) guarantee that the same real-world
entity always maps to exactly one graph node, whichever collector saw it:

* Domains        -> lower-case IDNA hostname without trailing dot
* IPAddress      -> compressed IP string (ASN is a time-versioned attribute)
* ASN            -> "AS<number>"
* TLSCertificate -> SHA-256 fingerprint, lower-case hex, no separators
* Technology     -> CPE 2.3 formatted string
* Vulnerability  -> upper-case CVE ID
* Vendor         -> normalised vendor root domain

``ShadowAsset`` is an *overlay* label: it is added to an existing asset node
(Subdomain, RootDomain, IPAddress, CloudAsset or APIEndpoint) and shares that
node's key. It never creates a standalone node.
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import AwareDatetime, Field

from .common import Confidence, Contract, Environment, UnitScore

# ---------------------------------------------------------------------------
# Labels
# ---------------------------------------------------------------------------


class NodeLabel(StrEnum):
    ORGANISATION = "Organisation"
    ROOT_DOMAIN = "RootDomain"
    SUBDOMAIN = "Subdomain"
    IP_ADDRESS = "IPAddress"
    ASN = "ASN"
    CLOUD_ASSET = "CloudAsset"
    API_ENDPOINT = "APIEndpoint"
    TECHNOLOGY = "Technology"
    VULNERABILITY = "Vulnerability"
    TLS_CERTIFICATE = "TLSCertificate"
    THIRD_PARTY_VENDOR = "ThirdPartyVendor"
    SHADOW_ASSET = "ShadowAsset"


#: Labels that represent an organisation's own internet-facing assets.
ASSET_LABELS: frozenset[NodeLabel] = frozenset(
    {
        NodeLabel.ROOT_DOMAIN,
        NodeLabel.SUBDOMAIN,
        NodeLabel.IP_ADDRESS,
        NodeLabel.CLOUD_ASSET,
        NodeLabel.API_ENDPOINT,
    }
)

#: Labels added on top of an existing node rather than creating one.
OVERLAY_LABELS: frozenset[NodeLabel] = frozenset({NodeLabel.SHADOW_ASSET})


# ---------------------------------------------------------------------------
# Canonical key normalisation
# ---------------------------------------------------------------------------

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_HOST_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_CPE_PREFIX = "cpe:2.3:"
_CPE_PARTS = 13  # "cpe", "2.3", part, vendor, product, version, update, edition, language, sw_edition, target_sw, target_hw, other


def normalise_hostname(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid hostname: {value!r}") from exc
    labels = host.split(".")
    if len(labels) < 2 or not all(_HOST_LABEL_RE.match(label) for label in labels):
        raise ValueError(f"invalid hostname: {value!r}")
    return host


def normalise_ip(value: str) -> str:
    return ipaddress.ip_address(value.strip()).compressed


def normalise_asn(value: str | int) -> str:
    text = str(value).strip().upper().removeprefix("AS")
    if not text.isdigit():
        raise ValueError(f"invalid ASN: {value!r}")
    return f"AS{int(text)}"


def normalise_fingerprint(value: str) -> str:
    fp = value.strip().lower().replace(":", "").replace(" ", "")
    if not re.fullmatch(r"[0-9a-f]{64}", fp):
        raise ValueError(f"invalid SHA-256 fingerprint: {value!r}")
    return fp


def normalise_cpe(value: str) -> str:
    cpe = value.strip().lower()
    if not cpe.startswith(_CPE_PREFIX):
        raise ValueError(f"CPE must start with {_CPE_PREFIX!r}: {value!r}")
    parts = re.split(r"(?<!\\):", cpe)
    if len(parts) != _CPE_PARTS:
        raise ValueError(f"CPE 2.3 must have {_CPE_PARTS} components, got {len(parts)}: {value!r}")
    if parts[2] not in {"a", "o", "h"}:
        raise ValueError(f"CPE part must be a, o or h: {value!r}")
    return cpe


def normalise_cve(value: str) -> str:
    cve = value.strip().upper()
    if not _CVE_RE.match(cve):
        raise ValueError(f"invalid CVE ID: {value!r}")
    return cve


def normalise_url(value: str) -> str:
    """API endpoint key: scheme://host[:port]/path, no query or fragment, no trailing slash."""
    parts = urlsplit(value.strip())
    if parts.scheme not in {"http", "https", "ws", "wss"} or not parts.hostname:
        raise ValueError(f"invalid endpoint URL: {value!r}")
    host = normalise_hostname(parts.hostname) if not _is_ip(parts.hostname) else normalise_ip(parts.hostname)
    default_port = {"http": 80, "https": 443, "ws": 80, "wss": 443}[parts.scheme]
    netloc = host if parts.port in (None, default_port) else f"{host}:{parts.port}"
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme, netloc, path, "", ""))


def normalise_org(value: str) -> str:
    name = " ".join(value.strip().split())
    if not name:
        raise ValueError("organisation name must not be empty")
    return name.lower()


def normalise_cloud_asset(value: str) -> str:
    """Cloud asset key: '<provider>:<service>:<resource-id>', e.g. 'aws:s3:finbank-statements'."""
    key = value.strip().lower()
    if key.count(":") < 2 or any(not part for part in key.split(":", 2)):
        raise ValueError(f"cloud asset key must be 'provider:service:resource': {value!r}")
    return key


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _normalise_asset_key(value: str) -> str:
    """Key for ShadowAsset overlays: same key as the underlying asset node."""
    text = value.strip()
    if "://" in text:
        return normalise_url(text)
    if _is_ip(text):
        return normalise_ip(text)
    if text.count(":") >= 2:
        return normalise_cloud_asset(text)
    return normalise_hostname(text)


KEY_NORMALISERS = {
    NodeLabel.ORGANISATION: normalise_org,
    NodeLabel.ROOT_DOMAIN: normalise_hostname,
    NodeLabel.SUBDOMAIN: normalise_hostname,
    NodeLabel.IP_ADDRESS: normalise_ip,
    NodeLabel.ASN: normalise_asn,
    NodeLabel.CLOUD_ASSET: normalise_cloud_asset,
    NodeLabel.API_ENDPOINT: normalise_url,
    NodeLabel.TECHNOLOGY: normalise_cpe,
    NodeLabel.VULNERABILITY: normalise_cve,
    NodeLabel.TLS_CERTIFICATE: normalise_fingerprint,
    NodeLabel.THIRD_PARTY_VENDOR: normalise_hostname,
    NodeLabel.SHADOW_ASSET: _normalise_asset_key,
}


def canonical_key(label: NodeLabel | str, raw_key: str) -> str:
    """Return the canonical deduplication key for ``raw_key`` under ``label``."""
    return KEY_NORMALISERS[NodeLabel(label)](raw_key)


# ---------------------------------------------------------------------------
# Property enums
# ---------------------------------------------------------------------------


class AttributionDecision(StrEnum):
    """Decision vocabulary of the attribution result contract (docs/adr/ADR-006)."""

    OWNED = "Owned"
    NOT_OWNED = "NotOwned"
    INSUFFICIENT = "Insufficient"
    DISPUTED = "Disputed"


class CloudProvider(StrEnum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    ORACLE = "oracle"
    CLOUDFLARE = "cloudflare"
    OTHER = "other"


class ApiType(StrEnum):
    REST = "REST"
    SOAP = "SOAP"
    GRAPHQL = "GraphQL"
    UNKNOWN = "Unknown"


class AuthScheme(StrEnum):
    OAUTH2 = "OAuth2"
    JWT = "JWT"
    API_KEY = "APIKey"
    BASIC = "Basic"
    UNAUTHENTICATED = "Unauthenticated"
    UNKNOWN = "Unknown"


class ApiDiscoveryMethod(StrEnum):
    JS_BUNDLE = "js_bundle"
    OPENAPI = "openapi"
    WSDL = "wsdl"
    GRAPHQL_HINT = "graphql_hint"
    CSP_CONNECT_SRC = "csp_connect_src"
    TWIN = "twin"


class TechCategory(StrEnum):
    WEB_SERVER = "web_server"
    FRAMEWORK = "framework"
    CMS = "cms"
    DATABASE = "database"
    OPERATING_SYSTEM = "operating_system"
    LANGUAGE = "language"
    JS_LIBRARY = "js_library"
    CDN = "cdn"
    WAF = "waf"
    CLOUD_SERVICE = "cloud_service"
    OTHER = "other"


class CertIssuerTier(StrEnum):
    SELF_SIGNED = "self_signed"
    DV = "DV"
    OV = "OV"
    EV = "EV"
    UNKNOWN = "unknown"


class KeyType(StrEnum):
    RSA = "RSA"
    ECDSA = "ECDSA"
    ED25519 = "Ed25519"
    ML_DSA = "ML-DSA"
    OTHER = "other"


class PqcStatus(StrEnum):
    HYBRID_PQC = "hybrid_pqc"  # e.g. X25519MLKEM768 negotiated
    CLASSICAL_ONLY = "classical_only"  # ECDHE / DHE only
    UNKNOWN = "unknown"


class VendorCategory(StrEnum):
    CLOUD = "cloud"
    CDN = "cdn"
    PAYMENT = "payment"
    CRM = "crm"
    HR = "hr"
    ANALYTICS = "analytics"
    AUTH_SSO = "auth_sso"
    EXTERNAL_API = "external_api"
    OPEN_SOURCE = "open_source"
    EMAIL = "email"
    DNS = "dns"
    MONITORING = "monitoring"
    OTHER = "other"


class VendorDiscoveryMethod(StrEnum):
    CNAME = "cname"
    SPF = "spf"
    TXT = "txt"
    MX = "mx"
    NS = "ns"
    CSP = "csp"
    SCRIPT = "script"
    IFRAME = "iframe"
    OAUTH_REDIRECT = "oauth_redirect"
    JS_API = "js_api"  # API URL called from the organisation's own JavaScript
    TWIN = "twin"


# ---------------------------------------------------------------------------
# Per-label properties
#
# The canonical key already identifies the entity (CVE ID, CPE, fingerprint,
# URL, vendor root domain...), so properties never repeat it. Fields are
# optional wherever a later observation may update a node partially (for
# example the environment classifier setting only ``environment``); the graph
# ingester merges observations by key.
#
# Collectors may put fields that are not yet in the contract under
# ``attributes``; promote them to typed fields through a reviewed PR.
# ---------------------------------------------------------------------------


class NodeProperties(Contract):
    attributes: dict[str, Any] = Field(default_factory=dict, description="Escape hatch for uncontracted fields.")


class OrganisationProps(NodeProperties):
    name: str | None = Field(default=None, description="Display name; the key is the lower-cased name.")
    aliases: list[str] = Field(default_factory=list)
    is_root_org: bool = Field(default=False, description="True for the organisation whose surface is monitored.")


class AssetProps(NodeProperties):
    """Fields shared by all organisation-owned assets."""

    environment: Environment | None = None
    environment_confidence: Confidence | None = None
    criticality: UnitScore | None = Field(default=None, description="C in the risk formula.")
    criticality_reason: str | None = None
    attribution_score: Confidence | None = Field(
        default=None,
        description="Attribution support score. Uncalibrated heuristic, not a probability; never use it as Q.",
    )
    attribution_decision: AttributionDecision | None = None
    in_cmdb: bool | None = Field(default=None, description="None until compared against the CMDB seed.")


class RootDomainProps(AssetProps):
    registrar: str | None = None
    registrant_org: str | None = None
    registered_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    nameservers: list[str] = Field(default_factory=list)
    is_historical: bool = False


class SubdomainProps(AssetProps):
    resolves: bool | None = None
    is_wildcard: bool = False
    http_status: int | None = Field(default=None, ge=100, le=599)
    page_title: str | None = None
    is_login_portal: bool = False
    is_admin_interface: bool = False
    favicon_mmh3: int | None = Field(default=None, description="Shodan-compatible favicon MurmurHash3.")
    security_headers: dict[str, str] = Field(default_factory=dict)


class IPAddressProps(AssetProps):
    version: int | None = Field(default=None, ge=4, le=6)
    asn: str | None = Field(default=None, description="Current ASN ('AS<n>'); history kept via temporal fields.")
    cloud_provider: CloudProvider | None = None
    cloud_region: str | None = None
    cdn_provider: str | None = None
    reverse_dns: str | None = None
    open_ports: list[int] = Field(
        default_factory=list, description="From licensed scan data; evidence only, never an LLM scoring input."
    )


class ASNProps(NodeProperties):
    name: str | None = None
    org: str | None = None
    country: str | None = Field(default=None, min_length=2, max_length=2)


class CloudAssetProps(AssetProps):
    provider: CloudProvider | None = None
    service: str | None = None
    resource_id: str | None = None
    region: str | None = None
    publicly_accessible: bool | None = None


class APIEndpointProps(AssetProps):
    api_type: ApiType = ApiType.UNKNOWN
    version: str | None = Field(default=None, description="e.g. 'v1', 'v2'.")
    documented: bool = False
    doc_url: str | None = None
    auth_scheme: AuthScheme = AuthScheme.UNKNOWN
    discovered_via: list[ApiDiscoveryMethod] = Field(default_factory=list)


class TechnologyProps(NodeProperties):
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    category: TechCategory = TechCategory.OTHER


class VulnerabilityProps(NodeProperties):
    description: str | None = None
    published_at: AwareDatetime | None = None
    cvss_version: str | None = Field(default=None, pattern=r"^(3\.0|3\.1|4\.0)$")
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    epss_probability: Confidence | None = Field(default=None, description="Raw 30-day EPSS probability (0-1).")
    epss_percentile: UnitScore | None = Field(
        default=None, description="EPSS percentile as a fraction (0-1), as FIRST returns it. Used in the risk formula."
    )
    kev: bool = False
    kev_date_added: AwareDatetime | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    enrichment_source: str | None = Field(default=None, description="nvd | cve_org | vulnrichment")


class TLSCertificateProps(NodeProperties):
    subject_cn: str | None = None
    subject_org: str | None = Field(default=None, description="Subject O; meaningful only for OV/EV certificates.")
    sans: list[str] = Field(default_factory=list)
    issuer: str | None = None
    issuer_tier: CertIssuerTier = CertIssuerTier.UNKNOWN
    not_before: AwareDatetime | None = None
    not_after: AwareDatetime | None = None
    key_type: KeyType | None = None
    key_size: int | None = Field(default=None, gt=0)
    signature_algorithm: str | None = None
    tls_version: str | None = None
    negotiated_group: str | None = Field(default=None, description="e.g. 'X25519MLKEM768' or 'x25519'.")
    pqc_status: PqcStatus = PqcStatus.UNKNOWN


class ThirdPartyVendorProps(NodeProperties):
    name: str | None = None
    category: VendorCategory = VendorCategory.OTHER
    whois_org: str | None = None
    discovered_via: list[VendorDiscoveryMethod] = Field(default_factory=list)


class ShadowAssetProps(NodeProperties):
    underlying_label: NodeLabel
    attribution_score: Confidence
    attribution_chain: list[str] = Field(
        min_length=1, description="Human-readable signals that tie the asset to the organisation."
    )
    in_cmdb: bool = False


PROPERTIES_BY_LABEL: dict[NodeLabel, type[NodeProperties]] = {
    NodeLabel.ORGANISATION: OrganisationProps,
    NodeLabel.ROOT_DOMAIN: RootDomainProps,
    NodeLabel.SUBDOMAIN: SubdomainProps,
    NodeLabel.IP_ADDRESS: IPAddressProps,
    NodeLabel.ASN: ASNProps,
    NodeLabel.CLOUD_ASSET: CloudAssetProps,
    NodeLabel.API_ENDPOINT: APIEndpointProps,
    NodeLabel.TECHNOLOGY: TechnologyProps,
    NodeLabel.VULNERABILITY: VulnerabilityProps,
    NodeLabel.TLS_CERTIFICATE: TLSCertificateProps,
    NodeLabel.THIRD_PARTY_VENDOR: ThirdPartyVendorProps,
    NodeLabel.SHADOW_ASSET: ShadowAssetProps,
}


def validate_node_properties(label: NodeLabel | str, properties: dict[str, Any]) -> NodeProperties:
    return PROPERTIES_BY_LABEL[NodeLabel(label)].model_validate(properties)


class NodeRef(Contract):
    """Pointer to a node by label and canonical key."""

    label: NodeLabel
    key: str
