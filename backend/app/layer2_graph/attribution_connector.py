"""Graph-to-attribution connector (ADR-006).

Translates graph ``Observation`` records into the attribution request contract
``au-vigilgraph.osint-attribution-request/1.0`` consumed by
``layer3_ai.attribution_ml.attribute_asset``, and translates the
``au-vigilgraph.ml-attribution-result/1.0`` result back into Inferred
``Observation`` records for the graph ingester.

The connector is pure: no network, no database, no clock. The graph layer
selects which observations relate to the asset (see ``related observations``
in docs/adr/ADR-006-graph-to-attribution-handoff.md) and passes them in.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from app.schemas import (
    EdgeType,
    EvidenceStatus,
    NodeLabel,
    NodeRef,
    Observation,
    REASONING_SOURCES,
    ScopeManifest,
    Source,
    canonical_json,
    content_hash,
    node_id,
)
from app.schemas.nodes import CertIssuerTier

REQUEST_CONTRACT = "au-vigilgraph.osint-attribution-request/1.0"
RESULT_CONTRACT_MAJOR = "au-vigilgraph.ml-attribution-result/1."

#: Attribution observation types the connector emits (rule set 1.1.x vocabulary).
WHOIS_ORG = "whois_org"
TLS_SAN = "tls_san"
TLS_CERT_SUBJECT_ORG = "tls_cert_subject_org"
DNS_CNAME_TARGET = "dns_cname_target"
ASN = "asn"
FAVICON_MMH3 = "favicon_mmh3"

_OV_EV = {CertIssuerTier.OV, CertIssuerTier.EV}


@dataclass(frozen=True)
class CandidateProfile:
    """Identity profile of the candidate organisation, read from the graph:
    the Organisation node plus the RootDomain and ASN nodes it OWNS."""

    org_key: str
    name: str
    aliases: tuple[str, ...] = ()
    root_domains: tuple[str, ...] = ()
    asns: tuple[str, ...] = ()
    favicon_mmh3: tuple[str, ...] = ()


@dataclass(frozen=True)
class CmdbStatus:
    """Outcome of a CMDB lookup. ``None`` in place of this object means no lookup
    happened, which is not the same as "not in the CMDB"."""

    matched: bool
    snapshot_id: str | None = None

    @classmethod
    def from_in_cmdb(cls, in_cmdb: bool | None, snapshot_id: str | None = None) -> CmdbStatus | None:
        return None if in_cmdb is None else cls(matched=in_cmdb, snapshot_id=snapshot_id)


@dataclass(frozen=True)
class ScopeReference:
    manifest: ScopeManifest
    manifest_sha256: str
    in_manifest: bool


@dataclass
class AttributionRequest:
    payload: dict[str, Any]
    #: attribution observation_id -> graph evidence_id, for tracing results back.
    evidence_by_observation: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Graph -> request
# ---------------------------------------------------------------------------


def _source_label(obs: Observation) -> str:
    """'<collector>' or '<collector>:<upstream host>', so independent upstreams stay distinct."""
    url = obs.raw_evidence.source_url
    host = urlsplit(url).hostname if url else None
    return f"{obs.source}:{host}" if host else str(obs.source)


def _collected_at(obs: Observation) -> str:
    return obs.observed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _signals(obs: Observation, asset: NodeRef) -> list[tuple[str, str]]:
    """Return (observation_type, raw value) pairs carried by one graph observation."""
    props = obs.properties
    if obs.kind == "node":
        if obs.label is NodeLabel.ROOT_DOMAIN and props.get("registrant_org"):
            return [(WHOIS_ORG, props["registrant_org"])]
        if obs.label is NodeLabel.TLS_CERTIFICATE:
            out = [(TLS_SAN, san) for san in props.get("sans", [])]
            if props.get("subject_org") and CertIssuerTier(props.get("issuer_tier", "unknown")) in _OV_EV:
                out.append((TLS_CERT_SUBJECT_ORG, props["subject_org"]))
            return out
        if obs.label is NodeLabel.IP_ADDRESS and props.get("asn"):
            return [(ASN, props["asn"])]
        if obs.label in (NodeLabel.SUBDOMAIN, NodeLabel.ROOT_DOMAIN) and props.get("favicon_mmh3") is not None:
            return [(FAVICON_MMH3, str(props["favicon_mmh3"]))]
        return []
    edge = obs.edge
    assert edge is not None
    if edge.type is EdgeType.CNAME_DELEGATES and edge.from_key == asset.key:
        return [(DNS_CNAME_TARGET, props.get("target") or edge.to_key)]
    if edge.type is EdgeType.ANNOUNCED_BY:
        return [(ASN, edge.to_key)]
    return []


def build_request(
    asset: NodeRef,
    candidate: CandidateProfile,
    related: Iterable[Observation],
    *,
    cmdb: CmdbStatus | None,
    scope: ScopeReference | None = None,
    collection_run_id: str | None = None,
    request_id: str | None = None,
) -> AttributionRequest:
    """Build one attribution request: one asset x one candidate organisation.

    ``related`` are the stored observations of the asset and its neighbours
    (registrable RootDomain, served certificates, resolved IPs, outgoing CNAMEs).
    Reasoning outputs (rule/ML/LLM) are skipped so attribution never consumes
    its own conclusions. Manifest membership travels as ``scope_reference``,
    never as an observation, and CMDB status travels only as ``cmdb_lookup``.
    """
    observations: list[dict[str, Any]] = []
    evidence_by_observation: dict[str, str] = {}
    for obs in related:
        if obs.source in REASONING_SOURCES:
            continue
        counts: dict[str, int] = {}
        for obs_type, value in _signals(obs, asset):
            n = counts.get(obs_type, 0)
            counts[obs_type] = n + 1
            attribution_id = f"{obs.observation_id}/{obs_type}/{n}"
            observations.append(
                {
                    "observation_id": attribution_id,
                    "observation_type": obs_type,
                    "value": value,
                    "source": _source_label(obs),
                    "source_confidence": obs.confidence,
                    "collected_at": _collected_at(obs),
                    # Evidence is content-addressed, so evidence_id is the artefact's SHA-256.
                    "evidence_ref": {"evidence_id": obs.evidence_id, "artifact_sha256": obs.evidence_id},
                    "evidence_status": str(obs.evidence_status),
                }
            )
            evidence_by_observation[attribution_id] = obs.evidence_id
    observations.sort(key=lambda o: o["observation_id"])

    payload: dict[str, Any] = {
        "contract_version": REQUEST_CONTRACT,
        "asset": {"asset_id": node_id(asset.label, asset.key), "asset_type": str(asset.label), "value": asset.key},
        "candidate_organisation": {
            "org_id": node_id(NodeLabel.ORGANISATION, candidate.org_key),
            "name": candidate.name,
            "aliases": list(candidate.aliases),
            "root_domains": list(candidate.root_domains),
            "asns": list(candidate.asns),
            "favicon_mmh3": list(candidate.favicon_mmh3),
        },
        "observations": observations,
    }
    if request_id:
        payload["request_id"] = request_id
    if collection_run_id:
        payload["collection_run_id"] = collection_run_id
    if cmdb is not None:
        payload["cmdb_lookup"] = {"performed": True, "matched": cmdb.matched}
        if cmdb.snapshot_id:
            payload["cmdb_lookup"]["cmdb_snapshot_id"] = cmdb.snapshot_id
    if scope is not None:
        payload["scope_reference"] = {
            "manifest_id": scope.manifest.manifest_id,
            "manifest_sha256": scope.manifest_sha256,
            "in_manifest": scope.in_manifest,
        }
    return AttributionRequest(payload=payload, evidence_by_observation=evidence_by_observation)


# ---------------------------------------------------------------------------
# Result -> graph observations
# ---------------------------------------------------------------------------


def _evidence_ids(result: dict[str, Any]) -> list[str]:
    ids = {
        item["evidence_ref"]["evidence_id"]
        for bucket in ("supporting_evidence", "conflicting_evidence")
        for item in result.get(bucket, [])
    }
    return sorted(ids)


_OUTPUT_NAMESPACE = uuid.UUID("3a7c2f4e-8d1b-4c6a-9e5f-2b0d7a1c4e93")


def _output_id(scan_id: str, asset: NodeRef, result_hash: str, label: NodeLabel) -> str:
    """Stable per (scan, asset, result content, output label): retries reuse the same ID."""
    name = canonical_json({"scan": scan_id, "asset": node_id(asset.label, asset.key), "result": result_hash,
                           "label": str(label)})
    return str(uuid.uuid5(_OUTPUT_NAMESPACE, name))


def result_to_observations(
    result: dict[str, Any], *, asset: NodeRef, scan_id: str, inferred_at: datetime
) -> list[Observation]:
    """Turn an attribution result into Inferred graph observations.

    ``inferred_at`` is when the inference ran (the caller's clock, not "now" here), and
    observation IDs are derived from the scan, asset, result content and output label,
    so replaying or retrying the same result produces identical observations.

    * Always (when any evidence was weighed): an update of the asset node with
      ``attribution_decision`` and ``attribution_score`` (the uncalibrated support
      score; never used as the risk formula's Q).
    * Only when ``shadow_asset_candidate`` is ``true``: a ShadowAsset overlay.
      ``null`` (CMDB not consulted) leaves ``in_cmdb`` unknown and adds no overlay.
    """
    version = result.get("contract_version", "")
    if not version.startswith(RESULT_CONTRACT_MAJOR):
        raise ValueError(f"unsupported attribution result contract: {version!r}")
    if result["asset"]["asset_id"] != node_id(asset.label, asset.key):
        raise ValueError("result is for a different asset")

    derived_from = _evidence_ids(result)
    if not derived_from:
        return []

    score_model = result["score_model"]
    support = float(score_model["support_score"])
    source = Source.ML if score_model.get("model_version") else Source.RULE
    result_hash = content_hash(result)
    common = dict(
        scan_id=scan_id,
        observed_at=inferred_at,
        source=source,
        kind="node",
        key=asset.key,
        raw_evidence={"type": "model_output", "payload": result},
        confidence=support,
        evidence_status=EvidenceStatus.INFERRED,
        derived_from=derived_from,
    )
    out = [
        Observation.model_validate(
            {
                **common,
                "observation_id": _output_id(scan_id, asset, result_hash, asset.label),
                "label": asset.label,
                "properties": {"attribution_decision": result["decision"], "attribution_score": support},
            }
        )
    ]
    if result.get("shadow_asset_candidate") is True:
        chain = [reason["message"] for reason in result.get("reasons", [])] or [result["decision"]]
        out.append(
            Observation.model_validate(
                {
                    **common,
                    "observation_id": _output_id(scan_id, asset, result_hash, NodeLabel.SHADOW_ASSET),
                    "label": NodeLabel.SHADOW_ASSET,
                    "properties": {
                        "underlying_label": asset.label,
                        "attribution_score": support,
                        "attribution_chain": chain,
                        "in_cmdb": False,
                    },
                }
            )
        )
    return out
