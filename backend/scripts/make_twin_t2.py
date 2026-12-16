"""Generate the synthetic T2 snapshot from T1 (#14).

    python -m scripts.make_twin_t2

T2 is a full snapshot one week after T1: every T1 record is carried over unchanged
(same twin evidence payload, so the same content-addressed evidence ID), then the
storyboard changes are applied. All names, versions and identifiers are fictional;
CVE-2099-41001 is deliberately outside the real CVE range.

Storyboard changes:
  1. Exposed UAT API: uat-cards now resolves publicly and exposes an undocumented,
     unauthenticated REST endpoint.
  2. Dangling CNAME: status -> status.example is still delegated, but the target no
     longer resolves (the SaaS account was closed).
  3. Fourth-party JavaScript on the login page: login loads a chat widget (third party)
     that loads a library CDN (fourth party) running widgetlib 2.1.0. Per #62, script
     origins are LOADS_SCRIPT -> ThirdPartyVendor and software is RUNS_TECH -> Technology.
  4. New KEV-listed vulnerability: widgetlib 2.1.0 is AFFECTED_BY CVE-2099-41001, added
     to the (fictional) KEV list between T1 and T2.
  5. Certificate near expiry: payments now presents a certificate expiring 20 days after T2.
  6. Shadow subdomain: beta, a login portal absent from the CMDB.
  7. Removed asset: archive was decommissioned (node and its OWNS edge are gone).

Evaluation labels stay separate. Beta's attribution is an Inferred observation
derived from the synthetic certificate through the same connector as a stored scan.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.layer1_osint.base import ObservationFactory
from app.layer2_graph.attribution_connector import CandidateProfile, build_request, result_to_observations
from app.layer3_ai.attribution_ml import attribute_asset
from app.schemas import EdgeType, NodeLabel, NodeRef, Observation, ObservationBatch, Source

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
T1_FILE = TWIN / "snapshot_t1_baseline.json"
T2_FILE = TWIN / "snapshot_t2_drift.json"

ROOT = "finbank-demo.internal"
TAKEN_AT = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
# The evidence store is append-only. Reusing the preview scan would retain its
# Observed beta verdict alongside the corrected Inferred observation.
T2_SCAN_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:au-vigilgraph:twin:finbank-demo:t2:v2:scan"))
T2_SNAPSHOT_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:au-vigilgraph:twin:finbank-demo:t2:v2:snapshot"))

L, E = NodeLabel, EdgeType
REMOVED_HOSTS = {f"archive.{ROOT}"}
DANGLING_EDGE = (E.CNAME_DELEGATES, f"status.{ROOT}", "status.example")
WIDGETLIB = "cpe:2.3:a:widgetlib_demo:widgetlib:2.1.0:*:*:*:*:*:*:*"
CVE = "CVE-2099-41001"
PAYMENTS_CERT = hashlib.sha256(b"synthetic:t2:payments.finbank-demo.internal").hexdigest()
BETA_CERT = hashlib.sha256(b"synthetic:t2:beta.finbank-demo.internal").hexdigest()


def _twin_evidence(kind: str, properties: dict[str, Any], *, label: NodeLabel | None = None, key: str | None = None,
                   edge: dict[str, str] | None = None) -> dict[str, Any]:
    """The same evidence shape as T1, so unchanged records keep their evidence IDs."""
    payload: dict[str, Any] = {"synthetic": True, "kind": kind}
    if kind == "node":
        payload.update(label=str(label), key=key)
    else:
        payload["edge"] = edge
    payload["properties"] = properties
    return {"type": "twin_fixture", "payload": payload}


class Builder:
    def __init__(self) -> None:
        self.f = ObservationFactory(T2_SCAN_ID, TAKEN_AT)
        self.out: list[Observation] = []

    def node(self, label: NodeLabel, key: str, properties: dict[str, Any], confidence: float = 1.0) -> Observation:
        evidence = _twin_evidence("node", properties, label=label, key=key)
        observation = self.f.node(Source.TWIN, label, key, properties, evidence, confidence)
        self.out.append(observation)
        return observation

    def edge(self, edge_type: EdgeType, from_label: NodeLabel, from_key: str, to_label: NodeLabel, to_key: str,
             properties: dict[str, Any], confidence: float = 1.0) -> None:
        spec = {"type": str(edge_type), "from_label": str(from_label), "from_key": from_key,
                "to_label": str(to_label), "to_key": to_key}
        evidence = _twin_evidence("edge", properties, edge=spec)
        self.out.append(self.f.edge(Source.TWIN, edge_type, from_label, from_key, to_label, to_key, properties,
                                    evidence, confidence))


def carry_over(b: Builder, t1: ObservationBatch) -> None:
    for o in t1.observations:
        if o.kind == "node":
            if o.key in REMOVED_HOSTS:
                continue
            b.node(o.label, o.key, o.properties, o.confidence)
            continue
        e = o.edge
        if e.from_key in REMOVED_HOSTS or e.to_key in REMOVED_HOSTS:
            continue
        props = dict(o.properties)
        if (e.type, e.from_key, e.to_key) == DANGLING_EDGE:
            props.update(dangling=True, dangling_reason="CNAME target returns NXDOMAIN")
        b.edge(e.type, e.from_label, e.from_key, e.to_label, e.to_key, props, o.confidence)


def storyboard(b: Builder, organisation: str) -> None:
    uat = f"uat-cards.{ROOT}"
    api = f"https://{uat}/api/v2/cards"
    b.node(L.IP_ADDRESS, "192.0.2.77", {"version": 4})
    b.edge(E.RESOLVES_TO, L.SUBDOMAIN, uat, L.IP_ADDRESS, "192.0.2.77", {"record_type": "A"})
    b.node(L.API_ENDPOINT, api, {"api_type": "REST", "version": "v2", "documented": False,
                                 "auth_scheme": "Unauthenticated", "discovered_via": ["twin"]})
    b.edge(E.EXPOSES_API, L.SUBDOMAIN, uat, L.API_ENDPOINT, api, {})

    login = f"login.{ROOT}"
    b.node(L.THIRD_PARTY_VENDOR, "chatwidget.example", {"name": "Example Chat Widget", "category": "crm",
                                                        "discovered_via": ["twin"]})
    b.node(L.THIRD_PARTY_VENDOR, "libcdn.example", {"name": "Example Library CDN", "category": "open_source",
                                                    "discovered_via": ["twin"]})
    b.edge(E.LOADS_SCRIPT, L.SUBDOMAIN, login, L.THIRD_PARTY_VENDOR, "chatwidget.example",
           {"script_url": "https://widget.chatwidget.example/v3/loader.js", "page_url": f"https://{login}/",
            "sri_present": False})
    b.edge(E.LOADS_SCRIPT, L.THIRD_PARTY_VENDOR, "chatwidget.example", L.THIRD_PARTY_VENDOR, "libcdn.example",
           {"script_url": "https://assets.libcdn.example/widgetlib/2.1.0/widgetlib.min.js", "sri_present": False})
    b.node(L.TECHNOLOGY, WIDGETLIB, {"vendor": "widgetlib_demo", "product": "widgetlib", "version": "2.1.0",
                                     "category": "js_library"})
    b.edge(E.RUNS_TECH, L.THIRD_PARTY_VENDOR, "libcdn.example", L.TECHNOLOGY, WIDGETLIB, {})
    b.node(L.VULNERABILITY, CVE, {
        "description": "Synthetic demo advisory: script injection in widgetlib before 2.4.0.",
        "published_at": "2026-12-10T00:00:00Z", "cvss_version": "3.1", "cvss_score": 8.1,
        "epss_percentile": 0.96, "kev": True, "kev_date_added": "2026-12-17T00:00:00Z",
    })
    b.edge(E.AFFECTED_BY, L.TECHNOLOGY, WIDGETLIB, L.VULNERABILITY, CVE,
           {"matched_cpe": WIDGETLIB})

    payments = f"payments.{ROOT}"
    b.node(L.TLS_CERTIFICATE, PAYMENTS_CERT, {"subject_cn": payments, "sans": [payments],
                                              "not_after": "2027-01-08T00:00:00Z"})
    b.edge(E.PROTECTED_BY, L.SUBDOMAIN, payments, L.TLS_CERTIFICATE, PAYMENTS_CERT, {"protection_type": "tls"})

    beta = f"beta.{ROOT}"
    host = b.node(L.SUBDOMAIN, beta, {"page_title": "FinBank Demo | Beta Login", "is_login_portal": True})
    b.edge(E.OWNS, L.ROOT_DOMAIN, ROOT, L.SUBDOMAIN, beta, {})
    b.node(L.IP_ADDRESS, "192.0.2.88", {"version": 4})
    b.edge(E.RESOLVES_TO, L.SUBDOMAIN, beta, L.IP_ADDRESS, "192.0.2.88", {"record_type": "A"})
    cert = b.node(L.TLS_CERTIFICATE, BETA_CERT, {
        "subject_cn": beta, "subject_org": organisation, "issuer_tier": "OV", "sans": [beta],
        "not_after": "2027-08-31T00:00:00Z",
    })
    b.edge(E.PROTECTED_BY, L.SUBDOMAIN, beta, L.TLS_CERTIFICATE, BETA_CERT, {"protection_type": "tls"})

    # ADR-006 keeps ownership separate from the inventory lookup performed at diff time.
    asset = NodeRef(label=L.SUBDOMAIN, key=beta)
    candidate = CandidateProfile(org_key=organisation.lower(), name=organisation, root_domains=(ROOT,))
    request = build_request(asset, candidate, [host, cert], cmdb=None, collection_run_id=T2_SCAN_ID)
    b.out.extend(result_to_observations(attribute_asset(request.payload), asset=asset,
                                        scan_id=T2_SCAN_ID, inferred_at=TAKEN_AT))


def build() -> ObservationBatch:
    t1 = ObservationBatch.model_validate_json(T1_FILE.read_bytes())
    b = Builder()
    carry_over(b, t1)
    storyboard(b, t1.organisation)
    return ObservationBatch(
        snapshot_id=T2_SNAPSHOT_ID, scan_id=T2_SCAN_ID, organisation=t1.organisation, taken_at=TAKEN_AT,
        description="Synthetic T2 snapshot, one week after T1. Storyboard changes: exposed UAT API, dangling "
                    "CNAME, fourth-party script on the login page, new KEV-listed vulnerability, certificate "
                    "near expiry, shadow subdomain absent from the CMDB, decommissioned archive host.",
        observations=b.out,
    )


def main() -> int:
    batch = build()
    text = json.dumps(batch.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
    T2_FILE.write_text(text, encoding="utf-8", newline="\n")
    nodes = sum(o.kind == "node" for o in batch.observations)
    print(json.dumps({"file": str(T2_FILE.relative_to(TWIN.parent)), "observations": len(batch.observations),
                      "nodes": nodes, "edges": len(batch.observations) - nodes}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
