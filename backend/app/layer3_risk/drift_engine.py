"""Factual drift between two snapshots (#14).

Compares two observation batches by canonical key (node: label + key; edge: type + both
endpoints) and by content hash of the merged properties, and returns what was added,
removed and modified, with the evidence IDs behind each change.

A difference between two snapshots states what changed, not why: titles describe the
observed facts only, and severities rank how urgently an analyst should look, not a
risk score (risk stays with ``risk_scorer``).

Within one snapshot, several observations of the same element are merged the way the
ingester merges them (``app.layer2_graph.snapshot``).
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from app.layer2_graph.snapshot import Element, snapshot_state
from app.schemas import (
    ChangeCategory,
    ChangeType,
    DriftChange,
    DriftDiffResponse,
    EdgeType,
    FieldChange,
    NodeLabel,
    ObservationBatch,
)
from app.schemas.common import Environment
from app.schemas.findings import Severity
from app.schemas.nodes import AttributionDecision

__all__ = ["EXPIRY_WINDOW_DAYS", "diff_batches", "snapshot_state"]

EXPIRY_WINDOW_DAYS = 30
URGENT_EXPIRY_DAYS = 7
_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_HOSTS = {NodeLabel.ROOT_DOMAIN, NodeLabel.SUBDOMAIN}
_VENDOR_EDGES = {EdgeType.DEPENDS_ON, EdgeType.LOADS_SCRIPT, EdgeType.AUTHENTICATES_VIA, EdgeType.CNAME_DELEGATES}


def _flatten(props: dict[str, Any]) -> dict[str, Any]:
    flat = {k: v for k, v in props.items() if k != "attributes"}
    for k, v in (props.get("attributes") or {}).items():
        flat[f"attributes.{k}"] = v
    return flat


def _field_changes(before: dict[str, Any], after: dict[str, Any]) -> list[FieldChange]:
    a, b = _flatten(before), _flatten(after)
    return [FieldChange(field=name, before=a.get(name), after=b.get(name))
            for name in sorted(a.keys() | b.keys()) if a.get(name) != b.get(name)]


def _days_until(value: Any, at: datetime) -> int | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (moment - at).days


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


class _Classifier:
    def __init__(self, t2_taken_at: datetime, cmdb: set[str] | None, window: int) -> None:
        self.at, self.cmdb, self.window = t2_taken_at, cmdb, window

    def _cmdb_match(self, el: Element) -> bool | None:
        """Whether a completed inventory lookup found the host: the node's own ``in_cmdb`` when set,
        else the CMDB export of this organisation; None when no lookup was made."""
        if isinstance(el.props.get("in_cmdb"), bool):
            return el.props["in_cmdb"]
        if self.cmdb is not None:
            return el.key in self.cmdb
        return None

    def node(self, change: ChangeType, el: Element, before: Element | None) -> tuple[ChangeCategory, Severity, str]:
        label, p = el.label, el.props
        if label in _HOSTS:
            if change is ChangeType.ADDED:
                login = " (login portal)" if p.get("is_login_portal") else ""
                matched, decision = self._cmdb_match(el), p.get("attribution_decision")
                # Attribution contract (osint-ml-attribution-v1 2.4): a shadow asset needs an Owned
                # decision and a completed inventory lookup that did not find the host.
                if matched is False and decision == AttributionDecision.OWNED.value:
                    return (ChangeCategory.SHADOW_ASSET, Severity.HIGH if login else Severity.MEDIUM,
                            f"New host {el.key}{login} is not in the CMDB")
                if matched is False:
                    return (ChangeCategory.ASSET, Severity.LOW,
                            f"New host {el.key}{login}, not in the CMDB (attribution: {decision or 'not assessed'})")
                return ChangeCategory.ASSET, Severity.LOW, f"New host {el.key}{login}"
            if change is ChangeType.REMOVED:
                return ChangeCategory.ASSET, Severity.INFO, f"Host {el.key} is no longer observed"
            return ChangeCategory.ASSET, Severity.LOW, f"Host {el.key} changed"
        if label is NodeLabel.API_ENDPOINT:
            if change is ChangeType.REMOVED:
                return ChangeCategory.API, Severity.INFO, f"API endpoint {el.key} is no longer observed"
            traits = []
            if p.get("documented") is False:
                traits.append("undocumented")
            if p.get("auth_scheme") == "Unauthenticated":
                traits.append("unauthenticated")
            severity = {2: Severity.HIGH, 1: Severity.MEDIUM}.get(len(traits), Severity.LOW)
            verb = "New" if change is ChangeType.ADDED else "Changed"
            suffix = f" ({', '.join(traits)})" if traits else ""
            return ChangeCategory.API, severity, f"{verb} API endpoint {el.key}{suffix}"
        if label is NodeLabel.VULNERABILITY:
            newly_kev = p.get("kev") is True and (before is None or before.props.get("kev") is not True)
            if change is not ChangeType.REMOVED and newly_kev:
                added = f" (added {str(p['kev_date_added'])[:10]})" if p.get("kev_date_added") else ""
                return ChangeCategory.KEV, Severity.CRITICAL, f"{el.key} is now KEV-listed{added}"
            if change is ChangeType.REMOVED:
                return ChangeCategory.VULNERABILITY, Severity.INFO, f"{el.key} no longer matched"
            score = p.get("cvss_score")
            verb = "New" if change is ChangeType.ADDED else "Changed"
            if score is None:
                # Unscored is not "scored zero": it needs an analyst, so it ranks medium.
                return ChangeCategory.VULNERABILITY, Severity.MEDIUM, f"{verb} vulnerability {el.key} (no CVSS score)"
            severity = Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW
            return ChangeCategory.VULNERABILITY, severity, f"{verb} vulnerability {el.key} (CVSS {score})"
        if label is NodeLabel.TLS_CERTIFICATE:
            subject = p.get("subject_cn") or el.key[:16]
            if change is ChangeType.REMOVED:
                return ChangeCategory.CERTIFICATE, Severity.INFO, f"Certificate for {subject} no longer presented"
            days = _days_until(p.get("not_after"), self.at)
            if days is not None and days < 0:
                return ChangeCategory.CERTIFICATE, Severity.HIGH, f"Certificate for {subject} has expired"
            if days is not None and days <= self.window:
                severity = Severity.HIGH if days <= URGENT_EXPIRY_DAYS else Severity.MEDIUM
                return ChangeCategory.CERTIFICATE, severity, f"Certificate for {subject} expires in {days} days"
            verb = "New" if change is ChangeType.ADDED else "Changed"
            return ChangeCategory.CERTIFICATE, Severity.INFO, f"{verb} certificate for {subject}"
        if label is NodeLabel.TECHNOLOGY:
            name = " ".join(str(p[k]) for k in ("product", "version") if p.get(k)) or el.key
            verb = {"added": "New", "removed": "No longer observed:", "modified": "Changed"}[change.value]
            return ChangeCategory.TECHNOLOGY, Severity.LOW if change is ChangeType.ADDED else Severity.INFO, \
                f"{verb} technology {name}"
        if label is NodeLabel.THIRD_PARTY_VENDOR:
            name = p.get("name") or el.key
            verb = {"added": "New", "removed": "No longer observed:", "modified": "Changed"}[change.value]
            return ChangeCategory.DEPENDENCY, Severity.LOW if change is ChangeType.ADDED else Severity.INFO, \
                f"{verb} third-party vendor {name}"
        verb = {"added": "New", "removed": "No longer observed:", "modified": "Changed"}[change.value]
        return ChangeCategory.ASSET, Severity.INFO, f"{verb} {label} {el.key}"

    def edge(self, change: ChangeType, el: Element, before: Element | None) -> tuple[ChangeCategory, Severity, str]:
        t, p, src, dst = el.edge_type, el.props, el.from_key, el.to_key
        removed = change is ChangeType.REMOVED
        if t is EdgeType.CNAME_DELEGATES and not removed and p.get("dangling") is True and (
                before is None or before.props.get("dangling") is not True):
            reason = f" ({p['dangling_reason']})" if p.get("dangling_reason") else ""
            target = p.get("target") or dst
            return ChangeCategory.DEPENDENCY, Severity.HIGH, f"Dangling CNAME: {src} points to {target}{reason}"
        if t is EdgeType.LOADS_SCRIPT and not removed:
            if el.from_label is NodeLabel.THIRD_PARTY_VENDOR:
                return ChangeCategory.DEPENDENCY, Severity.MEDIUM, f"Fourth-party script: {src} now loads {dst}"
            sri = "" if p.get("sri_present") is not False else " without Subresource Integrity"
            return (ChangeCategory.DEPENDENCY, Severity.MEDIUM if sri else Severity.LOW,
                    f"{src} now loads a script from {dst}{sri}")
        if t is EdgeType.AFFECTED_BY:
            if removed:
                return ChangeCategory.VULNERABILITY, Severity.INFO, f"{dst} no longer matched to {src}"
            # Technology -> CVE is a generic product/version match; only an applicability verdict
            # (Asset -> CVE) establishes that a CVE affects something.
            verdict = p.get("applicability_verdict")
            if verdict == "applies":
                return ChangeCategory.VULNERABILITY, Severity.LOW, f"{src} is affected by {dst}"
            if verdict == "not_applies":
                return ChangeCategory.VULNERABILITY, Severity.INFO, f"{dst} does not apply to {src}"
            if verdict == "uncertain":
                return (ChangeCategory.VULNERABILITY, Severity.LOW,
                        f"{src} may be affected by {dst} (applicability uncertain)")
            return (ChangeCategory.VULNERABILITY, Severity.LOW,
                    f"{src} is a potential match for {dst} (applicability not established)")
        if t in _VENDOR_EDGES or (t is EdgeType.PROTECTED_BY and el.to_label is NodeLabel.THIRD_PARTY_VENDOR):
            category = ChangeCategory.DEPENDENCY
        elif t is EdgeType.EXPOSES_API:
            category = ChangeCategory.API
        elif t is EdgeType.RUNS_TECH:
            category = ChangeCategory.TECHNOLOGY
        elif t is EdgeType.PROTECTED_BY:
            category = ChangeCategory.CERTIFICATE
        else:
            category = ChangeCategory.ASSET
        verb = {"added": "New", "removed": "Removed", "modified": "Changed"}[change.value]
        return category, Severity.INFO, f"{verb} {t}: {src} -> {dst}"


def _technology_shifts(changes: list[tuple[ChangeType, Element, Element | None]]) -> list[tuple[ChangeType, Element,
                                                                                               Element | None]]:
    """A version change gives a new Technology key: pair a removed and an added Technology of the same
    vendor and product into one modification. Only one-to-one transitions are paired; when a product
    has several added or several removed versions, which went to which is unknown, so they stay
    separate additions and removals."""
    groups: dict[tuple[Any, Any], dict[ChangeType, list[Element]]] = {}
    for change, e, _ in changes:
        if change in (ChangeType.ADDED, ChangeType.REMOVED) and e.label is NodeLabel.TECHNOLOGY \
                and e.props.get("product"):
            slot = groups.setdefault((e.props.get("vendor"), e.props.get("product")), {})
            slot.setdefault(change, []).append(e)
    pairs = [(g[ChangeType.REMOVED][0], g[ChangeType.ADDED][0]) for g in groups.values()
             if len(g.get(ChangeType.REMOVED, [])) == 1 and len(g.get(ChangeType.ADDED, [])) == 1]
    if not pairs:
        return changes
    skip = {id(e) for pair in pairs for e in pair}
    out = [c for c in changes if id(c[1]) not in skip]
    for old, new in pairs:
        out.append((ChangeType.MODIFIED, new, old))
    return out


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------


def diff_batches(t1: ObservationBatch, t2: ObservationBatch, *, cmdb: set[str] | None = None,
                 expiry_window_days: int = EXPIRY_WINDOW_DAYS) -> DriftDiffResponse:
    """Added, removed and modified records between ``t1`` and ``t2``.

    ``cmdb``: canonical host keys of the asset inventory; added hosts outside it are reported as
    shadow assets. Without it, no shadow classification is made.
    """
    before, after = snapshot_state(t1.observations), snapshot_state(t2.observations)
    raw: list[tuple[ChangeType, Element, Element | None]] = []
    for ident in after.keys() - before.keys():
        raw.append((ChangeType.ADDED, after[ident], None))
    for ident in before.keys() - after.keys():
        raw.append((ChangeType.REMOVED, before[ident], None))
    for ident in after.keys() & before.keys():
        if after[ident].content_hash != before[ident].content_hash:
            raw.append((ChangeType.MODIFIED, after[ident], before[ident]))
    raw = _technology_shifts(raw)

    classify = _Classifier(t2.taken_at, cmdb, expiry_window_days)
    changes: list[DriftChange] = []
    for change, el, old in raw:
        fields = []
        evidence = sorted(el.evidence_ids)
        if change is ChangeType.MODIFIED and old is not None:
            fields = _field_changes(old.props, el.props)
            evidence = sorted({*old.evidence_ids, *el.evidence_ids})
            old_env, new_env = old.props.get("environment"), el.props.get("environment")
            if el.kind == "node" and old_env != new_env:
                # Environment and exposure can change together. Keep both independently filterable.
                env_fields = {"environment", "environment_confidence"}
                changes.append(DriftChange(
                    change_type=change, category=ChangeCategory.ENVIRONMENT, label=el.label, key=el.key,
                    title=f"{el.label} {el.key} environment changed from {old_env or 'unclassified'} "
                          f"to {new_env or 'unclassified'}",
                    field_changes=[f for f in fields if f.field in env_fields],
                    severity=Severity.MEDIUM if Environment.PRODUCTION.value in (old_env, new_env) else Severity.LOW,
                    evidence_ids=evidence,
                ))
                fields = [f for f in fields if f.field not in env_fields]
                if not fields:
                    continue
        category, severity, title = (classify.node if el.kind == "node" else classify.edge)(change, el, old)
        if el.label is NodeLabel.TECHNOLOGY and old is not None and old.key != el.key:
            fields.insert(0, FieldChange(field="key", before=old.key, after=el.key))
            title = (f"Technology {el.props.get('product')} changed from version {old.props.get('version')} "
                     f"to {el.props.get('version')}")
        changes.append(DriftChange(
            change_type=change, category=category, label=el.label, key=el.key, edge_type=el.edge_type,
            title=title, field_changes=fields, severity=severity, evidence_ids=evidence,
        ))
    changes += _expiry_crossings(before, after, t1.taken_at, t2.taken_at, expiry_window_days)
    changes.sort(key=lambda c: (_SEVERITY_ORDER.index(c.severity), c.category.value, c.change_type.value,
                                str(c.edge_type or ""), c.key or ""))
    return DriftDiffResponse(
        t1_scan_id=t1.scan_id, t2_scan_id=t2.scan_id, t1_taken_at=t1.taken_at, t2_taken_at=t2.taken_at,
        summary=dict(sorted(Counter(c.category for c in changes).items())), changes=changes,
    )


def _expiry_crossings(before: dict[tuple[str, ...], Element], after: dict[tuple[str, ...], Element],
                      t1_at: datetime, t2_at: datetime, window: int) -> list[DriftChange]:
    """Unchanged certificates that entered the expiry window only because time passed."""
    out = []
    for ident in before.keys() & after.keys():
        el, old = after[ident], before[ident]
        if el.label is not NodeLabel.TLS_CERTIFICATE or el.content_hash != old.content_hash:
            continue
        d1, d2 = _days_until(old.props.get("not_after"), t1_at), _days_until(el.props.get("not_after"), t2_at)
        if d1 is None or d2 is None or not (d1 > window >= d2):
            continue
        subject = el.props.get("subject_cn") or el.key[:16]
        severity = Severity.HIGH if d2 <= URGENT_EXPIRY_DAYS else Severity.MEDIUM
        state = "has expired" if d2 < 0 else f"now expires in {d2} days"
        out.append(DriftChange(
            change_type=ChangeType.MODIFIED, category=ChangeCategory.CERTIFICATE, label=el.label, key=el.key,
            title=f"Certificate for {subject} {state}",
            field_changes=[FieldChange(field="days_to_expiry", before=d1, after=d2)],
            severity=severity, evidence_ids=sorted({*old.evidence_ids, *el.evidence_ids}),
        ))
    return out
