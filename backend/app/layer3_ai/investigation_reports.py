"""Evidence-linked report artifacts derived from bounded investigation responses.

These are factual baselines for agent review, not evidence of real-world causality.
"""

from app.layer3_ai.investigation import Investigation, ToolCall
from app.layer3_ai.investigation_agent import run_agent

_IMPACT_EDGE_TYPES = {"DEPENDS_ON", "LOADS_SCRIPT", "AUTHENTICATES_VIA", "CNAME_DELEGATES",
                      "AFFECTED_BY", "RUNS_TECH", "EXPOSES_API"}


def _all(session: Investigation, tool: str) -> list[dict]:
    rows = []
    while True:
        page = session.call(ToolCall(tool=tool, offset=len(rows), limit=25))
        rows.extend(page["items"])
        if len(rows) >= page["total"]:
            return rows
        if not page["items"]:
            raise ValueError("Incomplete tool pagination")


def baseline_reports(session: Investigation) -> dict:
    """Collect complete bounded data; fail instead of silently reporting truncated coverage."""
    inventory = _all(session, "inventory")
    relationships = _all(session, "relationships")
    findings = _all(session, "findings")
    threat_activity_rows = _all(session, "threat_activity")
    changes = _all(session, "drift") if session.baseline_scan_id else []
    simulation = _all(session, "simulation")
    threat_activity = threat_activity_rows[0] if threat_activity_rows else None
    # Build possible dependency paths from assets with explicit findings. Paths describe
    # connected scope only; a graph edge never proves that an incident propagated.
    adjacency: dict[tuple[str, str], list[tuple[tuple[str, str], dict]]] = {}
    for edge in relationships:
        if edge.get("type") not in _IMPACT_EDGE_TYPES:
            continue
        src = tuple(edge["source"])
        dst = tuple(edge["target"])
        adjacency.setdefault(src, []).append((dst, edge))
        adjacency.setdefault(dst, []).append((src, edge))
    potential_impact = []
    impact_truncated = False
    inventory_by_ref = {(row.get("label"), row.get("key")): row for row in inventory}
    for finding in findings:
        asset = finding.get("asset") or {}
        seed = (asset.get("label"), asset.get("key"))
        if not all(seed):
            continue
        queue = [(seed, [seed], [])]
        visited = {seed}
        while queue:
            current, node_path, edge_path = queue.pop(0)
            if edge_path and current != seed:
                potential_impact.append({
                    "finding_id": finding.get("finding_id"), "finding_type": finding.get("type"),
                    "finding_asset": {"label": seed[0], "key": seed[1]},
                    "related_node": {"label": current[0], "key": current[1]},
                    "organizational_asset": current[0] in {
                        "RootDomain", "Subdomain", "IPAddress", "CloudAsset", "APIEndpoint",
                    },
                    "finding_severity": finding.get("severity"),
                    "finding_risk_score": finding.get("risk_score"),
                    "finding_criticality": (finding.get("risk_inputs") or {}).get("criticality"),
                    "related_asset_criticality": (inventory_by_ref.get(current, {}).get("props") or {}).get(
                        "criticality"),
                    "relationship_path": [
                        {"type": edge.get("type"), "source": edge.get("source"), "target": edge.get("target"),
                         "evidence_ids": edge.get("evidence_ids", [])} for edge in edge_path
                    ],
                    "status": "potential_dependency_scope_only",
                    "traversal": "relationship connectivity, traversed in either direction; not attack flow",
                })
                if len(potential_impact) >= 500:
                    impact_truncated = True
                    break
            if impact_truncated:
                break
            if len(edge_path) >= 5:
                continue
            for neighbor, edge in adjacency.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, node_path + [neighbor], edge_path + [edge]))
    observed_timeline = []
    for node in inventory:
        if node.get("first_seen") or node.get("last_seen"):
            observed_timeline.append({"entity": {"label": node.get("label"), "key": node.get("key")},
                                     "first_seen": node.get("first_seen"), "last_seen": node.get("last_seen"),
                                     "evidence_ids": node.get("evidence_ids", [])})
    for edge in relationships:
        observed_timeline.append({"relationship": {"type": edge.get("type"), "source": edge.get("source"),
                                                    "target": edge.get("target")},
                                  "first_seen": edge.get("first_seen"), "last_seen": edge.get("last_seen"),
                                  "evidence_ids": edge.get("evidence_ids", [])})
    observed_timeline.sort(key=lambda item: str(item.get("first_seen") or ""))
    causal_hypotheses = []
    current_snapshot = session.scan_metadata.get(session.scan_id)
    baseline_snapshot = session.scan_metadata.get(session.baseline_scan_id) if session.baseline_scan_id else None
    observed_window = {"from": baseline_snapshot["taken_at"] if baseline_snapshot else None,
                       "to": current_snapshot["taken_at"] if current_snapshot else None,
                       "meaning": "Snapshot collection times bound observation; they do not establish event onset."}
    for change in changes:
        observed_evidence = change.get("evidence_ids", [])
        causal_hypotheses.append({
            "hypotheses": [
                "The underlying asset or dependency state changed between snapshot collections.",
                "Collection coverage or source visibility changed without a corresponding system change.",
            ],
            "candidate_explanations": [
                {
                    "mechanism": "Underlying asset or dependency state changed.",
                    "supporting_observation_evidence_ids": observed_evidence,
                    "direct_causal_evidence_ids": [],
                    "conflicting_evidence_ids": [],
                    "assessment": "candidate_only; observation evidence supports the recorded change, not its cause",
                },
                {
                    "mechanism": "Collection coverage or source visibility changed.",
                    "supporting_observation_evidence_ids": [],
                    "direct_causal_evidence_ids": [],
                    "conflicting_evidence_ids": [],
                    "assessment": "plausible alternative; collector coverage telemetry was not supplied",
                },
            ],
            "conflicting_evidence_assessment": (
                "Not evaluated: snapshots contain no independent incident or collector telemetry; "
                "empty evidence lists do not establish that contrary evidence is absent."
            ),
            "assumptions": [
                "The supplied completed snapshots passed their integrity checks.",
                "Snapshot timestamps identify collection time, not event time.",
            ],
            "observation": change.get("title"), "change_type": change.get("change_type"),
            "event_time": None, "observed_window": observed_window,
            "candidate_evidence_ids": observed_evidence,
            "status": "correlation_only_requires_independent_validation",
        })
    return {
        "version": "investigation-reports/1",
        "scan_id": session.scan_id,
        "baseline_scan_id": session.baseline_scan_id,
        "execution": "deterministic_baseline",
        "human_review_required": True,
        "correlation": {
            "snapshot": current_snapshot,
            "baseline_snapshot": baseline_snapshot,
            "inventory": inventory, "relationships": relationships, "findings": findings,
            "threat_activity": threat_activity,
            "potential_dependency_impact": potential_impact,
            "potential_dependency_impact_truncated": impact_truncated,
            "impact_boundary": "These are graph paths from assets with findings, not evidence of compromise or spread.",
            "observed_changes": changes,
            "spread_assessment": "Not established. Dependency relationships do not prove incident propagation.",
            "observed_timeline": observed_timeline,
        },
        "causal_assessment": {
            "status": "simulation_only",
            "real_incident_cause": "Not established",
            "event_time": None,
            "observation_window": observed_window,
            "time_limitation": "Observation and snapshot times do not establish incident onset.",
            "controlled_comparisons": simulation,
            "hypotheses": causal_hypotheses,
            "threat_leads_not_causal_evidence": [
                {"vendor": lead.get("vendor"), "event": lead.get("event"),
                 "review_status": lead.get("review_status"), "review_priority": lead.get("review_priority"),
                 "reported_at": [notice.get("reported_at") for notice in lead.get("notices", [])],
                 "notice_evidence_ids": [notice.get("evidence_id") for notice in lead.get("notices", [])],
                 "asset_evidence_ids": lead.get("asset_evidence_ids", []),
                 "status": "lead_only_requires_analyst_corroboration"}
                for lead in (threat_activity or {}).get("leads", [])
            ],
            "causality_boundary": "No causal claim is established from temporal order, correlation, or simulation alone.",
            "alternatives": ["A shared dependency alone does not demonstrate service failure.",
                             "A snapshot difference can reflect collection coverage rather than an incident."],
            "missing_evidence": ["Verified incident telemetry", "Confirmed event onset", "Independent causal validation"],
        },
        "transcript": list(session.transcript),
    }


async def full_check(session: Investigation, adapter, *, max_steps=20, reports=None) -> dict:
    """Run deterministic reports first, then let an agent inspect projected results and evidence."""
    reports = reports if reports is not None else baseline_reports(session)
    seed_history = [
        {"decision": {"call": entry["request"]}, "tool_response": entry["response"]}
        for entry in session.transcript
    ]
    agent = await run_agent(session, adapter, max_steps=max_steps, seed_history=seed_history)
    return {
        "version": "investigation-full-check/1",
        "status": "completed",
        "reports": reports,
        "agent": agent,
        "agent_note_status": "unvalidated_analyst_suggestions",
        "human_review_required": True,
        "validation_boundary": "Deterministic records are evidence linked; agent notes are not promoted to findings.",
    }
