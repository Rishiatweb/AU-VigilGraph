"""Evidence-linked report artifacts derived from bounded investigation responses.

These are factual baselines for agent review, not evidence of real-world causality.
"""

from app.layer3_ai.investigation import Investigation, ToolCall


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
    changes = _all(session, "drift") if session.baseline_scan_id else []
    simulation = _all(session, "simulation")
    return {
        "version": "investigation-reports/1",
        "scan_id": session.scan_id,
        "baseline_scan_id": session.baseline_scan_id,
        "execution": "deterministic_baseline",
        "human_review_required": True,
        "correlation": {
            "inventory": inventory, "relationships": relationships, "findings": findings,
            "observed_changes": changes,
            "spread_assessment": "Not established. Dependency relationships do not prove incident propagation.",
        },
        "causal_assessment": {
            "status": "simulation_only",
            "real_incident_cause": "Not established",
            "event_time": None,
            "time_limitation": "Observation and snapshot times do not establish incident onset.",
            "controlled_comparisons": simulation,
            "alternatives": ["A shared dependency alone does not demonstrate service failure.",
                             "A snapshot difference can reflect collection coverage rather than an incident."],
            "missing_evidence": ["Verified incident telemetry", "Confirmed event onset", "Independent causal validation"],
        },
        "transcript": list(session.transcript),
    }
