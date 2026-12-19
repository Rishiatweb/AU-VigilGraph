"""Write investigation artifacts to a new operator-selected directory without overwriting runs."""

import json
from datetime import datetime, timezone
from pathlib import Path


def export_run(directory: Path, session, *, reports=None, agent_result=None, failure=None):
    directory.mkdir(parents=True, exist_ok=False)
    payloads = {"transcript.json": session.transcript}
    if reports is not None:
        payloads["reports.json"] = reports
    if agent_result is not None:
        payloads["agent.json"] = agent_result
    payloads["run.json"] = {
        "version": "investigation-run/1",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "scan_id": session.scan_id,
        "baseline_scan_id": session.baseline_scan_id,
        "tool_calls_attempted": session.calls,
        "status": "failed" if failure else "completed" if reports is not None else "incomplete",
        "failure_type": type(failure).__name__ if failure else None,
        "agent_completed": bool(agent_result and agent_result.get("status") == "completed"),
        "files": sorted(payloads),
    }
    for filename, payload in payloads.items():
        # No exception messages or credentials are included in run metadata.
        (directory / filename).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return directory
