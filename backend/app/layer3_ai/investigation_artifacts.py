"""Write investigation artifacts to a new operator-selected directory without overwriting runs."""

import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path


def export_run(directory: Path, session, *, reports=None, agent_result=None, runner=None, failure=None):
    directory.mkdir(parents=True, exist_ok=False)
    payloads = {"transcript.json": session.transcript}
    if reports is not None:
        payloads["reports.json"] = reports
    if agent_result is not None:
        payloads["agent.json"] = agent_result
    diagnostic = getattr(failure, "diagnostic", None) if failure else None
    if isinstance(diagnostic, str) and diagnostic:
        payloads["cli-diagnostic.txt"] = diagnostic
    payloads["run.json"] = {
        "version": "investigation-run/1",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "scan_id": session.scan_id,
        "baseline_scan_id": session.baseline_scan_id,
        "tool_calls_attempted": session.calls,
        "status": "failed" if failure else "completed" if reports is not None else "incomplete",
        "failure_type": type(failure).__name__ if failure else None,
        "failure_code": getattr(failure, "failure_code", None) if failure else None,
        "agent_completed": bool(agent_result and agent_result.get("status") == "completed"),
        "runner": runner,
        "files": sorted(name for name in payloads if name != "run.json"),
    }
    for filename, payload in payloads.items():
        # No exception messages or credentials are included in run metadata.
        body = json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n"
        (directory / filename).write_text(body, encoding="utf-8")
    manifest = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                for name in sorted(payloads) if name != "run.json"}
    (directory / "run.json").write_text(
        json.dumps({**payloads["run.json"], "sha256": manifest}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return directory
