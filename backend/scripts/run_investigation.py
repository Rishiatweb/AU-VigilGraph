"""Run one full investigation against the bundled synthetic banking twin."""

import argparse
import asyncio
import json
import logging
from pathlib import Path

from app.config import get_settings
from app.layer0_governance.control_room import ControlRoom
from app.layer3_ai.lead_review import Notice
from app.layer3_ai.investigation import Investigation
from app.layer3_ai.investigation_artifacts import export_run
from app.layer3_ai.investigation_cli import LocalAgentAdapter
from app.layer3_ai.investigation_provider import ProviderAdapter
from app.layer3_ai.investigation_reports import baseline_reports, full_check
from app.schemas import ObservationBatch
from pydantic import TypeAdapter


class FixtureStore:
    """In-memory source restricted to integrity-checked bundled synthetic snapshots."""

    def __init__(self, batches):
        self.batches = {batch.scan_id: batch for batch in batches}

    def scan_status(self, scan_id):
        return "completed" if scan_id in self.batches else None

    def scan_batch(self, scan_id):
        return self.batches.get(scan_id)


def _batch(path: Path) -> ObservationBatch:
    # Pydantic validates the nested content hashes and observation contracts at load time.
    return ObservationBatch.model_validate_json(path.read_bytes())


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", choices=("t1", "t2"), default="t1")
    parser.add_argument("--agent", choices=("none", "codex", "claude", "openrouter", "groq"), required=True)
    parser.add_argument("--capture-cli-diagnostics", action="store_true",
                        help="Save up to 8 KiB of local CLI stderr/stdout on failure; may contain sensitive details")
    parser.add_argument("--out", type=Path, required=True, help="New local directory; existing paths are refused")
    parser.add_argument("--seconds", type=float, default=120,
                        help="Wall-clock budget for the whole investigation. The default suits an API "
                             "provider; a local CLI agent spends roughly 30-45s per step, so a full "
                             "eight-step run needs about 600.")
    return parser


async def _run(args) -> int:
    twin = Path(__file__).resolve().parents[2] / "demo_twin"
    t1 = _batch(twin / "snapshot_t1_baseline.json")
    selected = t1 if args.snapshot == "t1" else _batch(twin / "snapshot_t2_drift.json")
    notices = TypeAdapter(list[Notice]).validate_json((twin / "demo_notices.json").read_bytes())
    batches = [t1] if selected is t1 else [t1, selected]
    room = ControlRoom()
    session = Investigation(FixtureStore(batches), room, selected.scan_id,
                            lambda scan_id: scan_id in {batch.scan_id for batch in batches},
                            baseline_scan_id=t1.scan_id if selected is not t1 else None,
                            threat_notices=notices, seconds=args.seconds)
    audit = lambda actor, action, target, detail: logging.info("%s %s %s %s", actor, action, target, detail)
    if args.agent == "none":
        reports = baseline_reports(session)
        export_run(args.out, session, reports=reports,
                   runner={"agent": "none", "version": "deterministic-baseline"})
        print(json.dumps({"status": "reports_only", "snapshot": args.snapshot,
                          "tool_calls": session.calls, "artifact_dir": str(args.out)}, indent=2))
        return 0
    if args.agent in {"codex", "claude"}:
        adapter = LocalAgentAdapter(args.agent, room, audit,
                                    capture_diagnostic=args.capture_cli_diagnostics)
    else:
        settings = get_settings().model_copy(update={"llm_enabled": True, "llm_provider": args.agent})
        adapter = ProviderAdapter(settings, room, audit)
    runner = adapter.identity
    reports = baseline_reports(session)
    try:
        result = await full_check(session, adapter, max_steps=8, reports=reports)
    except Exception as exc:
        export_run(args.out, session, reports=reports, runner=runner, failure=exc)
        # Without the message, a ValueError from the loop is indistinguishable from any
        # other and the operator has to re-run to learn anything. Bounded, because the
        # text can quote an agent-supplied handle.
        print(json.dumps({"status": "failed", "failure_type": type(exc).__name__,
                          "failure_code": getattr(exc, "failure_code", None),
                          "detail": str(exc)[:300], "artifact_dir": str(args.out)}))
        return 1
    export_run(args.out, session, reports=result["reports"], agent_result=result["agent"], runner=runner)
    print(json.dumps({"status": "completed", "snapshot": args.snapshot, "agent": args.agent,
                      "tool_calls": session.calls, "artifact_dir": str(args.out)}, indent=2))
    return 0


def main():
    args = _parser().parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    raise SystemExit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
