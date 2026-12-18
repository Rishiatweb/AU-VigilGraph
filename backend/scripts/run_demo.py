"""Repeatable two-snapshot demo (#22): reset, load T1, check and score it, pause, load T2, diff.

    python -m scripts.run_demo                  # one run, compared with demo_twin/demo_expected.json
    python -m scripts.run_demo --runs 2         # two full runs; both must give identical results
    python -m scripts.run_demo --pause 10       # wait between T1 and T2 (for the live walkthrough)
    python -m scripts.run_demo --write-expected # refresh demo_expected.json after an approved twin change

Offline by design. The run refuses to start while the Control Room is halted or external
inference is enabled, and an egress guard refuses every outbound connection made through
Python sockets (HTTP clients, the Neo4j driver) except to the two databases, so the demo
cannot reach the internet even by mistake. The model gateway's offline
fallback is exercised once to show what the demo shows without a provider.

**This wipes the graph and evidence store it connects to** (the audit log, and with it any
Control Room halt, is kept). The manifest and both snapshots are checked before anything is
wiped, and the shared halt is rechecked before every reset and snapshot load. Run it against
the demo stack only.

Determinism: every graph timestamp comes from the snapshot files, evidence IDs are content
hashes and the drift engine sorts its output, so the T1 graph, T2 graph and drift digests are
the same on every run and must match the approved values in ``demo_twin/demo_expected.json``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.schemas import content_hash

EXPECTED_FILE = "demo_expected.json"
T1_FILE, T2_FILE = "snapshot_t1_baseline.json", "snapshot_t2_drift.json"


class DemoRefused(RuntimeError):
    """The demo will not start: halted, inference enabled, or an unsafe target."""


# ---------------------------------------------------------------------------
# Egress guard
# ---------------------------------------------------------------------------


def database_endpoints(settings) -> set[tuple[str, int]]:
    out = set()
    for url, default_port in ((settings.neo4j_uri, 7687), (settings.database_url, 5432)):
        parts = urlsplit(url)
        out.add((parts.hostname or "localhost", parts.port or default_port))
    return out


@contextmanager
def egress_guard(allowed: set[tuple[str, int]]) -> Generator[list[str]]:
    """Refuse every outbound TCP connection except to ``allowed`` (host, port) pairs.
    Yields the list of refused destinations."""
    addresses = set()
    for host, port in allowed:
        for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            addresses.add((info[4][0], port))
    refused: list[str] = []
    original = socket.socket.connect

    def connect(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and (address[0], address[1]) not in addresses:
            refused.append(f"{address[0]}:{address[1]}")
            raise ConnectionRefusedError(f"demo egress guard: {address[0]}:{address[1]} is not a demo database")
        return original(sock, address)

    socket.socket.connect = connect
    try:
        yield refused
    finally:
        socket.socket.connect = original


# ---------------------------------------------------------------------------
# One run
# ---------------------------------------------------------------------------


def preflight(settings, store) -> None:
    last = store.last_control_state()
    if last is not None and last.halted:
        raise DemoRefused(f"Control Room halt active ({last.reason}); resume before running the demo")
    if settings.llm_enabled:
        raise DemoRefused("LLM_ENABLED is true; the demo runs offline only")


def demo_inputs(settings):
    """Verify the manifest and parse both snapshots *before* anything is wiped."""
    from app.layer0_governance.manifest import ManifestError, verify_manifest
    from app.layer1_osint.worker import read_snapshot
    from app.schemas import SignedManifest

    twin: Path = settings.twin_dir
    try:
        signed = SignedManifest.model_validate_json((twin / "signed_manifest.json").read_text(encoding="utf-8"))
        verify_manifest(signed, settings.trusted_keys)
        return signed, read_snapshot(twin / T1_FILE), read_snapshot(twin / T2_FILE)
    except (OSError, ValueError, ManifestError) as exc:
        raise DemoRefused(f"demo inputs are not usable; nothing was wiped: {exc}") from exc


def offline_fallback(settings) -> dict[str, Any]:
    """What the gateway answers with inference disabled: the deterministic offline result."""
    from app.layer0_governance.control_room import ControlRoom
    from app.layer3_ai.llm_gateway import Fact, Gateway, Request

    result = asyncio.run(Gateway(settings, room=ControlRoom()).review(
        Request(task="report", facts=[Fact(evidence_id="demo", signal="vendor_match")])))
    return {"provider": result.provider, "model": result.model, "prompt_version": result.prompt_version}


def run_once(graph, store, settings, inputs, room, *, pause: float = 0, sleep: Callable[[float], None] = time.sleep,
             log: Callable[[str], None] = lambda _: None) -> dict[str, Any]:
    """Reset, T1, check and score, pause, T2, drift. Returns the report; ``problems`` lists failures.

    ``room`` is attached to the store: the shared halt is rechecked before the reset and before each
    snapshot load (and by ``load_batch`` itself), so a halt issued during the pause stops the run."""
    from scripts.check_t1_seed import checkpoint, graph_problems, graph_summary, read_db_batch, read_graph, \
        row_problems

    from app.api.v1.drift import load_cmdb, organisation_key
    from app.layer0_governance.manifest import manifest_sha256
    from app.layer1_osint.worker import load_batch
    from app.layer3_risk.drift_engine import diff_batches

    twin: Path = settings.twin_dir
    signed, t1, t2 = inputs
    problems: list[str] = []
    report: dict[str, Any] = {"problems": problems}

    room.check()
    log("reset: wiping the demo graph and evidence store (the audit log and its halts are kept)")
    graph.wipe()
    store.wipe(keep_audit=True)
    store.save_manifest(signed, manifest_sha256(signed))
    manifest_id = signed.manifest.manifest_id

    room.check()
    log(f"T1: loading {len(t1.observations)} observations")
    loaded = load_batch(t1, graph, store, manifest_id=manifest_id, room=room)
    stored_t1 = read_db_batch(store, t1, problems)
    problems.extend(row_problems(t1, stored_t1, "t1_rows"))
    nodes, edges = read_graph(graph)
    problems.extend(graph_problems(t1, nodes, edges, superset=False))
    report["t1"] = {"scan_id": t1.scan_id, "observations": loaded.observations, "graph": graph_summary(nodes, edges),
                    "checkpoint": checkpoint(stored_t1, twin, problems)}

    if pause:
        log(f"pause: {pause:g} s before T2")
        sleep(pause)

    room.check()
    log(f"T2: loading {len(t2.observations)} observations")
    loaded = load_batch(t2, graph, store, manifest_id=manifest_id, room=room)
    nodes, edges = read_graph(graph)
    report["t2"] = {"scan_id": t2.scan_id, "observations": loaded.observations, "graph": graph_summary(nodes, edges)}

    before, after = store.scan_batch(t1.scan_id), store.scan_batch(t2.scan_id)
    inventory = load_cmdb(twin / "cmdb_inventory.csv") or {}
    diff = diff_batches(before, after, cmdb=inventory.get(organisation_key(after.organisation)))
    changes = diff.model_dump(mode="json")["changes"]
    report["drift"] = {
        "changes": len(changes),
        "summary": {str(k): v for k, v in diff.summary.items()},
        "headline": [f"{c['severity']}: {c['title']}" for c in changes
                     if c["severity"] in ("critical", "high", "medium")],
        "digest": content_hash(changes),
    }
    # Stored and file snapshots must give the same drift: the database adds nothing and loses nothing.
    if diff_batches(t1, t2, cmdb=inventory.get(organisation_key(t2.organisation))).model_dump(
            mode="json")["changes"] != changes:
        problems.append("drift from the stored scans differs from drift between the snapshot files")
    log(f"drift: {len(changes)} changes, {len(report['drift']['headline'])} at medium or above")
    return report


def digests(report: dict[str, Any]) -> dict[str, Any]:
    """The values a repeat run must reproduce exactly."""
    return {
        "t1_graph": report["t1"]["graph"], "t2_graph": report["t2"]["graph"],
        "drift_digest": report["drift"]["digest"], "drift_summary": report["drift"]["summary"],
        "headline": report["drift"]["headline"],
    }


def run_demo(graph, store, settings, *, runs: int = 1, pause: float = 0, write_expected: bool = False,
             sleep: Callable[[float], None] = time.sleep, log: Callable[[str], None] = lambda _: None,
             allowed: set[tuple[str, int]] | None = None) -> dict[str, Any]:
    """``allowed``: the database endpoints the egress guard lets through (default: from settings).
    A halt during the demo stops it: ``halted`` gives the reason and the remaining runs are skipped."""
    from app.layer0_governance.control_room import ControlRoom, HaltedError

    preflight(settings, store)
    inputs = demo_inputs(settings)
    room = ControlRoom()
    room.attach(store, sync_every=0)  # every check reads the shared state: halts from the API count
    out: dict[str, Any] = {"runs": [], "problems": [], "halted": None}
    out["offline_fallback"] = offline_fallback(settings)
    if out["offline_fallback"]["provider"] != "offline":
        out["problems"].append("the model gateway did not fall back to its offline answer")
    refused: list[str] = []
    try:
        with egress_guard(allowed if allowed is not None else database_endpoints(settings)) as attempts:
            refused = attempts
            for i in range(runs):
                log(f"run {i + 1} of {runs}")
                report = run_once(graph, store, settings, inputs, room, pause=pause, sleep=sleep, log=log)
                out["runs"].append(report)
                out["problems"].extend(f"run {i + 1}: {p}" for p in report["problems"])
    except HaltedError as exc:
        out["halted"] = str(exc)
        out["problems"].append(f"halted: {exc}")
        log(f"halted: {exc}")
    finally:
        room.detach()
    out["egress_refused"] = refused
    if refused:
        out["problems"].append(f"outbound connections attempted: {refused}")
    results = [digests(r) for r in out["runs"]]
    if len(results) < runs:
        out["problems"].append(f"only {len(results)} of {runs} runs finished")
    if any(r != results[0] for r in results[1:]):
        out["problems"].append("repeat runs differ")
    out["result"] = results[0] if results else None
    expected_path = settings.twin_dir / EXPECTED_FILE
    if write_expected:
        # Only a clean run may become the approved baseline.
        if out["problems"]:
            out["expected"] = "not written: the run reported problems"
        else:
            expected_path.write_text(json.dumps(results[0], indent=2) + "\n", encoding="utf-8")
            out["expected"] = "written"
    elif not results:
        out["expected"] = "not compared"
    elif expected_path.is_file():
        expected = json.loads(expected_path.read_text(encoding="utf-8"))
        out["expected"] = "match" if results[0] == expected else "differs"
        if results[0] != expected:
            out["problems"].append(f"results differ from {EXPECTED_FILE}")
    else:
        out["expected"] = "missing"
        out["problems"].append(f"{EXPECTED_FILE} not found; approve a run with --write-expected")
    return out


def main(argv: list[str] | None = None) -> int:
    from app.config import get_settings
    from app.layer1_osint.worker import clients

    parser = argparse.ArgumentParser(description="Repeatable two-snapshot demo (#22).")
    parser.add_argument("--runs", type=int, default=1, help="full runs to compare (default 1)")
    parser.add_argument("--pause", type=float, default=0, help="seconds to wait between T1 and T2")
    parser.add_argument("--write-expected", action="store_true", help="save this run as the approved result")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")

    settings = get_settings()
    graph, store = clients(settings)
    try:
        out = run_demo(graph, store, settings, runs=args.runs, pause=args.pause, write_expected=args.write_expected,
                       log=lambda line: print(line, file=sys.stderr))
    except DemoRefused as exc:
        print(json.dumps({"refused": str(exc)}, indent=2))
        return 2
    finally:
        graph.close()
    print(json.dumps({k: v for k, v in out.items() if k != "runs"}
                     | {"last_run": out["runs"][-1] if out["runs"] else None}, indent=2, default=str))
    return 3 if out["halted"] else 1 if out["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
