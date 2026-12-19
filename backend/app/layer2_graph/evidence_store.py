"""PostgreSQL store for manifests, scans, raw evidence, observations and audit events.

Evidence is content-addressed and written once; observations are written once
per ``observation_id``. Replaying the same batch therefore adds no rows, but an
``observation_id`` reused with different content is rejected and the whole
batch rolls back, before anything reaches the graph.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

import psycopg
from psycopg.types.json import Json, Jsonb

from app.layer0_governance.control_room import CONTROL_HALT, CONTROL_RESUME
from app.schemas import (
    ControlRoomState,
    EvidenceRecord,
    Observation,
    ObservationBatch,
    ScanListItem,
    ScanRecord,
    SignedManifest,
    content_hash,
)

from .evidence_payload import EvidenceIntegrityError as EvidenceIntegrityError
from .evidence_payload import needs_original_json, verified_payload


class ObservationConflictError(ValueError):
    """An observation_id was reused for an observation with different content."""


class ApprovalAlreadyUsed(ValueError):
    """A signed suppression already has a committed audit receipt."""


def observation_hash(obs: Observation) -> str:
    return content_hash(obs.model_dump(mode="json"))


#: Idempotent upgrades for databases created by an older init.sql.
_MIGRATIONS = (
    "ALTER TABLE observations ADD COLUMN IF NOT EXISTS observation_hash CHAR(64)",
    "ALTER TABLE evidence ADD COLUMN IF NOT EXISTS payload_json JSON",
    # Keep the first receipt even if older versions logged a signature more than once.
    """CREATE TABLE IF NOT EXISTS consumed_signoffs (
           signoff_id TEXT PRIMARY KEY, audit_id BIGINT NOT NULL REFERENCES audit_log(audit_id)
       )""",
    """INSERT INTO consumed_signoffs (signoff_id, audit_id)
       SELECT detail->>'signoff_id', MIN(audit_id) FROM audit_log
       WHERE action = 'finding.suppress' AND detail->>'signoff_id' IS NOT NULL
       GROUP BY detail->>'signoff_id' ON CONFLICT DO NOTHING""",
)


class EvidenceStore:
    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def ensure_schema(self) -> None:
        with self._connect() as conn:
            for statement in _MIGRATIONS:
                conn.execute(statement)

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(self._dsn, autocommit=False)

    def ping(self) -> bool:
        with self._connect() as conn:
            conn.execute("SELECT 1")
        return True

    # -- manifests and scans -------------------------------------------------

    def save_manifest(self, signed: SignedManifest, sha256: str) -> None:
        m = signed.manifest
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO manifests (manifest_id, sha256, organisation, signed, expires_at)
                   VALUES (%s, %s, %s, %s, %s)
                   ON CONFLICT (manifest_id) DO UPDATE
                   SET sha256 = EXCLUDED.sha256, organisation = EXCLUDED.organisation,
                       signed = EXCLUDED.signed, expires_at = EXCLUDED.expires_at, verified_at = now()""",
                (m.manifest_id, sha256, m.organisation, Jsonb(signed.model_dump(mode="json")), m.expires_at),
            )

    def get_manifest(self, manifest_id: str) -> SignedManifest | None:
        with self._connect() as conn:
            row = conn.execute("SELECT signed FROM manifests WHERE manifest_id = %s", (manifest_id,)).fetchone()
        return SignedManifest.model_validate(row[0]) if row else None

    def upsert_scan(self, scan: ScanRecord, *, batch: ObservationBatch | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO scans (scan_id, manifest_id, mode, status, snapshot_id, organisation, taken_at,
                                      started_at, finished_at, observation_count, error)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (scan_id) DO UPDATE
                   SET status = EXCLUDED.status, finished_at = EXCLUDED.finished_at,
                       observation_count = EXCLUDED.observation_count, error = EXCLUDED.error,
                       -- A scan registered before collection gets its snapshot details when its batch is stored.
                       snapshot_id = COALESCE(EXCLUDED.snapshot_id, scans.snapshot_id),
                       organisation = COALESCE(EXCLUDED.organisation, scans.organisation),
                       taken_at = COALESCE(EXCLUDED.taken_at, scans.taken_at)""",
                (
                    scan.scan_id, scan.manifest_id, str(scan.mode), str(scan.status),
                    batch.snapshot_id if batch else None, batch.organisation if batch else None,
                    batch.taken_at if batch else None, scan.started_at, scan.finished_at,
                    scan.observation_count, scan.error,
                ),
            )

    # -- evidence and observations -------------------------------------------

    def put_observations(self, observations: Iterable[Observation]) -> tuple[int, int]:
        """Store evidence and observations. Returns (new evidence rows, new observation rows).

        Identical replays are no-ops. A reused ``observation_id`` with different content raises
        ``ObservationConflictError`` and nothing from the batch is committed.
        """
        new_evidence = new_obs = 0
        with self._connect() as conn:
            for obs in observations:
                ev = obs.raw_evidence
                # JSONB accepts string scalars. Keep the exact JSON as well only for
                # payloads containing numbers that JSONB would normalize.
                original = Json(ev.payload) if needs_original_json(ev.payload) else None
                cur = conn.execute(
                    """INSERT INTO evidence (evidence_id, evidence_type, payload, payload_json, source_url)
                       VALUES (%s, %s, %s, %s, %s) ON CONFLICT (evidence_id) DO NOTHING""",
                    (obs.evidence_id, str(ev.type), Jsonb(ev.payload), original, ev.source_url),
                )
                new_evidence += cur.rowcount
                edge = obs.edge.model_dump(mode="json") if obs.edge else None
                digest = observation_hash(obs)
                cur = conn.execute(
                    """INSERT INTO observations (observation_id, scan_id, source, kind, label, key, edge,
                                                 properties, evidence_id, confidence, evidence_status,
                                                 observed_at, derived_from, observation_hash)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (observation_id) DO NOTHING""",
                    (
                        obs.observation_id, obs.scan_id, str(obs.source), obs.kind,
                        str(obs.label) if obs.label else None, obs.key,
                        Jsonb(edge) if edge else None, Jsonb(obs.properties), obs.evidence_id,
                        obs.confidence, str(obs.evidence_status), obs.observed_at, obs.derived_from, digest,
                    ),
                )
                if cur.rowcount == 0:
                    stored = conn.execute(
                        "SELECT observation_hash FROM observations WHERE observation_id = %s", (obs.observation_id,)
                    ).fetchone()
                    if stored is not None and stored[0] is None:
                        raise ObservationConflictError(
                            f"observation_id {obs.observation_id} was stored before content hashing existed "
                            "and cannot be compared; run `make reset` to rebuild the dev data"
                        )
                    if stored is None or stored[0] != digest:
                        raise ObservationConflictError(
                            f"observation_id {obs.observation_id} already stored with different content"
                        )
                new_obs += cur.rowcount
        return new_evidence, new_obs

    def get_evidence(self, evidence_id: str) -> list[EvidenceRecord]:
        """Every observation that cited this evidence, with the raw artefact."""
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT e.evidence_id, e.evidence_type, e.payload, e.payload_json, e.source_url, o.source, o.observed_at,
                          o.confidence, o.evidence_status, o.scan_id, o.derived_from
                   FROM evidence e JOIN observations o USING (evidence_id)
                   WHERE e.evidence_id = %s ORDER BY o.observed_at""",
                (evidence_id,),
            ).fetchall()
        out = []
        for eid, etype, payload, original, url, source, at, conf, status, scan_id, derived in rows:
            payload = verified_payload(eid, payload, original)
            out.append(
                EvidenceRecord(
                    evidence_id=eid, source=source, collected_at=at, confidence=conf, evidence_status=status,
                    scan_id=scan_id, derived_from=list(derived),
                    raw_evidence={"type": etype, "payload": payload, "source_url": url},
                )
            )
        return out

    def list_scans(self) -> list[ScanListItem]:
        """Every stored scan, newest snapshot first (scans without a snapshot time by start time)."""
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT scan_id, status, mode, organisation, taken_at, started_at, observation_count, error FROM scans
                   ORDER BY COALESCE(taken_at, started_at) DESC NULLS LAST, scan_id"""
            ).fetchall()
        return [ScanListItem(scan_id=r[0], status=r[1], mode=r[2], organisation=r[3], taken_at=r[4], started_at=r[5],
                             observation_count=r[6] or 0, error=r[7]) for r in rows]

    def scan_status(self, scan_id: str) -> str | None:
        """The stored scan status (queued, running, completed, failed, halted), or None if unknown."""
        with self._connect() as conn:
            row = conn.execute("SELECT status FROM scans WHERE scan_id = %s", (scan_id,)).fetchone()
        return row[0] if row else None

    def scan_batch(self, scan_id: str) -> ObservationBatch | None:
        """One scan's observations rebuilt from stored rows (evidence payloads included), or None if the
        scan is unknown. The batch time is the snapshot's ``taken_at``, else the scan start time."""
        with self._connect() as conn:
            scan = conn.execute(
                "SELECT snapshot_id, organisation, taken_at, started_at FROM scans WHERE scan_id = %s", (scan_id,)
            ).fetchone()
            if scan is None:
                return None
            rows = conn.execute(
                """SELECT o.observation_id, o.source, o.kind, o.label, o.key, o.edge, o.properties, o.confidence,
                          o.evidence_status, o.observed_at, o.derived_from, o.evidence_id, e.evidence_type,
                          e.payload, e.payload_json, e.source_url
                   FROM observations o JOIN evidence e USING (evidence_id)
                   WHERE o.scan_id = %s ORDER BY o.observed_at, o.observation_id""",
                (scan_id,),
            ).fetchall()
        observations = []
        for (oid, source, kind, label, key, edge, props, conf, status, at, derived,
             eid, etype, payload, original, url) in rows:
            payload = verified_payload(eid, payload, original)
            observations.append(Observation.model_validate({
                "observation_id": oid, "scan_id": scan_id, "source": source, "kind": kind, "label": label,
                "key": key, "edge": edge, "properties": props, "confidence": conf, "evidence_status": status,
                "observed_at": at, "derived_from": list(derived or []),
                "raw_evidence": {"type": etype, "payload": payload, "source_url": url, "content_hash": eid},
            }))
        snapshot_id, organisation, taken_at, started_at = scan
        moment = taken_at or started_at or (observations[0].observed_at if observations else None)
        if moment is None:
            return None
        return ObservationBatch(snapshot_id=snapshot_id or scan_id, scan_id=scan_id,
                                organisation=organisation or "", taken_at=moment, observations=observations)

    def counts(self) -> dict[str, int]:
        with self._connect() as conn:
            return {
                t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]  # fixed table names
                for t in ("scans", "evidence", "observations", "findings", "audit_log")
            }

    # -- audit ----------------------------------------------------------------

    def audit(self, actor: str, action: str, target: str | None = None, detail: dict[str, Any] | None = None) -> int:
        """Append an audit event and return its ID for records that need a durable receipt."""
        with self._connect() as conn:
            row = conn.execute(
                "INSERT INTO audit_log (actor, action, target, detail) VALUES (%s, %s, %s, %s) RETURNING audit_id",
                (actor, action, target, Jsonb(json.loads(json.dumps(detail or {}, default=str)))),
            ).fetchone()
            if action == "finding.suppress":
                signoff_id = (detail or {}).get("signoff_id")
                if not isinstance(signoff_id, str) or not signoff_id:
                    raise ValueError("Suppression requires a signoff ID")
                # A concurrent loser rolls back its audit insert in this same transaction.
                claimed = conn.execute(
                    """INSERT INTO consumed_signoffs (signoff_id, audit_id) VALUES (%s, %s)
                       ON CONFLICT (signoff_id) DO NOTHING""", (signoff_id, row[0]),
                )
                if claimed.rowcount != 1:
                    raise ApprovalAlreadyUsed("Analyst approval already used")
            return row[0]

    def last_control_state(self) -> ControlRoomState | None:
        """The most recent Control Room halt or resume in the audit log, or None if there is none."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT detail FROM audit_log WHERE action IN (%s, %s) ORDER BY audit_id DESC LIMIT 1",
                (CONTROL_HALT, CONTROL_RESUME),
            ).fetchone()
        return ControlRoomState.model_validate(row[0]) if row else None

    def wipe(self, *, keep_audit: bool = False) -> None:
        """Remove all rows (TRUNCATE bypasses the append-only row triggers). Dev and tests only.

        ``keep_audit`` keeps the audit log, and with it the Control Room history: a reset must not
        lift a halt. Tests wipe it to start from a clean state."""
        tables = "findings, observations, evidence, scans, manifests"
        if not keep_audit:
            tables += ", consumed_signoffs, audit_log"
        with self._connect() as conn:
            conn.execute(f"TRUNCATE {tables} RESTART IDENTITY")

