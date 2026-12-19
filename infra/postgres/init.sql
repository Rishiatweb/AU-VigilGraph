-- AU-VigilGraph evidence and audit store.
-- Runs once on an empty data volume (docker-entrypoint-initdb.d).
-- evidence, observations and audit_log are append-only: UPDATE and DELETE are refused.

CREATE TABLE IF NOT EXISTS manifests (
    manifest_id     TEXT PRIMARY KEY,
    sha256          CHAR(64)    NOT NULL,
    organisation    TEXT        NOT NULL,
    signed          JSONB       NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    verified_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id           TEXT PRIMARY KEY,
    manifest_id       TEXT REFERENCES manifests (manifest_id),
    mode              TEXT        NOT NULL,
    status            TEXT        NOT NULL,
    snapshot_id       TEXT,
    organisation      TEXT,
    taken_at          TIMESTAMPTZ,
    started_at        TIMESTAMPTZ,
    finished_at       TIMESTAMPTZ,
    observation_count INTEGER     NOT NULL DEFAULT 0,
    error             TEXT
);

-- Raw artefacts, content-addressed: evidence_id is the SHA-256 of the payload.
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id     CHAR(64) PRIMARY KEY,
    evidence_type   TEXT        NOT NULL,
    payload         JSONB       NOT NULL,
    -- Original number spelling when JSONB would lose a signed zero or expand an exponent.
    payload_json    JSON,
    source_url      TEXT,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Every Observation as received. Lets any graph fact be traced to its producer and evidence.
CREATE TABLE IF NOT EXISTS observations (
    observation_id  TEXT PRIMARY KEY,
    scan_id         TEXT        NOT NULL REFERENCES scans (scan_id),
    source          TEXT        NOT NULL,
    kind            TEXT        NOT NULL CHECK (kind IN ('node', 'edge')),
    label           TEXT,
    key             TEXT,
    edge            JSONB,
    properties      JSONB       NOT NULL,
    evidence_id     CHAR(64)    NOT NULL REFERENCES evidence (evidence_id),
    confidence      DOUBLE PRECISION NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    evidence_status TEXT        NOT NULL CHECK (evidence_status IN ('Observed', 'Inferred', 'Verified')),
    observed_at     TIMESTAMPTZ NOT NULL,
    derived_from    TEXT[]      NOT NULL DEFAULT '{}',
    -- SHA-256 of the full observation; a reused observation_id with other content is rejected.
    observation_hash CHAR(64),
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS observations_node_idx ON observations (label, key);
CREATE INDEX IF NOT EXISTS observations_scan_idx ON observations (scan_id);
CREATE INDEX IF NOT EXISTS observations_evidence_idx ON observations (evidence_id);

CREATE TABLE IF NOT EXISTS findings (
    finding_id      TEXT PRIMARY KEY,
    scan_id         TEXT        NOT NULL REFERENCES scans (scan_id),
    asset_label     TEXT        NOT NULL,
    asset_key       TEXT        NOT NULL,
    finding_type    TEXT        NOT NULL,
    status          TEXT        NOT NULL,
    risk_score      DOUBLE PRECISION NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity        TEXT        NOT NULL,
    body            JSONB       NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS findings_rank_idx ON findings (status, risk_score DESC);
CREATE INDEX IF NOT EXISTS findings_asset_idx ON findings (asset_label, asset_key);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id        BIGSERIAL PRIMARY KEY,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor           TEXT        NOT NULL,
    action          TEXT        NOT NULL,
    target          TEXT,
    detail          JSONB       NOT NULL DEFAULT '{}'
);

-- One durable receipt per analyst signature, including across process restarts.
CREATE TABLE IF NOT EXISTS consumed_signoffs (
    signoff_id TEXT PRIMARY KEY,
    audit_id   BIGINT NOT NULL REFERENCES audit_log(audit_id)
);

CREATE OR REPLACE FUNCTION refuse_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['evidence', 'observations', 'audit_log'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %I_append_only ON %I', t, t);
        EXECUTE format(
            'CREATE TRIGGER %I_append_only BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION refuse_change()',
            t, t);
    END LOOP;
END $$;
