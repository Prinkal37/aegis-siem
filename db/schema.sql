-- =====================================================================
-- Aegis-SIEM schema (PostgreSQL 17)
-- Built from the ER diagram: 9 entities + 2 junction tables for M:N links
-- Safe to run more than once (IF NOT EXISTS / ON CONFLICT DO NOTHING)
-- =====================================================================

-- ---------- 1. Users (DFD: SOC Analyst, Auditor, Admin) ----------
CREATE TABLE IF NOT EXISTS app_user (
    user_id     SERIAL PRIMARY KEY,
    username    TEXT NOT NULL UNIQUE,
    role        TEXT NOT NULL CHECK (role IN ('analyst', 'auditor', 'admin')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- 2. Edge agents that send logs (ER: LOG_SOURCE) ----------
CREATE TABLE IF NOT EXISTS log_source (
    source_id   SERIAL PRIMARY KEY,
    hostname    TEXT NOT NULL,
    agent_type  TEXT NOT NULL,                     -- 'auth_log', 'ebpf', 'json'
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (hostname, agent_type)                  -- one row per agent per machine
);

-- ---------- 3. Sealed batches for the hash chain (ER: HASH_BLOCK, D3) ----------
CREATE TABLE IF NOT EXISTS hash_block (
    block_id       BIGSERIAL PRIMARY KEY,
    prev_block_id  BIGINT UNIQUE REFERENCES hash_block (block_id),  -- recursive "precedes"; NULL for the first block
    prev_hash      CHAR(64),                                        -- previous block's hash; NULL for the first block
    block_hash     CHAR(64) NOT NULL UNIQUE,                        -- SHA-256(batch + prev_hash), hex
    row_count      INT NOT NULL CHECK (row_count >= 0),
    sealed_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- 4. Normalized events (ER: EVENT, D1) ----------
CREATE TABLE IF NOT EXISTS event (
    event_id     UUID PRIMARY KEY,                                  -- created at ingest; makes inserts repeat-safe
    source_id    INT NOT NULL REFERENCES log_source (source_id),    -- "produces" (1:N)
    event_time   TIMESTAMPTZ NOT NULL,                              -- always UTC (REQ-1.3)
    event_type   TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    username     TEXT,
    source_ip    INET,
    raw          JSONB NOT NULL,                                    -- original record, kept as evidence
    block_id     BIGINT REFERENCES hash_block (block_id),           -- "seals" (1:N); NULL until sealed
    ingested_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- 5. Correlation thresholds (ER: DETECTION_RULE, D6) ----------
CREATE TABLE IF NOT EXISTS detection_rule (
    rule_id      SERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    threat_id    TEXT NOT NULL,                                     -- MITRE ATT&CK ID, e.g. T1110
    max_count    INT NOT NULL CHECK (max_count > 0),
    window_secs  INT NOT NULL CHECK (window_secs > 0),
    enabled      BOOLEAN NOT NULL DEFAULT true,
    updated_by   INT REFERENCES app_user (user_id),                 -- "updates" (threshold editor)
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- 6. Compliance controls (ER: CONTROL, GRC matrix) ----------
CREATE TABLE IF NOT EXISTS control (
    control_id    SERIAL PRIMARY KEY,
    framework     TEXT NOT NULL,                                    -- e.g. 'NIST SP 800-53'
    control_code  TEXT NOT NULL,                                    -- e.g. 'AC-7'
    title         TEXT NOT NULL,
    UNIQUE (framework, control_code)
);

-- ---------- 7. Rule <-> control (ER: "maps to", M:N) ----------
CREATE TABLE IF NOT EXISTS rule_control_map (
    rule_id     INT NOT NULL REFERENCES detection_rule (rule_id),
    control_id  INT NOT NULL REFERENCES control (control_id),
    PRIMARY KEY (rule_id, control_id)
);

-- ---------- 8. Incidents raised by rules (ER: INCIDENT, D2) ----------
CREATE TABLE IF NOT EXISTS incident (
    incident_id  BIGSERIAL PRIMARY KEY,
    rule_id      INT NOT NULL REFERENCES detection_rule (rule_id),  -- "triggers" (1:N)
    source_key   TEXT NOT NULL,                                     -- what the window counted on, e.g. attacker IP
    status       TEXT NOT NULL DEFAULT 'open'
                 CHECK (status IN ('open', 'remediated', 'closed')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- 9. Incident <-> events (ER: "contains", M:N) ----------
CREATE TABLE IF NOT EXISTS incident_event (
    incident_id  BIGINT NOT NULL REFERENCES incident (incident_id),
    event_id     UUID   NOT NULL REFERENCES event (event_id),
    PRIMARY KEY (incident_id, event_id)
);

-- ---------- 10. SOAR results (ER: REMEDIATION_ACTION, D7 outcome) ----------
CREATE TABLE IF NOT EXISTS remediation_action (
    action_id    BIGSERIAL PRIMARY KEY,
    incident_id  BIGINT NOT NULL REFERENCES incident (incident_id), -- "remediated by" (1:N)
    target_ip    INET NOT NULL,
    result       TEXT NOT NULL CHECK (result IN ('blocked', 'skipped', 'failed')),
    detected_at  TIMESTAMPTZ NOT NULL,                              -- for PERF-3 (block < 500 ms)
    acted_at     TIMESTAMPTZ
);

-- ---------- 11. Evidence exports (ER: REPORT_EXPORT) ----------
CREATE TABLE IF NOT EXISTS report_export (
    export_id       BIGSERIAL PRIMARY KEY,
    user_id         INT REFERENCES app_user (user_id),              -- "requests" (1:N)
    range_start     TIMESTAMPTZ NOT NULL,
    range_end       TIMESTAMPTZ NOT NULL,
    anchor_hash     CHAR(64),                                       -- last block hash covered by the export
    chain_verified  BOOLEAN NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (range_end >= range_start)
);

-- ---------- Indexes for the two hottest queries ----------
-- GET /events?source_ip=... and correlation lookups
CREATE INDEX IF NOT EXISTS idx_event_ip_time ON event (source_ip, event_time);
-- the 5-minute sealing job asks only for unsealed events (partial index)
CREATE INDEX IF NOT EXISTS idx_event_unsealed ON event (ingested_at) WHERE block_id IS NULL;

-- ---------- Seed data (v4, Sat 14) ----------
INSERT INTO detection_rule (name, threat_id, max_count, window_secs)
VALUES ('SSH brute force', 'T1110', 5, 300)
ON CONFLICT DO NOTHING;

INSERT INTO control (framework, control_code, title)
VALUES ('NIST SP 800-53', 'AC-7', 'Unsuccessful Logon Attempts')
ON CONFLICT DO NOTHING;

INSERT INTO rule_control_map (rule_id, control_id)
VALUES (
    (SELECT rule_id    FROM detection_rule WHERE name = 'SSH brute force'),
    (SELECT control_id FROM control WHERE framework = 'NIST SP 800-53' AND control_code = 'AC-7')
)
ON CONFLICT DO NOTHING;