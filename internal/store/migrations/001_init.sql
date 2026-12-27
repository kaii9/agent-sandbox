CREATE TABLE IF NOT EXISTS nodes (
    node_id          TEXT PRIMARY KEY,
    grpc_addr        TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('READY', 'DRAINING', 'OFFLINE')),
    warm_slots_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    active_sessions  INTEGER NOT NULL DEFAULT 0 CHECK (active_sessions >= 0),
    max_sessions     INTEGER NOT NULL CHECK (max_sessions >= 0),
    cpu_usage_pct    DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_usage_pct    DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_heartbeat_at TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id         TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL,
    template           TEXT NOT NULL CHECK (template IN ('python3', 'node22', 'go1.25', 'bash-alpine')),
    state              TEXT NOT NULL CHECK (state IN (
                           'CREATING', 'ACTIVE', 'PAUSING', 'PAUSED',
                           'RESUMING', 'DESTROYING', 'DESTROYED', 'FAILED'
                       )),
    node_id            TEXT NOT NULL DEFAULT '',
    sandbox_ref        TEXT NOT NULL DEFAULT '',
    lease_token        TEXT NOT NULL DEFAULT '' CHECK (lease_token = '' OR lease_token ~ '^[0-9a-f]{32}$'),
    lease_expires_at   TIMESTAMPTZ,
    egress_policy_json JSONB NOT NULL DEFAULT '{"mode":"deny_all"}'::jsonb,
    snapshot_key       TEXT NOT NULL DEFAULT '',
    cold_start_ms      BIGINT NOT NULL DEFAULT 0 CHECK (cold_start_ms >= 0),
    source             TEXT NOT NULL DEFAULT '' CHECK (source IN ('', 'warm_pool', 'cold')),
    idle_timeout_sec   INTEGER NOT NULL DEFAULT 900 CHECK (idle_timeout_sec > 0),
    ttl_sec            INTEGER NOT NULL DEFAULT 3600 CHECK (ttl_sec > 0),
    created_at         TIMESTAMPTZ NOT NULL,
    last_active_at     TIMESTAMPTZ NOT NULL,
    updated_at         TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_tenant_state_idx
    ON sessions (tenant_id, state);

CREATE INDEX IF NOT EXISTS sessions_state_lease_expires_idx
    ON sessions (state, lease_expires_at);

CREATE INDEX IF NOT EXISTS sessions_node_state_idx
    ON sessions (node_id, state);

CREATE TABLE IF NOT EXISTS exec_runs (
    exec_id       TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    tenant_id     TEXT NOT NULL,
    command_json  JSONB NOT NULL,
    status        TEXT NOT NULL CHECK (status IN (
                      'RUNNING', 'EXITED', 'TIMED_OUT', 'CANCELED', 'OOM_KILLED', 'FAILED'
                  )),
    exit_code     INTEGER,
    stdout_bytes  BIGINT NOT NULL DEFAULT 0 CHECK (stdout_bytes >= 0),
    stderr_bytes  BIGINT NOT NULL DEFAULT 0 CHECK (stderr_bytes >= 0),
    truncated     BOOLEAN NOT NULL DEFAULT FALSE,
    duration_ms   BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    error_code    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL,
    finished_at   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS exec_runs_session_created_idx
    ON exec_runs (session_id, created_at DESC);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    tenant_id       TEXT NOT NULL,
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    request_hash    TEXT NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    session_id      TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    response_json   JSONB,
    expires_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idempotency_keys_expires_idx
    ON idempotency_keys (expires_at);
