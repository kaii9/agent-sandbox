ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS snapshot_sha256 TEXT NOT NULL DEFAULT '';

-- Idempotent replay reads authoritative live state from `sessions` via session_id;
-- drop the unused response_json column to avoid dead-field drift.
ALTER TABLE idempotency_keys
    DROP COLUMN IF EXISTS response_json;
