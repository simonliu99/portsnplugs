CREATE TABLE accounts (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    epoch INTEGER NOT NULL DEFAULT 1 CHECK (epoch >= 1)
) STRICT;

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    epoch INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;
CREATE INDEX sessions_by_account ON sessions (account_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);

CREATE TABLE login_attempts (
    bucket TEXT PRIMARY KEY NOT NULL,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL CHECK (count BETWEEN 1 AND 40)
) STRICT;

ALTER TABLE components ADD COLUMN retired_at TEXT;
ALTER TABLE links ADD COLUMN evidence_note TEXT;
ALTER TABLE source_bindings ADD COLUMN restore_inhibited INTEGER NOT NULL DEFAULT 0
    CHECK (restore_inhibited IN (0, 1));
ALTER TABLE audit_events ADD COLUMN subject_kind TEXT;
ALTER TABLE audit_events ADD COLUMN subject_id TEXT;
ALTER TABLE audit_events ADD COLUMN before_json TEXT;
