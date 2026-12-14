CREATE TABLE accounts_recovery (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    credential_hash TEXT,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    epoch INTEGER NOT NULL DEFAULT 1 CHECK (epoch >= 1),
    recovery_pending INTEGER NOT NULL DEFAULT 0 CHECK (recovery_pending IN (0, 1)),
    CHECK (enabled = 0 OR credential_hash IS NOT NULL)
) STRICT;

INSERT INTO accounts_recovery (id, username, role, credential_hash, enabled, epoch)
SELECT id, username, role, password_hash, enabled, epoch FROM accounts;

CREATE TABLE sessions_recovery (
    token_hash TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts_recovery(id),
    epoch INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;
INSERT INTO sessions_recovery SELECT token_hash, account_id, epoch, csrf_token, expires_at FROM sessions;

DROP TABLE sessions;
DROP TABLE accounts;
ALTER TABLE accounts_recovery RENAME TO accounts;
ALTER TABLE sessions_recovery RENAME TO sessions;
CREATE INDEX sessions_by_account ON sessions (account_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);
CREATE INDEX audit_by_actor ON audit_events (actor_kind, actor_id, id);
