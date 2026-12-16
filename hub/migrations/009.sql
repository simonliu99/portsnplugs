CREATE TABLE machine_credentials (
    id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    verifier BLOB NOT NULL CHECK (typeof(verifier) = 'blob' AND length(verifier) = 32),
    label TEXT NOT NULL,
    site_id TEXT NOT NULL,
    profile TEXT NOT NULL,
    scopes TEXT NOT NULL CHECK (scopes IN ('', 'inventory:read')),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
) STRICT;
