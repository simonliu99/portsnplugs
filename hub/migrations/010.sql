PRAGMA secure_delete = ON;
CREATE TABLE reader_sources_new (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    adapter TEXT NOT NULL CHECK (adapter IN ('nut', 'snmp-sentry', 'snmp-switch', 'snmp-switch-v3', 'bmc')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    options_json TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds BETWEEN 30 AND 600),
    timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds BETWEEN 1 AND 60),
    freshness_seconds INTEGER NOT NULL CHECK (freshness_seconds BETWEEN 60 AND 86400),
    revision INTEGER NOT NULL DEFAULT 1,
    CHECK (freshness_seconds >= 2 * interval_seconds)
) STRICT;
INSERT INTO reader_sources_new SELECT * FROM reader_sources;
CREATE TABLE reader_credentials_new (
    source_id TEXT PRIMARY KEY REFERENCES reader_sources_new(id),
    secret_json TEXT NOT NULL
) STRICT;
INSERT INTO reader_credentials_new SELECT * FROM reader_credentials;
DROP TABLE reader_credentials;
DROP TABLE reader_sources;
ALTER TABLE reader_sources_new RENAME TO reader_sources;
ALTER TABLE reader_credentials_new RENAME TO reader_credentials;
CREATE UNIQUE INDEX reader_sources_asset ON reader_sources (asset_id);
CREATE TRIGGER reader_source_association_fixed
BEFORE UPDATE OF id, asset_id, adapter ON reader_sources
BEGIN SELECT RAISE(ABORT, 'reader source association is immutable'); END;
