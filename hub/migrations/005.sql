CREATE TABLE reader_sources (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    -- 'bmc' is reserved for the BMC reader (#16); no code accepts it yet.
    adapter TEXT NOT NULL CHECK (adapter IN ('nut', 'snmp-sentry', 'snmp-switch', 'bmc')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    options_json TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds BETWEEN 30 AND 600),
    timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds BETWEEN 1 AND 60),
    freshness_seconds INTEGER NOT NULL CHECK (freshness_seconds BETWEEN 60 AND 86400),
    revision INTEGER NOT NULL DEFAULT 1,
    CHECK (freshness_seconds >= 2 * interval_seconds)
) STRICT;
CREATE UNIQUE INDEX reader_sources_asset ON reader_sources (asset_id);
CREATE TRIGGER reader_source_association_fixed
BEFORE UPDATE OF id, asset_id, adapter ON reader_sources
BEGIN SELECT RAISE(ABORT, 'reader source association is immutable'); END;
