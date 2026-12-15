BEGIN TRANSACTION;
CREATE TABLE "accounts" (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    credential_hash TEXT,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    epoch INTEGER NOT NULL DEFAULT 1 CHECK (epoch >= 1),
    recovery_pending INTEGER NOT NULL DEFAULT 0 CHECK (recovery_pending IN (0, 1)),
    CHECK (enabled = 0 OR credential_hash IS NOT NULL)
) STRICT;
CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('node', 'switch', 'pdu', 'ups')),
    name TEXT NOT NULL,
    management_address TEXT,
    retired_at TEXT
) STRICT;
INSERT INTO "assets" VALUES('synthetic-ups','ups','Synthetic UPS',NULL,NULL);
CREATE TABLE audit_event_assets (
    event_id INTEGER NOT NULL REFERENCES audit_events(id),
    asset_id TEXT NOT NULL REFERENCES assets(id),
    PRIMARY KEY (event_id, asset_id)
) STRICT;
CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY,
    actor_kind TEXT NOT NULL,
    actor_id TEXT,
    actor_label TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    action TEXT NOT NULL,
    revision INTEGER UNIQUE,
    after_json TEXT
, subject_kind TEXT, subject_id TEXT, before_json TEXT) STRICT;
CREATE TABLE components (
    asset_id TEXT NOT NULL REFERENCES assets(id),
    id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('port', 'lag', 'interface', 'psu', 'bank', 'outlet')),
    label TEXT NOT NULL,
    bank_id TEXT, retired_at TEXT,
    PRIMARY KEY (asset_id, id),
    FOREIGN KEY (asset_id, bank_id) REFERENCES components(asset_id, id)
) STRICT;
CREATE TABLE lag_members (
    asset_id TEXT NOT NULL,
    lag_id TEXT NOT NULL,
    port_id TEXT NOT NULL,
    PRIMARY KEY (asset_id, lag_id, port_id),
    UNIQUE (asset_id, port_id),
    FOREIGN KEY (asset_id, lag_id) REFERENCES components(asset_id, id),
    FOREIGN KEY (asset_id, port_id) REFERENCES components(asset_id, id)
) STRICT;
CREATE TABLE links (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('ethernet', 'power_feed')),
    a_asset TEXT NOT NULL,
    a_component TEXT NOT NULL,
    b_asset TEXT NOT NULL,
    b_component TEXT NOT NULL,
    verification_source TEXT NOT NULL,
    verifier_kind TEXT NOT NULL,
    verifier_id TEXT,
    verifier_label TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    revision INTEGER NOT NULL,
    source_revision TEXT,
    ended_at TEXT, evidence_note TEXT,
    FOREIGN KEY (a_asset, a_component) REFERENCES components(asset_id, id),
    FOREIGN KEY (b_asset, b_component) REFERENCES components(asset_id, id),
    CHECK (a_asset <> b_asset)
) STRICT;
CREATE TABLE login_attempts (
    bucket TEXT PRIMARY KEY NOT NULL,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL CHECK (count BETWEEN 1 AND 40)
) STRICT;
CREATE TABLE observations (
    source_id TEXT PRIMARY KEY REFERENCES source_bindings(id),
    generation INTEGER NOT NULL,
    last_attempt_at TEXT NOT NULL,
    clock_high_water_at TEXT NOT NULL,
    collected_at TEXT,
    sample_at TEXT,
    sample_json TEXT,
    failure TEXT,
    identity_mismatch INTEGER NOT NULL DEFAULT 0 CHECK (identity_mismatch IN (0, 1)),
    time_uncertain INTEGER NOT NULL DEFAULT 0 CHECK (time_uncertain IN (0, 1)),
    consecutive_failures INTEGER NOT NULL DEFAULT 0
) STRICT;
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
INSERT INTO "reader_sources" VALUES('rs-000000000006','synthetic-ups','nut','192.0.2.6',3493,'{"ups_name":"fixture-ups"}',60,5,300,1);
CREATE TABLE "sessions" (
    token_hash TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES "accounts"(id),
    epoch INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;
CREATE TABLE site (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    profile TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    inventory_populated INTEGER NOT NULL DEFAULT 0 CHECK (inventory_populated IN (0, 1)),
    seed_sha256 TEXT
, description TEXT NOT NULL DEFAULT '');
INSERT INTO "site" VALUES(1,'fixture-v6','Synthetic V6 Site','live:fixture-v6',1,1,NULL,'');
CREATE TABLE source_bindings (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    object_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1))
, restore_inhibited INTEGER NOT NULL DEFAULT 0
    CHECK (restore_inhibited IN (0, 1)), manifest_digest TEXT) STRICT;
INSERT INTO "source_bindings" VALUES('rs-000000000006','synthetic-ups','SYNTH-V6-UPS',1,0,0,NULL);
CREATE UNIQUE INDEX links_active_a ON links (a_asset, a_component) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX links_active_b ON links (b_asset, b_component) WHERE ended_at IS NULL;
CREATE INDEX audit_by_asset ON audit_event_assets (asset_id, event_id);
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER audit_assets_no_update BEFORE UPDATE ON audit_event_assets
BEGIN SELECT RAISE(ABORT, 'audit associations are append-only'); END;
CREATE TRIGGER audit_assets_no_delete BEFORE DELETE ON audit_event_assets
BEGIN SELECT RAISE(ABORT, 'audit associations are append-only'); END;
CREATE INDEX sessions_by_account ON sessions (account_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);
CREATE INDEX audit_by_actor ON audit_events (actor_kind, actor_id, id);
CREATE TRIGGER source_binding_association_fixed
BEFORE UPDATE OF id, asset_id, object_id ON source_bindings
BEGIN SELECT RAISE(ABORT, 'source binding association is immutable'); END;
CREATE UNIQUE INDEX reader_sources_asset ON reader_sources (asset_id);
CREATE TRIGGER reader_source_association_fixed
BEFORE UPDATE OF id, asset_id, adapter ON reader_sources
BEGIN SELECT RAISE(ABORT, 'reader source association is immutable'); END;
COMMIT;
PRAGMA user_version = 6;
