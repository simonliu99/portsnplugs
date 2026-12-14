CREATE TABLE site (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    profile TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    inventory_populated INTEGER NOT NULL DEFAULT 0 CHECK (inventory_populated IN (0, 1)),
    seed_sha256 TEXT
);

CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('node', 'switch', 'pdu', 'ups')),
    name TEXT NOT NULL,
    management_address TEXT,
    retired_at TEXT
) STRICT;

CREATE TABLE components (
    asset_id TEXT NOT NULL REFERENCES assets(id),
    id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('port', 'lag', 'interface', 'psu', 'bank', 'outlet')),
    label TEXT NOT NULL,
    bank_id TEXT,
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
    ended_at TEXT,
    FOREIGN KEY (a_asset, a_component) REFERENCES components(asset_id, id),
    FOREIGN KEY (b_asset, b_component) REFERENCES components(asset_id, id),
    CHECK (a_asset <> b_asset)
) STRICT;

CREATE UNIQUE INDEX links_active_a ON links (a_asset, a_component) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX links_active_b ON links (b_asset, b_component) WHERE ended_at IS NULL;

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY,
    actor_kind TEXT NOT NULL,
    actor_id TEXT,
    actor_label TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    action TEXT NOT NULL,
    revision INTEGER UNIQUE,
    after_json TEXT
) STRICT;

CREATE TABLE audit_event_assets (
    event_id INTEGER NOT NULL REFERENCES audit_events(id),
    asset_id TEXT NOT NULL REFERENCES assets(id),
    PRIMARY KEY (event_id, asset_id)
) STRICT;
CREATE INDEX audit_by_asset ON audit_event_assets (asset_id, event_id);

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER audit_assets_no_update BEFORE UPDATE ON audit_event_assets
BEGIN SELECT RAISE(ABORT, 'audit associations are append-only'); END;
CREATE TRIGGER audit_assets_no_delete BEFORE DELETE ON audit_event_assets
BEGIN SELECT RAISE(ABORT, 'audit associations are append-only'); END;

CREATE TABLE source_bindings (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    object_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1))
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
