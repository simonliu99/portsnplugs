-- v2-session
-- See provenance.json for the source inputs and generation steps.
BEGIN TRANSACTION;
CREATE TABLE accounts (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    epoch INTEGER NOT NULL DEFAULT 1 CHECK (epoch >= 1)
) STRICT;
INSERT INTO "accounts" VALUES('2ecc86b5c30053829c9be0824a82f726','compat-backup-editor','editor','$argon2id$v=19$m=65536,t=3,p=1$IYgv5fXC53Fe0EL/PZQqYQ$oxH2ikykzYnFN9I3oqVIlbbJ3ZQITbDOlKKPOVJuqn0',1,1);
CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('node', 'switch', 'pdu', 'ups')),
    name TEXT NOT NULL,
    management_address TEXT,
    retired_at TEXT
) STRICT;
INSERT INTO "assets" VALUES('fabric','switch','Demo switch',NULL,NULL);
INSERT INTO "assets" VALUES('strip-a','pdu','Demo PDU A',NULL,NULL);
INSERT INTO "assets" VALUES('strip-b','pdu','Demo PDU B',NULL,NULL);
INSERT INTO "assets" VALUES('standby','ups','Demo UPS',NULL,NULL);
INSERT INTO "assets" VALUES('compute','node','Dual-fed node',NULL,NULL);
INSERT INTO "assets" VALUES('inventory-only','node','Inventory-only node',NULL,NULL);
CREATE TABLE audit_event_assets (
    event_id INTEGER NOT NULL REFERENCES audit_events(id),
    asset_id TEXT NOT NULL REFERENCES assets(id),
    PRIMARY KEY (event_id, asset_id)
) STRICT;
INSERT INTO "audit_event_assets" VALUES(1,'fabric');
INSERT INTO "audit_event_assets" VALUES(1,'strip-a');
INSERT INTO "audit_event_assets" VALUES(1,'strip-b');
INSERT INTO "audit_event_assets" VALUES(1,'standby');
INSERT INTO "audit_event_assets" VALUES(1,'compute');
INSERT INTO "audit_event_assets" VALUES(1,'inventory-only');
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
INSERT INTO "audit_events" VALUES(1,'host',NULL,'fixture-operator','2026-12-05T12:00:01.000000+00:00','seed',1,'{"seed_sha256": "42d236d776ee88411f8d3eda2d7009e7fac0033dac8422a084414e4924328ad1", "inventory_revision": "dual-001"}',NULL,NULL,NULL);
INSERT INTO "audit_events" VALUES(2,'host','254bf9f1fd779611614c612d0cce998ca1b2af547cd4aa664c78e72565024b8c','fixture-operator','2026-12-05T12:00:01.000000+00:00','account.create',NULL,'{"role": "editor", "enabled": true}','account','2ecc86b5c30053829c9be0824a82f726',NULL);
INSERT INTO "audit_events" VALUES(3,'account','2ecc86b5c30053829c9be0824a82f726','compat-backup-editor','2026-12-05T12:00:01.000000+00:00','login.success',NULL,'{"outcome": "success"}','account','2ecc86b5c30053829c9be0824a82f726',NULL);
CREATE TABLE components (
    asset_id TEXT NOT NULL REFERENCES assets(id),
    id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('port', 'lag', 'interface', 'psu', 'bank', 'outlet')),
    label TEXT NOT NULL,
    bank_id TEXT, retired_at TEXT,
    PRIMARY KEY (asset_id, id),
    FOREIGN KEY (asset_id, bank_id) REFERENCES components(asset_id, id)
) STRICT;
INSERT INTO "components" VALUES('fabric','p1','port','p1',NULL,NULL);
INSERT INTO "components" VALUES('fabric','p2','port','p2',NULL,NULL);
INSERT INTO "components" VALUES('fabric','p3','port','p3',NULL,NULL);
INSERT INTO "components" VALUES('fabric','lag1','lag','lag1',NULL,NULL);
INSERT INTO "components" VALUES('strip-a','b1','bank','b1',NULL,NULL);
INSERT INTO "components" VALUES('strip-a','o1','outlet','o1','b1',NULL);
INSERT INTO "components" VALUES('strip-a','o2','outlet','o2','b1',NULL);
INSERT INTO "components" VALUES('strip-b','b1','bank','b1',NULL,NULL);
INSERT INTO "components" VALUES('strip-b','o1','outlet','o1','b1',NULL);
INSERT INTO "components" VALUES('strip-b','o2','outlet','o2','b1',NULL);
INSERT INTO "components" VALUES('compute','eth0','interface','eth0',NULL,NULL);
INSERT INTO "components" VALUES('compute','ps1','psu','ps1',NULL,NULL);
INSERT INTO "components" VALUES('compute','ps2','psu','ps2',NULL,NULL);
CREATE TABLE lag_members (
    asset_id TEXT NOT NULL,
    lag_id TEXT NOT NULL,
    port_id TEXT NOT NULL,
    PRIMARY KEY (asset_id, lag_id, port_id),
    UNIQUE (asset_id, port_id),
    FOREIGN KEY (asset_id, lag_id) REFERENCES components(asset_id, id),
    FOREIGN KEY (asset_id, port_id) REFERENCES components(asset_id, id)
) STRICT;
INSERT INTO "lag_members" VALUES('fabric','lag1','p1');
INSERT INTO "lag_members" VALUES('fabric','lag1','p2');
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
INSERT INTO "links" VALUES('network-compute','ethernet','fabric','p3','compute','eth0','synthetic-demo','fixture',NULL,'fixture-author','2026-12-05T00:00:00.000000+00:00',1,'dual-001',NULL,NULL);
INSERT INTO "links" VALUES('power-compute-a','power_feed','strip-a','o1','compute','ps1','synthetic-demo','fixture',NULL,'fixture-author','2026-12-05T00:00:00.000000+00:00',1,'dual-001',NULL,NULL);
INSERT INTO "links" VALUES('power-compute-b','power_feed','strip-b','o1','compute','ps2','synthetic-demo','fixture',NULL,'fixture-author','2026-12-05T00:00:00.000000+00:00',1,'dual-001',NULL,NULL);
CREATE TABLE login_attempts (
    bucket TEXT PRIMARY KEY NOT NULL,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL CHECK (count BETWEEN 1 AND 40)
) STRICT;
INSERT INTO "login_attempts" VALUES('global',1796472001,1);
INSERT INTO "login_attempts" VALUES('2ecc86b5c30053829c9be0824a82f726',1796472001,1);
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
INSERT INTO "observations" VALUES('source-switch',1,'2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:00.000000+00:00','{"sample": {"kind": "switch", "ports": [{"id": "p1", "speed_mbps": 10000, "vlans": [20, 40], "macs": []}, {"id": "p2", "speed_mbps": 10000, "vlans": [20, 40], "macs": []}, {"id": "p3", "speed_mbps": 1000, "vlans": [20], "macs": ["02:00:00:00:00:01", "02:00:00:00:00:02"]}]}, "provenance": "Synthetic switch snapshot"}',NULL,0,0,0);
INSERT INTO "observations" VALUES('source-pdu-a',1,'2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:00.000000+00:00','{"sample": {"kind": "pdu", "outlets": [{"id": "o1", "energized": true}, {"id": "o2", "energized": false}]}, "provenance": "Synthetic PDU A fixture"}',NULL,0,0,0);
INSERT INTO "observations" VALUES('source-pdu-b',1,'2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:00.000000+00:00','{"sample": {"kind": "pdu", "outlets": [{"id": "o1", "energized": true}, {"id": "o2", "energized": null}]}, "provenance": "Synthetic PDU B fixture"}',NULL,0,0,0);
INSERT INTO "observations" VALUES('source-ups',1,'2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:00.000000+00:00','{"sample": {"kind": "ups", "state": "online", "charge_percent": 96.0, "load_percent": 32.0, "runtime_seconds": 1240}, "provenance": "Synthetic UPS fixture"}',NULL,0,0,0);
INSERT INTO "observations" VALUES('source-metrics',1,'2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:01.000000+00:00','2026-12-05T12:00:00.000000+00:00','{"sample": {"kind": "metrics", "cpu_percent": 24.0, "memory_used_bytes": 8589934592, "filesystems": [{"mount": "/", "used_bytes": 21474836480, "total_bytes": 107374182400}]}, "provenance": "Synthetic node metrics fixture"}',NULL,0,0,0);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    epoch INTEGER NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;
INSERT INTO "sessions" VALUES('f9505e13ba0a0f56b940ffb67190394c381dbcd1a7c90f6034725c8485c8772f','2ecc86b5c30053829c9be0824a82f726',1,'410dbdc66b70cb478c933d05229c00d7a6badcd1f97f809079c617bbec4be999','2026-12-05T20:00:01.000000+00:00');
CREATE TABLE site (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    profile TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    inventory_populated INTEGER NOT NULL DEFAULT 0 CHECK (inventory_populated IN (0, 1)),
    seed_sha256 TEXT
);
INSERT INTO "site" VALUES(1,'demo-dual','Dual Feed Demo','demo:dual',1,1,'42d236d776ee88411f8d3eda2d7009e7fac0033dac8422a084414e4924328ad1');
CREATE TABLE source_bindings (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    object_id TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    suspended INTEGER NOT NULL DEFAULT 0 CHECK (suspended IN (0, 1))
, restore_inhibited INTEGER NOT NULL DEFAULT 0
    CHECK (restore_inhibited IN (0, 1))) STRICT;
INSERT INTO "source_bindings" VALUES('source-switch','fabric','fixture-switch',1,0,0);
INSERT INTO "source_bindings" VALUES('source-pdu-a','strip-a','fixture-pdu-a',1,0,0);
INSERT INTO "source_bindings" VALUES('source-pdu-b','strip-b','fixture-pdu-b',1,0,0);
INSERT INTO "source_bindings" VALUES('source-ups','standby','fixture-ups',1,0,0);
INSERT INTO "source_bindings" VALUES('source-metrics','compute','fixture-compute',1,0,0);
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
COMMIT;
PRAGMA user_version = 2;
