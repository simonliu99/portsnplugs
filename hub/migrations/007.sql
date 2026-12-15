CREATE TABLE reader_credentials (
    source_id TEXT PRIMARY KEY REFERENCES reader_sources(id),
    secret_json TEXT NOT NULL
) STRICT;

ALTER TABLE components ADD COLUMN device_key TEXT;

CREATE UNIQUE INDEX components_device_key ON components (asset_id, kind, device_key)
    WHERE device_key IS NOT NULL AND retired_at IS NULL;
