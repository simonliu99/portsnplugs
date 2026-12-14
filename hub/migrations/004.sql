ALTER TABLE source_bindings ADD COLUMN manifest_digest TEXT;
CREATE TRIGGER source_binding_association_fixed
BEFORE UPDATE OF id, asset_id, object_id ON source_bindings
BEGIN SELECT RAISE(ABORT, 'source binding association is immutable'); END;
