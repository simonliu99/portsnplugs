#!/bin/bash
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test demo "$1" "$2/inventory-export" "$3-export-src"
source_compose=("${compose[@]}")
destination_compose=(docker compose --project-name "$3-export-dst"
    -f deploy/compose.yaml -f deploy/tests/compose.test.yaml -f deploy/tests/compose.fixture-test.yaml)

cleanup_export() {
    local status=$?
    "${destination_compose[@]}" down --volumes --remove-orphans >&2 || status=1
    if (( status != 0 )); then result=; fi
    cleanup_test
}
trap cleanup_export EXIT

inventory_rows() {
    "$@" run --rm --no-deps -T --pull never hub python - <<'PY'
import json
import sqlite3

with sqlite3.connect("file:/data/inventory.db?mode=ro", uri=True) as conn:
    rows = [
        list(conn.execute(query))
        for query in (
            "SELECT id, kind, name, management_address FROM assets WHERE retired_at IS NULL ORDER BY id",
            """SELECT c.asset_id, c.id, c.kind, c.label, c.bank_id
               FROM components c JOIN assets a ON a.id = c.asset_id
               WHERE a.retired_at IS NULL AND c.retired_at IS NULL ORDER BY c.asset_id, c.id""",
            """SELECT asset_id, lag_id, port_id FROM lag_members
               ORDER BY asset_id, lag_id, port_id""",
            """SELECT id, kind, a_asset, a_component, b_asset, b_component,
                      verification_source, verifier_label, verified_at
               FROM links WHERE ended_at IS NULL ORDER BY id""",
        )
    ]
assert all(rows), "The dual fixture must exercise each exported relation"
print(json.dumps(rows))
PY
}

digest() {
    "${source_compose[@]}" run --rm --no-deps -T --pull never --user 0:0 \
        --volume "$INVENTORY_EXPORT_DIR:/inventory-export:ro" hub python - <<'PY'
import hashlib
import stat
from pathlib import Path

path = Path("/inventory-export/site.yaml")
info = path.lstat()
assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
print(hashlib.sha256(path.read_bytes()).hexdigest())
PY
}

export_inventory() {
    "${source_compose[@]}" run --rm --no-deps -T --pull never \
        --volume "$INVENTORY_EXPORT_DIR:/inventory-export" hub "${fixture_cli[@]}" \
        export --file /inventory-export/site.yaml --operator fixture-operator
}

run_cli init
run_cli seed --operator fixture-operator

INVENTORY_EXPORT_DIR="$artifact/staging"
SEED_FILE="$INVENTORY_EXPORT_DIR/site.yaml"
mkdir "$INVENTORY_EXPORT_DIR"
"${source_compose[@]}" run --rm --no-deps -T --pull never --user 0:0 \
    --volume "$INVENTORY_EXPORT_DIR:/inventory-export" hub python - <<'PY'
import os
import stat
from pathlib import Path

path = Path("/inventory-export")
os.chown(path, 10001, 10001)
path.chmod(0o700)
info = path.stat()
assert info.st_uid == 10001 and stat.S_IMODE(info.st_mode) == 0o700
PY
export_inventory
original=$(digest)
"${destination_compose[@]}" run --rm --no-deps -T --pull never hub "${fixture_cli[@]}" init
"${destination_compose[@]}" run --rm --no-deps -T --pull never --volume "$SEED_FILE:/input/site.yaml:ro" \
    hub "${fixture_cli[@]}" seed --file /input/site.yaml --operator fixture-operator
inventory_rows "${source_compose[@]}" > "$artifact/source.json"
inventory_rows "${destination_compose[@]}" > "$artifact/destination.json"
diff -u "$artifact/source.json" "$artifact/destination.json"

status=0
export_inventory || status=$?
after=$(digest)
[[ "$status" == 1 && "$after" == "$original" ]] ||
    { printf 'export: expected a refused second export (exit 1) and an unchanged digest, got exit %s\n' "$status" >&2; exit 1; }
result="1 case passed: compose export and seed round trip"
