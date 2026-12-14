#!/bin/bash
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test demo "$1" "$2/inventory-export" "$3-export-src"
destination_project="$3-export-dst"
destination=(docker compose --project-name "$destination_project" -f deploy/compose.yaml)

cleanup_export() {
    local status=$?
    "${destination[@]}" down --volumes --remove-orphans >&2 || status=1
    if (( status != 0 )); then result=; fi
    cleanup_test
}
trap cleanup_export EXIT

demo_compose() { "${compose[@]}" "$@"; }
staff_compose() { "${destination[@]}" "$@"; }

guide_recipe() {
    python3 - "$1" <<'PY'
import re
import sys
from pathlib import Path

guide = Path("docs/DEPLOYMENT.md").read_text()
section = guide.split(f"\n## {sys.argv[1]}\n", 1)[1].split("\n## ", 1)[0]
recipe = re.search(r"```sh\n(.+?)\n```", section, re.S)
assert recipe, sys.argv[1]
print(recipe[1])
PY
}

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
    demo_compose run --rm --no-deps -T --pull never --user 0:0 \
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

run_cli init
run_cli seed --operator fixture-operator

export INVENTORY_EXPORT_DIR="$artifact/staging"
export INVENTORY_EXPORT_OPERATOR=fixture-operator
export SEED_FILE="$INVENTORY_EXPORT_DIR/site.yaml"
mkdir "$INVENTORY_EXPORT_DIR"
demo_compose run --rm --no-deps -T --pull never --user 0:0 \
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
export_recipe=$(guide_recipe "Export inventory")
seed_recipe=$(guide_recipe "Seed and edit inventory")
source /dev/stdin <<< "$export_recipe"
original=$(digest)
staff_compose run --rm --no-deps -T --pull never hub "${fixture_cli[@]}" init
source /dev/stdin <<< "$seed_recipe"
inventory_rows demo_compose > "$artifact/source.json"
inventory_rows staff_compose > "$artifact/destination.json"
diff -u "$artifact/source.json" "$artifact/destination.json"

status=0
(source /dev/stdin <<< "$export_recipe") || status=$?
[[ "$status" == 1 && "$(digest)" == "$original" ]]
result="1 case passed: compose export and seed round trip"
