#!/bin/bash
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test live "$1" "$2/live-snapshot" "$3-live"
operator=live-operator

run_offline() {
    "${compose[@]}" run --rm --no-deps -T --pull never cli "$@"
}

run_live_cli() {
    run_offline python -m hub.cli --database /data/inventory.db --site /run/portsnplugs/site.json "$@"
}

import_snapshot() {
    run_live_cli readers import-snapshot source-sw-1 --file "/run/portsnplugs/input/$1" --operator "$operator"
}

expect_refusal() {
    local file=$1 code=$2 status=0 log="$artifact/$2.log"
    import_snapshot "$file" > "$log" 2>&1 || status=$?
    if [[ "$status" != 1 ]] || ! grep -Fxq "Refused: $code" "$log"; then
        printf 'Expected Refused: %s with exit 1, got exit %s\n' "$code" "$status" >&2
        cat "$log" >&2
        return 1
    fi
}

inventory_state() {
    run_offline python - "$1" "${2:-}" <<'PY'
import json
import sqlite3
import sys
from contextlib import closing

observed_source, digest = sys.argv[1:]
expected_sources = [observed_source] if observed_source else []
expected_bindings = [("source-sw-1", "sw-1", "SYNTH-0001", 1, 0, 0, digest)] if digest else []
with closing(sqlite3.connect("file:/data/inventory.db?mode=ro", uri=True)) as db:
    bindings = db.execute(
        "SELECT id, asset_id, object_id, generation, suspended, restore_inhibited, manifest_digest "
        "FROM source_bindings ORDER BY id"
    ).fetchall()
    observations = db.execute("SELECT * FROM observations ORDER BY source_id").fetchall()
    links = db.execute("SELECT * FROM links ORDER BY id").fetchall()
assert bindings == expected_bindings, bindings
assert [row[0] for row in observations] == expected_sources, observations
assert any(row[0] == "cable-net-1" for row in links), links
print(json.dumps({"observations": observations, "links": links}))
PY
}

read_live() {
    PORTSNPLUGS_TEST_PASSWORD="$password" run_browser_test deploy/tests/live-read.cjs \
        "$PORTSNPLUGS_ORIGIN" "$artifact" "$1" "$username"
}

existing_volumes=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")
[[ -z "$existing_volumes" ]] ||
    { printf 'live: volumes exist before the case: %s\n' "$existing_volumes" >&2; exit 1; }
install -d -m 0755 "$PORTSNPLUGS_LIVE_INPUT"
install -m 0644 fixtures/live/site.json "$PORTSNPLUGS_LIVE_INPUT/site.json"
install -m 0644 fixtures/live/seed.yaml "$PORTSNPLUGS_LIVE_INPUT/seed.yaml"

run_live_cli init
run_live_cli seed --operator "$operator" --file /run/portsnplugs/input/seed.yaml
start_service hub
assert_loopback hub

username="live-editor-$(python3 -c 'from secrets import token_hex; print(token_hex(6))')"
password=$(python3 -c 'from secrets import token_hex; print(token_hex(24))')
printf '%s\n' "$password" | run_live_cli accounts create "$username" --role editor --operator "$operator"

captured_at=$(run_offline python -c '
from datetime import UTC, datetime, timedelta

print((datetime.now(UTC) - timedelta(seconds=60)).isoformat(timespec="seconds"))
')
python3 - "$PORTSNPLUGS_LIVE_INPUT" "$captured_at" <<'PY'
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

directory = Path(sys.argv[1])
captured_at = datetime.fromisoformat(sys.argv[2])
c1 = {
    "format": "portsnplugs.switch-snapshot/1",
    "source_id": "source-sw-1",
    "identity": "SYNTH-0001",
    "captured_at": captured_at.isoformat().replace("+00:00", "Z"),
    "provenance": "Invented switch snapshot",
    "ports": [{"id": "p3", "speed_mbps": 1000, "vlans": [20], "macs": ["02:00:00:00:00:01"]}],
}
# A later capture makes each mismatch the only reason for refusing it.
later = {**c1, "captured_at": (captured_at + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")}
for name, snapshot in (
    ("c1.json", c1),
    ("c-bad.json", {**later, "identity": "SYNTH-0002"}),
    ("c-other.json", {**later, "source_id": "source-sw-2"}),
):
    path = directory / name
    path.write_text(json.dumps(snapshot) + "\n", encoding="utf-8")
    path.chmod(0o644)
PY

expect_refusal c1.json not_commissioned
inventory_state "" > "$artifact/uncommissioned.json"
read_live before

digest=$(python3 - "$PORTSNPLUGS_LIVE_INPUT/site.json" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

site = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
source, = [entry for entry in site["sources"] if entry["id"] == "source-sw-1"]
entry = json.dumps({"site_id": site["site_id"], "source": source}, sort_keys=True,
                   separators=(",", ":"), ensure_ascii=False)
print(hashlib.sha256(entry.encode("utf-8")).hexdigest())
PY
)
run_live_cli readers commission source-sw-1 --operator "$operator"
inventory_state "" "$digest" > "$artifact/commissioned.json"
diff -u "$artifact/uncommissioned.json" "$artifact/commissioned.json"

import_snapshot c1.json
inventory_state source-sw-1 "$digest" > "$artifact/imported.json"

check_import_refusal() {
    local file=$1 code=$2
    expect_refusal "$file" "$code"
    inventory_state source-sw-1 "$digest" > "$artifact/$code.json"
    diff -u "$artifact/imported.json" "$artifact/$code.json"
}

check_import_refusal c-bad.json identity_mismatch
check_import_refusal c-other.json source_mismatch
check_import_refusal c1.json not_newer

"${compose[@]}" restart --timeout 10 hub
start_service hub
assert_loopback hub
read_live after

result='1 case passed: live seed, 1 pre-commission refusal, commission, import, authenticated read, 3 post-import refusals'
