#!/bin/bash
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test demo "$1" "$2/demo-upgrade" "$3-demo-upgrade"

docker run --rm --network none --pull never --label "portsnplugs.test=$project" "$image" \
    sh -ec 'test ! -e /app/fixtures/compat && test -s /app/licenses/shadcn-ui.md'
compat="$artifact/compat"
mkdir "$compat"
cp hub/tests/compat.py fixtures/compat/v1-seeded.sql fixtures/compat/provenance.json "$compat/"
chmod -R a+rX "$compat"
"${compose[@]}" run --rm --no-deps -T --volume "$compat:/compat:ro" hub \
    python /compat/compat.py load /compat/v1-seeded.sql /data/inventory.db
schema_version() {
    "${compose[@]}" run --rm --no-deps -T hub python -c '
import sqlite3
import sys

from hub.db import MIGRATIONS

with sqlite3.connect("file:/data/inventory.db?mode=ro", uri=True) as db:
    version, = db.execute("PRAGMA user_version").fetchone()
    assert version == (1 if sys.argv[1] == "v1" else len(MIGRATIONS)), version
' "$1"
}
schema_version v1
start_service hub
assert_loopback hub
schema_version upgraded
browser_test

container=$("${compose[@]}" ps --quiet hub)
volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$container")
[[ -n "$volume" ]]
"${compose[@]}" stop hub

startup_case() {
    local name=$1
    local expectation=$2
    shift 2
    local subject created outcome
    subject=$(docker create --init --network none --pull never \
        --label "portsnplugs.test=$project" --volume "$volume:/data" \
        --env "PORTSNPLUGS_ORIGIN=$PORTSNPLUGS_ORIGIN" \
        --health-cmd 'python -m deploy.runtime ready tcp' \
        --health-interval 1s --health-timeout 2s --health-retries 3 "$@" "$image")
    created=$(docker inspect --format '{{.Created}}' "$subject")
    docker start "$subject" >/dev/null
    outcome=$(python3 deploy/tests/container-outcome.py "$subject" "$created")
    docker logs "$subject" > "$artifact/startup-$name.log" 2>&1
    case "$expectation:$outcome" in
        ready:ready) docker rm --force "$subject" >/dev/null ;;
        refused:1|refused:3) printf 'Startup refused %s (exit %s)\n' "$name" "$outcome" ;;
        *)
            printf 'Expected startup case %s to be %s, got %s\n' "$name" "$expectation" "$outcome" >&2
            cat "$artifact/startup-$name.log" >&2
            return 1 ;;
    esac
}

fixture=(--env PORTSNPLUGS_FIXTURE=dual)
settings=(--env PORTSNPLUGS_SETTINGS=/app/fixtures/settings/dual.json)
minimal_settings=(--env PORTSNPLUGS_SETTINGS=/app/fixtures/settings/minimal.json)
startup_case positive-control ready "${fixture[@]}" "${settings[@]}"
startup_case missing-settings refused "${fixture[@]}"
startup_case unknown-fixture refused "${settings[@]}" --env PORTSNPLUGS_FIXTURE=production
startup_case mismatched-settings refused "${fixture[@]}" "${minimal_settings[@]}"
startup_case mismatched-database refused "${minimal_settings[@]}" --env PORTSNPLUGS_FIXTURE=minimal
startup_case legacy-anonymous-profile refused "${fixture[@]}" "${settings[@]}" --env PORTSNPLUGS_DEMO=dual
result='6 cases passed: authenticated v1 volume upgrade and restart, missing settings, unknown fixture, mismatched settings, mismatched database, legacy anonymous profile'
