#!/bin/bash
# The readers case: on an empty inventory the staged image adds a UPS source by name, discovers the
# serial a real Debian upsd reports without a credential, enables it, shows the UPS fresh in the
# Power view, refuses to enable against a simulator reporting another serial, and reads again after
# a hub restart. Every service sits on one internal network and the hub publishes no port.
set -euo pipefail
umask 077

source deploy/tests/support.sh
configure_test readers "$1" "$2/readers" "$3-readers"
operator=readers-operator
site=/app/fixtures/generic/site.json
export PORTSNPLUGS_NUT_IMAGE="portsnplugs-nut:$project"
export PORTSNPLUGS_READERS_SIM="$PWD/hub/tests/sim/nut.py" PORTSNPLUGS_READERS_DRIVER="$PWD/deploy/tests/readers-driver.py"
test_images=()

run_cli() {
    "${compose[@]}" run --rm --no-deps -T --pull never hub \
        python -m hub.cli --database /data/inventory.db --site "$site" "$@"
}

drive() {
    "${compose[@]}" run --rm --no-deps -T --pull never \
        -e PORTSNPLUGS_TEST_USERNAME="$username" -e PORTSNPLUGS_TEST_PASSWORD="$password" \
        driver python /driver/readers-driver.py "$@"
}

existing_volumes=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")
[[ -z "$existing_volumes" ]] ||
    { printf 'readers: volumes exist before the case: %s\n' "$existing_volumes" >&2; exit 1; }
docker build --file deploy/tests/nut/Dockerfile --tag "$PORTSNPLUGS_NUT_IMAGE" . > "$artifact/nut-build.log" 2>&1
test_images+=("$PORTSNPLUGS_NUT_IMAGE")

run_cli init
username="readers-editor-$(python3 -c 'from secrets import token_hex; print(token_hex(6))')"
password=$(python3 -c 'from secrets import token_hex; print(token_hex(24))')
printf '%s\n' "$password" | run_cli accounts create "$username" --role editor --operator "$operator"

"${compose[@]}" up --detach --wait --wait-timeout 60 --no-build --pull never nut nut-other hub

network="${project}_readers"
internal=$(docker network inspect --format '{{.Internal}}' "$network")
[[ "$internal" == true ]] || { printf 'readers: network %s is not internal (%s)\n' "$network" "$internal" >&2; exit 1; }
hub=$("${compose[@]}" ps --quiet hub)
docker inspect "$hub" | python3 -c '
import json
import sys

record, = json.load(sys.stdin)
assert list(record["NetworkSettings"]["Networks"]) == [sys.argv[1]], record["NetworkSettings"]["Networks"]
assert not record["HostConfig"]["PortBindings"], record["HostConfig"]["PortBindings"]
assert all(not bindings for bindings in (record["NetworkSettings"]["Ports"] or {}).values())
' "$network"
printf 'hub on %s only (internal), no published port\n' "$network"

drive first > "$artifact/first.json"
collected_at=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["collected_at"])' "$artifact/first.json")

"${compose[@]}" restart --timeout 10 hub
"${compose[@]}" up --detach --wait --wait-timeout 60 --no-build --pull never hub
drive restart "$collected_at" > "$artifact/restart.json"
"${compose[@]}" logs --no-color nut > "$artifact/nut.log" 2>&1

result='1 case passed: empty inventory, loopback refused, add by name, discover, enable, fresh Power reading, other serial refused, read after restart'
