#!/bin/bash
# The readers case: on an empty inventory the staged image adds a UPS source by name, discovers the
# serial a real Debian upsd reports without a credential, enables it, shows the UPS fresh in the
# Power view, refuses to enable against a simulator reporting another serial, and reads again after
# a hub restart. Every service sits on one internal network and the hub publishes no port.
set -euo pipefail
umask 077

source deploy/tests/support.sh
kind=${4:-nut}
if [[ "$kind" == pdu ]]; then
    configure_test readers "$1" "$2/readers-pdu" "$3-readers-pdu"
elif [[ "$kind" == redfish ]]; then
    configure_test readers "$1" "$2/readers-redfish" "$3-readers-redfish"
else
    configure_test readers "$1" "$2/readers" "$3-readers"
fi
operator=readers-operator
site=/app/fixtures/generic/site.json
export PORTSNPLUGS_NUT_IMAGE="portsnplugs-nut:$project"
export PORTSNPLUGS_READERS_SIM="$PWD/hub/tests/sim/nut.py" PORTSNPLUGS_READERS_DRIVER="$PWD/deploy/tests/readers-driver.py"
test_images=()
if [[ "$kind" == pdu ]]; then
    export PORTSNPLUGS_SNMP_IMAGE="portsnplugs-snmp:$project" PORTSNPLUGS_SNMP_SIM="$PWD/hub/tests/sim/snmp.py"
    compose+=(-f deploy/tests/compose.pdu-test.yaml)
elif [[ "$kind" == redfish ]]; then
    export PORTSNPLUGS_REDFISH_SIM="$PWD/hub/tests/sim/redfish.py"
    compose+=(-f deploy/tests/compose.redfish-test.yaml)
fi

run_cli() {
    "${compose[@]}" run --rm --no-deps -T --pull never hub \
        python -m hub.cli --database /data/inventory.db --site "$site" "$@"
}

drive() {
    "${compose[@]}" run --rm --no-deps -T --pull never \
        -e PORTSNPLUGS_TEST_USERNAME="$username" -e PORTSNPLUGS_TEST_PASSWORD="$password" \
        -e PORTSNPLUGS_TEST_VIEWER_USERNAME="${viewer_username:-}" -e PORTSNPLUGS_TEST_VIEWER_PASSWORD="${viewer_password:-}" \
        driver python /driver/readers-driver.py "$@"
}

existing_volumes=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")
[[ -z "$existing_volumes" ]] ||
    { printf 'readers: volumes exist before the case: %s\n' "$existing_volumes" >&2; exit 1; }
if [[ "$kind" == nut ]]; then
    docker build --file deploy/tests/nut/Dockerfile --tag "$PORTSNPLUGS_NUT_IMAGE" . > "$artifact/nut-build.log" 2>&1
    test_images+=("$PORTSNPLUGS_NUT_IMAGE")
    services=(nut nut-other hub)
elif [[ "$kind" == pdu ]]; then
    docker build --file deploy/tests/snmp/Dockerfile --tag "$PORTSNPLUGS_SNMP_IMAGE" . > "$artifact/snmp-build.log" 2>&1
    test_images+=("$PORTSNPLUGS_SNMP_IMAGE")
    services=(sentry4 sentry3 other snmp-sim hub)
else
    services=(redfish hub)
fi

run_cli init
username="readers-editor-$(python3 -c 'from secrets import token_hex; print(token_hex(6))')"
password=$(python3 -c 'from secrets import token_hex; print(token_hex(24))')
printf '%s\n' "$password" | run_cli accounts create "$username" --role editor --operator "$operator"
if [[ "$kind" == redfish ]]; then
    viewer_username="readers-viewer-$(python3 -c 'from secrets import token_hex; print(token_hex(6))')"
    viewer_password=$(python3 -c 'from secrets import token_hex; print(token_hex(24))')
    printf '%s\n' "$viewer_password" | run_cli accounts create "$viewer_username" --role viewer --operator "$operator"
fi

"${compose[@]}" up --detach --wait --wait-timeout 60 --no-build --pull never "${services[@]}"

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

if [[ "$kind" == pdu ]]; then
    drive pdu > "$artifact/pdu.json"
    "${compose[@]}" exec -T other snmpbulkwalk -v2c -c SYNTH-RO-COMMUNITY-42 -On -r 5 -t 1 \
        snmp-sim:1161 .1.3.6.1.4.1.1718 > "$artifact/simulator.walk"
    python3 deploy/tests/snmp/compare.py fixtures/snmp/sentry4.walk "$artifact/simulator.walk"
    "${compose[@]}" logs --no-color "${services[@]}" > "$artifact/services.log" 2>&1
    if grep -Fq -- SYNTH-RO-COMMUNITY-42 "$artifact/services.log" "$artifact/pdu.json"; then
        printf 'SNMP community canary found in packaged artifacts\n' >&2
        cleanup_test --skip-logs
    fi
    printf 'SNMP community scan passed for service logs and API driver output\n'
    result='1 case passed: Sentry4 and Sentry3 net-snmp agents, unsupported agent, linked outlet, and independent net-snmp client'
elif [[ "$kind" == redfish ]]; then
    drive redfish > "$artifact/redfish.json"
    "${compose[@]}" logs --no-color --no-log-prefix redfish > "$artifact/redfish-wire.jsonl"
    python3 - "$artifact/redfish-wire.jsonl" <<'PY'
import json
import sys
from pathlib import Path

records = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
preview, *reads = records
assert preview["application_bytes"] == 0 and preview["method"] is None
paths = ["/redfish/v1/", "/redfish/v1/", "/redfish/v1/Systems", "/redfish/v1/Systems/synthetic"]
assert len(reads) >= 12 and len(reads) % len(paths) == 0
for index, record in enumerate(reads):
    offset = index % len(paths)
    assert record["method"] == "GET" and record["target"] == paths[offset]
    assert record["authenticated"] == (offset > 0)
PY
    result='1 case passed: pinned Redfish source, fresh viewer node observation and read-only HTTPS traffic'
else
drive first > "$artifact/first.json"
collected_at=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["collected_at"])' "$artifact/first.json")

"${compose[@]}" restart --timeout 10 hub
"${compose[@]}" up --detach --wait --wait-timeout 60 --no-build --pull never hub
drive restart "$collected_at" > "$artifact/restart.json"
"${compose[@]}" logs --no-color nut > "$artifact/nut.log" 2>&1

result='1 case passed: empty inventory, loopback refused, add by name, discover, enable, fresh Power reading, other serial refused, read after restart'
fi
