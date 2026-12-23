#!/bin/bash
# The readers case: on an empty inventory the staged image adds a UPS source by name, discovers the
# serial a real Debian upsd reports without a credential, enables it, shows the UPS fresh in the
# Power view, refuses to enable against a simulator reporting another serial, and reads again after
# a hub restart. Every service sits on one internal network and the hub publishes no port.
set -euo pipefail
umask 077

source deploy/tests/support.sh
kind=${4:-nut}
case "$kind" in
    pdu|switch|snmpv3|redfish|bmc) configure_test readers "$1" "$2/readers-$kind" "$3-readers-$kind" ;;
    nut) configure_test readers "$1" "$2/readers" "$3-readers" ;;
    *) exit 2 ;;
esac
operator=readers-operator
site=/app/fixtures/generic/site.json
export PORTSNPLUGS_NUT_IMAGE="portsnplugs-nut:$project"
export PORTSNPLUGS_READERS_SIM="$PWD/hub/tests/sim/nut.py" PORTSNPLUGS_READERS_DRIVER="$PWD/deploy/tests/readers-driver.py"
test_images=()
if [[ "$kind" == redfish || "$kind" == bmc ]]; then
    export PORTSNPLUGS_REDFISH_SIM="$PWD/hub/tests/sim/redfish.py"
    compose+=(-f deploy/tests/compose.redfish-test.yaml)
    if [[ "$kind" == bmc ]]; then
        export PORTSNPLUGS_IPMI_IMAGE="portsnplugs-ipmi:$project"
        compose+=(-f deploy/tests/compose.bmc-test.yaml)
    fi
elif [[ "$kind" != nut ]]; then
    export PORTSNPLUGS_SNMP_IMAGE="portsnplugs-snmp:$project" PORTSNPLUGS_SNMP_SIM="$PWD/hub/tests/sim/snmp.py"
    compose+=(-f deploy/tests/compose.pdu-test.yaml)
    if [[ "$kind" == snmpv3 ]]; then export PORTSNPLUGS_READERS_DRIVER="$PWD/deploy/tests/snmp/usm-driver.py"; fi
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
elif [[ "$kind" == redfish ]]; then
    services=(redfish hub)
elif [[ "$kind" == bmc ]]; then
    build_image="$PORTSNPLUGS_IPMI_IMAGE"
    docker build --file deploy/tests/ipmi/Dockerfile --tag "$build_image" --iidfile "$artifact/ipmi-image-id" . \
        > "$artifact/ipmi-build.log" 2>&1
    test_images+=("$build_image")
    services=(redfish ipmi dual dual-https hub)
else
    docker build --file deploy/tests/snmp/Dockerfile --tag "$PORTSNPLUGS_SNMP_IMAGE" . > "$artifact/snmp-build.log" 2>&1
    test_images+=("$PORTSNPLUGS_SNMP_IMAGE")
    if [[ "$kind" == pdu ]]; then
        services=(sentry4 sentry3 other snmp-sim hub)
    elif [[ "$kind" == snmpv3 ]]; then
        services=(switch-v3-boots-7 switch-v3-boots-8 switch-v3-boots-3 hub)
    else
        services=(switch hub)
    fi
fi

run_cli init
username="readers-editor-$(python3 -c 'from secrets import token_hex; print(token_hex(6))')"
password=$(python3 -c 'from secrets import token_hex; print(token_hex(24))')
printf '%s\n' "$password" | run_cli accounts create "$username" --role editor --operator "$operator"
if [[ "$kind" == redfish || "$kind" == bmc ]]; then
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
assert_runtime_policy hub '["python", "-m", "hub.serve"]' /data:rw

if [[ "$kind" == pdu ]]; then
    drive pdu > "$artifact/pdu.json"
    "${compose[@]}" exec -T other snmpbulkwalk -v2c -c SYNTH-RO-COMMUNITY-42 -On -r 5 -t 1 \
        snmp-sim:1161 .1.3.6.1.4.1.1718 > "$artifact/simulator.walk"
    python3 deploy/tests/snmp/compare.py fixtures/snmp/sentry4.walk "$artifact/simulator.walk"
    result='1 case passed: Sentry4 and Sentry3 net-snmp agents, unsupported agent, linked outlet, and independent net-snmp client'
elif [[ "$kind" == switch ]]; then
    drive switch > "$artifact/switch.json"
    result='1 case passed: Dell OS9 switch on net-snmp, confirmed identity, discovered Ethernet ports and linked port speed, VLANs and MACs'
elif [[ "$kind" == snmpv3 ]]; then
    drive_client() {
        "${compose[@]}" run --rm --no-deps -T --pull never -e PYTHONPATH=/app driver python /driver/readers-driver.py "$1"
    }
    drive_client sequence > "$artifact/snmpv3.json"
    drive_client fresh > "$artifact/snmpv3-fresh.json"
    python3 - "$artifact/snmpv3.json" "$artifact/snmpv3-fresh.json" <<'PY'
import json
import sys
from pathlib import Path

sequence, fresh = [json.loads(Path(arg).read_text()) for arg in sys.argv[1:]]
assert sequence["lower_boots"] == "engine_time", sequence
assert fresh["new_process_boots"] == 3, fresh
PY
    result='1 case passed: SNMPv3 authPriv switch reads on net-snmp, equal to v2c, wrong passphrases, boot counts 7, 8 and 3, and a new process'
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
assert len(reads) >= 12
for index, record in enumerate(reads):
    offset = index % len(paths)
    assert record["method"] == "GET" and record["target"] == paths[offset]
    assert record["authenticated"] == (offset > 0)
PY
    result='1 case passed: pinned Redfish source, fresh viewer node observation and read-only HTTPS traffic'
elif [[ "$kind" == bmc ]]; then
    drive bmc > "$artifact/bmc.json"
    PYTHONPATH=. python3.13 deploy/tests/ipmi/packaged-trace.py wait "${compose[@]}"
    "${compose[@]}" logs --no-color --no-log-prefix ipmi > "$artifact/ipmi-events.jsonl"
    "${compose[@]}" logs --no-color --no-log-prefix dual > "$artifact/dual-ipmi-events.jsonl"
    PYTHONPATH=. python3.13 deploy/tests/ipmi/packaged-trace.py check "$artifact"
    result='3 cases passed: Redfish-only, IPMI-only and dual peers, verified viewer samples and suite-17 User trace'
else
drive first > "$artifact/first.json"
collected_at=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["collected_at"])' "$artifact/first.json")

"${compose[@]}" restart --timeout 10 hub
"${compose[@]}" up --detach --wait --wait-timeout 60 --no-build --pull never hub
drive restart "$collected_at" > "$artifact/restart.json"
"${compose[@]}" logs --no-color nut > "$artifact/nut.log" 2>&1

result='1 case passed: empty inventory, loopback refused, add by name, discover, enable, fresh Power reading, other serial refused, read after restart'
fi

if [[ "$kind" != nut ]]; then
    "${compose[@]}" logs --no-color "${services[@]}" | redact_codes > "$artifact/services.log"
    outputs=("$artifact/services.log" "$artifact/$kind.json")
    if [[ "$kind" == snmpv3 ]]; then outputs+=("$artifact/snmpv3-fresh.json"); fi
    if grep -Fq -- SYNTH-RO-COMMUNITY-42 "${outputs[@]}"; then
        printf 'SNMP community canary found in packaged artifacts\n' >&2
        trap 'cleanup_test --skip-logs' EXIT
        exit 1
    fi
    printf 'SNMP community scan passed for service logs and API driver output\n'
fi
