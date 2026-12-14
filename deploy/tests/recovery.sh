#!/bin/bash
set -euo pipefail
umask 077

image=$1
artifact=$2
project=$3
profile=${4:-}

if [[ -z "$profile" ]]; then
    "$0" "$image" "$artifact" "$project" demo
    "$0" "$image" "$artifact" "$project" staff
    echo '2 packaged recovery cases passed: loopback demo and staff UDS'
    exit
fi
[[ "$profile" == demo || "$profile" == staff ]]

source deploy/tests/support.sh
configure_test "$profile" "$image" "$artifact/recovery-$profile" "$project-recovery-$profile"
unset PORTSNPLUGS_RECOVERY_DATA
compose+=(-f deploy/tests/compose.recovery.yaml)
cleanup_recovery() {
    local status=$?
    PORTSNPLUGS_RECOVERY_DATA=restored "${compose[@]}" down --volumes --remove-orphans >&2 || status=1
    if (( status != 0 )); then result=; fi
    # The recovery check reads the hub log in memory so a failed check cannot echo its contents.
    cleanup_test --skip-logs
}
trap cleanup_recovery EXIT
if [[ "$profile" == staff ]]; then prepare_staff_socket; fi
run_cli init
run_cli seed --operator fixture-operator
start_service hub
if [[ "$profile" == staff ]]; then
    start_service browser-bridge
    assert_loopback browser-bridge
else
    assert_loopback hub
fi
python3 deploy/tests/recovery-cli.py "$PORTSNPLUGS_ORIGIN" "${compose[@]}"
result="1 case passed: $profile real age backup, key and mount checks, restored login recovery and canonical access"
