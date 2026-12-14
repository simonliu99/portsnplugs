#!/bin/bash
set -euo pipefail
umask 077

image=$1
artifact=$2
project=$3
profile=${4:-}

if [[ -z "$profile" ]]; then
    "$0" "$image" "$artifact" "$project" demo
    echo '1 packaged recovery case passed: loopback demo'
    exit
fi
[[ "$profile" == demo ]] || { printf 'Unknown recovery case %s\n' "$profile" >&2; exit 2; }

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
run_cli init
run_cli seed --operator fixture-operator
start_service hub
assert_loopback hub
python3 deploy/tests/recovery-cli.py "$PORTSNPLUGS_ORIGIN" "${compose[@]}"
result="1 case passed: $profile real age backup, key and mount checks, restored login recovery and canonical access"
