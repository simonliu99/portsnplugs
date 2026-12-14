#!/bin/bash
set -euo pipefail
umask 077

image=$1
artifact=$2
project=$3
profile=${4:-}

if [[ -z "$profile" ]]; then
    "$0" "$image" "$artifact" "$project" demo
    echo '1 profile case passed: authenticated loopback demo'
    exit
fi
[[ "$profile" == demo ]] || { printf 'Unknown profile case %s\n' "$profile" >&2; exit 2; }

source deploy/tests/support.sh
configure_test "$profile" "$image" "$artifact/auth-$profile" "$project-auth-$profile"
run_cli init
run_cli seed --operator fixture-operator
start_service hub
assert_loopback hub
browser_test
result="1 case passed: $profile readiness, viewer and editor sessions, revocation, restart and persisted audit"
