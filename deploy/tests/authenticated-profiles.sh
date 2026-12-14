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
    echo '2 profile cases passed: authenticated loopback demo, authenticated staff UDS'
    exit
fi
[[ "$profile" == demo || "$profile" == staff ]]

source deploy/tests/support.sh
configure_test "$profile" "$image" "$artifact/auth-$profile" "$project-auth-$profile"
if [[ "$profile" == staff ]]; then prepare_staff_socket; fi
run_cli init
run_cli seed --operator fixture-operator
start_service hub
ingress=hub
if [[ "$profile" == staff ]]; then
    start_service browser-bridge
    ingress=browser-bridge
fi
assert_loopback "$ingress"
browser_test
result="1 case passed: $profile readiness, viewer and editor sessions, revocation, restart and persisted audit"
