# Sourced by the staged-image checks. Each check owns one Compose project.
configure_test() {
    local profile=$1
    image=$2
    artifact=$3
    project=$4
    mkdir "$artifact"
    export PORTSNPLUGS_IMAGE="$image" PORTSNPLUGS_FIXTURE=dual
    PORTSNPLUGS_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    export PORTSNPLUGS_PORT PORTSNPLUGS_ORIGIN="http://portsnplugs.localhost:$PORTSNPLUGS_PORT"
    unset PORTSNPLUGS_DEMO
    compose=(docker compose --project-name "$project")
    if [[ "$profile" == staff ]]; then
        # The test override replaces this bind with a project-owned Linux volume.
        export PORTSNPLUGS_SOCKET_DIR="$artifact"
        compose+=(-f deploy/compose.staff.yaml -f deploy/tests/compose.staff-test.yaml)
    elif [[ "$profile" == live ]]; then
        export PORTSNPLUGS_LIVE_INPUT="$artifact/input"
        compose+=(-f deploy/tests/compose.live-test.yaml)
    else
        compose+=(-f deploy/compose.yaml)
    fi
    fixture_cli=(python -m hub.cli --database /data/inventory.db --fixture dual)
    result=
    trap cleanup_test EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    trap 'exit 124' ALRM
}

cleanup_test() {
    local status=$? remaining id kind
    trap - EXIT
    if (( status != 0 )) && [[ ${1:-} != --skip-logs ]]; then
        "${compose[@]}" logs --no-color >&2 || status=1
    fi
    remaining=$(docker container ls --all --quiet --filter "label=portsnplugs.test=$project") || status=1
    while IFS= read -r id; do
        if [[ -n "$id" ]]; then docker rm --force "$id" >&2 || status=1; fi
    done <<< "$remaining"
    "${compose[@]}" down --volumes --remove-orphans >&2 || status=1
    remaining=$(docker container ls --all --quiet --filter "label=portsnplugs.test=$project") || status=1
    [[ -z "$remaining" ]] || status=1
    remaining=$(docker container ls --all --quiet --filter "label=com.docker.compose.project=$project") || status=1
    [[ -z "$remaining" ]] || status=1
    for kind in volume network; do
        remaining=$(docker "$kind" ls --quiet --filter "label=com.docker.compose.project=$project") || status=1
        [[ -z "$remaining" ]] || status=1
    done
    if (( status == 0 )); then
        if [[ -n "$result" ]]; then printf '%s\n' "$result"; else status=1; fi
    fi
    exit "$status"
}

run_cli() {
    "${compose[@]}" run --rm --no-deps -T hub "${fixture_cli[@]}" "$@"
}

prepare_staff_socket() {
    "${compose[@]}" run --rm --no-deps -T --user 0:0 hub python -c '
from pathlib import Path
from os import chown

directory = Path("/run/portsnplugs/staff")
chown(directory, 10001, 21001)
directory.chmod(0o2710)
'
}

start_service() {
    local service=$1 container actual expected
    "${compose[@]}" up --detach --wait --wait-timeout 35 --no-build --pull never "$service"
    container=$("${compose[@]}" ps --quiet "$service")
    actual=$(docker inspect --format '{{.Image}}' "$container")
    expected=$(docker image inspect --format '{{.Id}}' "$image")
    [[ "$actual" == "$expected" ]]
    printf '%s staged image %s\n' "$service" "$actual"
}

assert_loopback() {
    local service=$1 container
    container=$("${compose[@]}" ps --quiet "$service")
    [[ "$("${compose[@]}" port "$service" 8000)" == "127.0.0.1:$PORTSNPLUGS_PORT" ]]
    docker inspect "$container" | python3 -c '
import json
import sys

record, = json.load(sys.stdin)
assert record["HostConfig"]["PortBindings"] == {
    "8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": sys.argv[1]}],
}
' "$PORTSNPLUGS_PORT"
}

run_browser_test() {
    local runner=(node "$@")
    if [[ "$(uname -s)" == Darwin ]]; then runner=(caffeinate -d -i "${runner[@]}"); fi
    "${runner[@]}"
}

browser_test() {
    run_browser_test deploy/tests/authenticated-browser.cjs "$PORTSNPLUGS_ORIGIN" "$artifact" "${compose[@]}"
}
