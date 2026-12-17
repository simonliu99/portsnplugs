#!/bin/bash
# Sourced by the staged-image checks. Each check owns one Compose project.
configure_test() {
    local profile=$1
    image=$2
    artifact=$3
    project=$4
    mkdir "$artifact"
    export PORTSNPLUGS_IMAGE="$image" PORTSNPLUGS_FIXTURE=dual
    PORTSNPLUGS_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    export PORTSNPLUGS_PORT PORTSNPLUGS_ORIGIN="https://portsnplugs.localhost:$PORTSNPLUGS_PORT"
    unset PORTSNPLUGS_DEMO
    compose=(docker compose --project-name "$project")
    case "$profile" in
        live)
            export PORTSNPLUGS_LIVE_INPUT="$artifact/input"
            compose+=(-f deploy/tests/compose.live-test.yaml) ;;
        # The readers hub is the shipped service under the readers test override, so it inherits the runtime policy.
        readers) compose+=(-f deploy/compose.yaml -f deploy/tests/compose.readers-test.yaml) ;;
        # The generic install runs deploy/compose.yaml with only the staged-image test override.
        container) compose+=(-f deploy/compose.yaml -f deploy/tests/compose.test.yaml) ;;
        demo) compose+=(-f deploy/compose.yaml -f deploy/tests/compose.test.yaml -f deploy/tests/compose.fixture-test.yaml) ;;
        *) printf 'Unknown test profile %s\n' "$profile" >&2; return 2 ;;
    esac
    fixture_cli=(python -m hub.cli --database /data/inventory.db --fixture dual)
    result=
    trap cleanup_test EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    trap 'exit 124' ALRM
}

# Replace every setup code token. Every hub log a check writes passes through this filter.
redact_codes() {
    sed -E 's/[0-9a-f]{4}(-[0-9a-f]{4}){7}/[redacted]/g'
}

cleanup_test() {
    local status=$? remaining id kind
    trap - EXIT
    if (( status != 0 )) && [[ ${1:-} != --skip-logs ]]; then
        "${compose[@]}" logs --no-color 2>&1 | redact_codes >&2 || status=1
    fi
    remaining=$(docker container ls --all --quiet --filter "label=portsnplugs.test=$project") || status=1
    while IFS= read -r id; do
        if [[ -n "$id" ]]; then docker rm --force "$id" >&2 || status=1; fi
    done <<< "$remaining"
    "${compose[@]}" down --volumes --remove-orphans >&2 || status=1
    # A case that builds its own test image names it here, so every exit removes it.
    for id in ${test_images[@]+"${test_images[@]}"}; do
        docker image rm "$id" >&2 || status=1
    done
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

# Check a running service's Engine policy and, inside it, the serving process, its mounts and a UID 0 root write.
# The serving process is the one whose argv equals the given JSON argv exactly.
assert_runtime_policy() {
    local service=$1 command=$2 container
    shift 2
    container=$("${compose[@]}" ps --quiet "$service")
    [[ -n "$container" ]] || { printf 'runtime policy: no running %s container\n' "$service" >&2; return 1; }
    python3 deploy/tests/runtime-policy.py container "$container" "$artifact/$service" "$command" "$@"
}

start_service() {
    local service=$1 container actual expected
    "${compose[@]}" up --detach --wait --wait-timeout 35 --no-build --pull never "$service"
    container=$("${compose[@]}" ps --quiet "$service")
    actual=$(docker inspect --format '{{.Image}}' "$container")
    expected=$(docker image inspect --format '{{.Id}}' "$image")
    [[ "$actual" == "$expected" ]] ||
        { printf '%s runs image %s, expected staged image %s\n' "$service" "$actual" "$expected" >&2; return 1; }
    printf '%s staged image %s\n' "$service" "$actual"
}

assert_loopback() {
    local service=$1 container
    container=$("${compose[@]}" ps --quiet "$service")
    local mapping
    mapping=$("${compose[@]}" port "$service" 8443)
    [[ "$mapping" == "127.0.0.1:$PORTSNPLUGS_PORT" ]] ||
        { printf '%s publishes 8443 on %s, expected 127.0.0.1:%s\n' "$service" "$mapping" "$PORTSNPLUGS_PORT" >&2; return 1; }
    docker inspect "$container" | python3 -c '
import json
import sys

record, = json.load(sys.stdin)
assert record["HostConfig"]["PortBindings"] == {
    "8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": sys.argv[1]}],
}
' "$PORTSNPLUGS_PORT"
}

# Start a one-off hub on an existing volume and require readiness or a startup refusal.
# An expected line, when given, must appear exactly in the container log. Expectation exit-1 requires exit 1.
startup_case() {
    local name=$1 expectation=$2 line=$3
    shift 3
    local subject created outcome
    subject=$(docker create --init --network none --pull never \
        --label "portsnplugs.test=$project" --volume "$volume:/data" \
        --env "PORTSNPLUGS_ORIGIN=$PORTSNPLUGS_ORIGIN" \
        --health-cmd 'python -m hub.serve ready' \
        --health-interval 1s --health-timeout 2s --health-retries 3 "$@" "$image")
    created=$(docker inspect --format '{{.Created}}' "$subject")
    docker start "$subject" >/dev/null
    outcome=$(python3 deploy/tests/container-outcome.py "$subject" "$created")
    docker logs "$subject" 2>&1 | redact_codes > "$artifact/startup-$name.log"
    case "$expectation:$outcome" in
        ready:ready) docker rm --force "$subject" >/dev/null ;;
        refused:1|refused:3|exit-1:1)
            if [[ -n "$line" ]] && ! grep -Fxq -- "$line" "$artifact/startup-$name.log"; then
                printf 'Startup case %s did not log: %s\n' "$name" "$line" >&2
                cat "$artifact/startup-$name.log" >&2
                return 1
            fi
            printf 'Startup refused %s (exit %s)\n' "$name" "$outcome" ;;
        *)
            printf 'Expected startup case %s to be %s, got %s\n' "$name" "$expectation" "$outcome" >&2
            cat "$artifact/startup-$name.log" >&2
            return 1 ;;
    esac
}

run_browser_test() {
    local runner=(node "$@")
    if [[ "$(uname -s)" == Darwin ]]; then runner=(caffeinate -d -i "${runner[@]}"); fi
    "${runner[@]}"
}

browser_test() {
    run_browser_test deploy/tests/authenticated-browser.cjs "$PORTSNPLUGS_ORIGIN" "$artifact" \
        "$(git rev-parse HEAD)" "${compose[@]}"
}
