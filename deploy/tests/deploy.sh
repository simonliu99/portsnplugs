#!/bin/bash
# Deploys the shipped deploy/compose.yaml with only the image replaced, then runs web setup and sign-in in
# Chromium with a per-context certificate exception. The shipped file publishes host port 8443 on every
# interface, so this case cannot run beside any other use of that port, another deploy run included. For its
# duration the test hub, holding only the empty generic site, is reachable on 8443 from the Mac's networks.
set -euo pipefail
umask 077

image=$1
run=$2
base_project=$3

source deploy/tests/support.sh
configure_test container "$image" "$run/deploy" "$base_project-deploy"
compose=(docker compose --project-name "$project" -f deploy/compose.yaml -f deploy/tests/compose.deploy-test.yaml)
origin=https://localhost:8443

# Every docker and docker compose call in this case ends within its bound, so a trapped ALRM runs promptly.
docker() { command timeout -k 5 "${docker_bound:-30}" docker "$@"; }

codes=()
finish() {
    local status=$? scan_line='setup code scan: not run, no code read' scan_status teardown_status
    trap - EXIT
    set +e
    if (( ${#codes[@]} )); then
        scan_line=$(printf '%s\n' "${codes[@]}" | python3 deploy/tests/scan-codes.py "$artifact" "$run/deploy.log")
        scan_status=$?
        printf '%s\n' "$scan_line" > "$artifact/scan.txt"
        if (( scan_status != 0 && status == 0 )); then status=1; fi
    fi
    ( (exit "$status"); cleanup_test --skip-logs )
    teardown_status=$?
    printf '%s\n' "$scan_line"
    exit "$teardown_status"
}
trap finish EXIT

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

project_containers() {
    docker container ls --all --quiet --filter "label=com.docker.compose.project=$project"
}

# Pass a command's stdout and stderr through redact_codes; a filter failure fails the case.
boundary() {
    local statuses
    set +e
    "$@" 2>&1 | redact_codes
    statuses=("${PIPESTATUS[@]}")
    set -e
    if (( statuses[1] != 0 )); then fail 'deploy: the output filter failed'; fi
    return "${statuses[0]}"
}

# The Compose CLI and Engine versions this run's runtime policy observations come from.
compose_version=$(docker compose version --short)
engine_version=$(docker version --format '{{.Server.Version}}')
printf 'versions: Docker Compose %s, Docker Engine %s\n' "$compose_version" "$engine_version" | tee "$artifact/versions.txt"

# A17: the preflight's port check refuses a port held by this process before anything starts.
python3 deploy/tests/deploy-port.py control
[[ -z "$(project_containers)" ]] || fail 'deploy: a project container exists before up'

python3 deploy/tests/deploy-port.py check

# A13: the deployed configuration is the shipped file with only the image replaced.
docker compose --project-name "$project" -f deploy/compose.yaml config --format json > "$artifact/config-shipped.json"
"${compose[@]}" config --format json > "$artifact/config-deploy.json"
python3 - "$artifact/config-shipped.json" "$artifact/config-deploy.json" "$image" <<'PY'
import json
import sys

shipped, deployed = (json.load(open(path, encoding="utf-8")) for path in sys.argv[1:3])
image = deployed["services"]["hub"].pop("image", None)
shipped["services"]["hub"].pop("image", None)
if shipped != deployed or image != sys.argv[3]:
    raise SystemExit("deploy: override changes more than the image")
print("deploy configuration: the shipped file with only the image replaced")
PY

# A14: the shipped mapping, restart policy and health check.
touch "$run/deploy-started"
up_status=0
docker_bound=120 "${compose[@]}" up --detach --wait --wait-timeout 90 --pull never --no-build hub || up_status=$?
if (( up_status != 0 )); then
    containers=$(project_containers | awk 'NF {count++} END {print count + 0}')
    hub=$("${compose[@]}" ps --all --quiet hub)
    restarts=none exit_code=none
    if [[ -n "$hub" ]]; then
        restarts=$(docker inspect --format '{{.RestartCount}}' "$hub")
        exit_code=$(docker inspect --format '{{.State.ExitCode}}' "$hub")
    fi
    fail "deploy: hub did not start healthy (containers $containers, restarts $restarts, exit code $exit_code)"
fi
hub=$("${compose[@]}" ps --quiet hub)
[[ "$(docker inspect --format '{{.Image}}' "$hub")" == "$(docker image inspect --format '{{.Id}}' "$image")" ]] ||
    fail 'deploy: the hub does not run the staged image'
docker inspect "$hub" > "$artifact/hub-inspect.json"
python3 - "$artifact/hub-inspect.json" <<'PY'
import json
import sys

record, = json.load(open(sys.argv[1], encoding="utf-8"))
if record["HostConfig"]["RestartPolicy"]["Name"] != "unless-stopped":
    raise SystemExit("deploy: restart policy is not unless-stopped")
health = record["State"].get("Health")
if not health or health.get("Status") != "healthy":
    raise SystemExit("deploy: hub did not report healthy")
ports = record["NetworkSettings"]["Ports"] or {}
bindings = ports.get("8443/tcp") or []
if list(ports) != ["8443/tcp"] or not bindings or any(
    entry.get("HostPort") != "8443" or entry.get("HostIp") not in {"", "0.0.0.0", "::"} for entry in bindings
):
    raise SystemExit("deploy: 8443 not published on all interfaces")
print(f"deploy start: staged image, unless-stopped, healthy, 8443 on all interfaces ({len(bindings)} bindings)")
PY
# The shipped runtime policy, from the Engine and from inside the serving container.
assert_runtime_policy hub '["python", "-m", "hub.serve"]' /data:rw

# The new hub serves its generated certificate on localhost; IPv6 loopback serves it too or refuses.
"${compose[@]}" exec -T hub cat /data/tls/cert.pem > "$artifact/cert.pem"
python3 deploy/tests/tls-probe.py der-at 8443 127.0.0.1 "$artifact/cert.pem" ||
    fail 'deploy: localhost does not reach the new hub'
python3 deploy/tests/tls-probe.py der-at 8443 ::1 "$artifact/cert.pem" refused-ok ||
    fail 'deploy: localhost does not reach the new hub'

# The guide's pipeline reads the code; it stays in shell variables and reaches the helper only on stdin.
[[ "$("${compose[@]}" logs --no-log-prefix hub | awk '/^Setup code: /{count++} END{print count + 0}')" == 1 ]] ||
    fail 'deploy: expected one Setup code line'
line=$("${compose[@]}" logs --no-log-prefix hub | grep '^Setup code: ' | tail -n 1)
codes+=("${line#Setup code: }")
echo 'setup code: one Setup code line read'

# A19: a synthetic code-shaped value written to both streams comes through the boundary redacted.
synthetic=$(python3 -c 'import secrets; d = secrets.token_hex(16); print("-".join(d[i:i + 4] for i in range(0, 32, 4)))')
emit_synthetic() {
    printf 'boundary control stdout %s\n' "$synthetic"
    printf 'boundary control stderr %s\n' "$synthetic" >&2
}
control_status=0
boundary emit_synthetic > "$artifact/boundary-control.txt" 2>&1 || control_status=$?
control_scan=0
printf '%s\n' "$synthetic" | python3 deploy/tests/scan-codes.py "$artifact/boundary-control.txt" > /dev/null ||
    control_scan=$?
if (( control_status != 0 || control_scan != 0 )) || ! grep -Fq '[redacted]' "$artifact/boundary-control.txt"; then
    fail 'deploy: output boundary let a code-shaped value through'
fi
echo 'output boundary control: [redacted] on both streams, synthetic value absent'

# A15: an untrusted context refuses the certificate; a per-context exception completes setup and sign-in.
mkdir "$artifact/browser"
helper=(env -u DEBUG -u DEBUG_FILE -u PWDEBUG node deploy/tests/setup-browser.cjs --deploy "$origin" "$artifact/browser")
if [[ "$(uname -s)" == Darwin ]]; then helper=(caffeinate -d -i "${helper[@]}"); fi
printf '%s\n' "${codes[0]}" | boundary "${helper[@]}"

response=$(python3 deploy/tests/tls-probe.py response 8443 GET /auth/setup Host=localhost:8443)
[[ "$response" == '200 {"required":false}' ]] || fail "deploy: setup status after sign-in was $response"
echo 'setup status after setup: required false'
result='1 case passed: shipped compose file on host port 8443, generated certificate exception, web setup, sign-in and sign-out'
