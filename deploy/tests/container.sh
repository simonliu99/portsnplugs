#!/bin/bash
set -euo pipefail
umask 077

image=$1
run=$2
base_project=$3
case_name=${4:-}
generic_site=/app/fixtures/generic/site.json

if [[ -z "$case_name" ]]; then
    for case_name in start tls address mode setup readiness sign-in-limit browser-http browser-upgrade machine; do
        "$0" "$image" "$run" "$base_project" "$case_name"
    done
    echo '10 cases passed: generic HTTPS start, certificates, address modes, packaged site mode, web setup, readiness, address sign-in limit, browser HTTP policy, warm browser upgrade, machine API'
    exit
fi
[[ "$case_name" == start || "$case_name" == tls || "$case_name" == address || "$case_name" == mode ||
   "$case_name" == setup || "$case_name" == readiness || "$case_name" == sign-in-limit || "$case_name" == browser-http ||
   "$case_name" == browser-upgrade || "$case_name" == setup-firefox || "$case_name" == machine ]] ||
    { printf 'Unknown container case %s\n' "$case_name" >&2; exit 2; }

source deploy/tests/support.sh
configure_test container "$image" "$run/container-$case_name" "$base_project-container-$case_name"
probe=(python3 deploy/tests/tls-probe.py)

# Start the hub and require Docker health, which runs the image's HTTPS readiness check.
start_hub() {
    local hub started probe_status=0
    if "${compose[@]}" up --detach --wait --wait-timeout 35 --no-build --pull never hub; then
        hub=$("${compose[@]}" ps --quiet hub)
        [[ "$(docker inspect --format '{{.Image}}' "$hub")" == "$(docker image inspect --format '{{.Id}}' "$image")" ]] ||
            { echo 'container start: the hub does not run the staged image' >&2; return 1; }
        assert_loopback hub
        return
    fi
    hub=$("${compose[@]}" ps --all --quiet hub)
    started=$(docker inspect --format '{{.State.StartedAt}}' "$hub")
    if [[ -z "$started" || "$started" == 0001-01-01T00:00:00Z ]]; then
        echo 'container start: the hub never started' >&2
        return 1
    fi
    docker exec "$hub" python -m hub.serve ready > /dev/null 2> "$artifact/ready.err" || probe_status=$?
    printf 'started at %s; readiness exit %s: %s\n' "$started" "$probe_status" "$(tail -n 1 "$artifact/ready.err")" >&2
    echo 'container start: HTTPS readiness failed on a started hub' >&2
    return 1
}

expect_status() {
    local expected=$1 actual
    shift
    actual=$("${probe[@]}" status "$PORTSNPLUGS_PORT" "$@")
    if [[ "$actual" != "$expected" ]]; then
        printf 'address: expected HTTP %s, got %s for %s\n' "$expected" "$actual" "$*" >&2
        return 1
    fi
    printf 'HTTP %s for %s\n' "$actual" "$*"
}

hub_volume() {
    local name
    name=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.volume=inventory")
    [[ -n "$name" && "$name" != *$'\n'* ]] ||
        { printf 'container: expected one inventory volume, found [%s]\n' "$name" >&2; return 1; }
    printf '%s\n' "$name"
}

browser_editor() {
    username="editor-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
    password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
    printf '%s\n' "$password" | "${compose[@]}" exec -T hub \
        python -m hub.cli "$@" accounts create "$username" --role editor --operator test
}

if [[ "$case_name" == start ]]; then
    # A4: the generic file has no interpolation, one service, the published image and all interfaces.
    if grep -Fq '${' deploy/compose.yaml; then
        echo 'deploy/compose.yaml must not interpolate' >&2
        exit 1
    fi
    docker compose --project-name "$project" -f deploy/compose.yaml config --format json | python3 -c '
import json
import sys

services = json.load(sys.stdin)["services"]
assert list(services) == ["hub"], services
hub = services["hub"]
assert hub["image"] == "ghcr.io/simonliu99/portsnplugs:latest", hub["image"]
ports = hub["ports"]
assert len(ports) == 1, ports
assert ports[0]["target"] == 8443 and ports[0]["published"] == "8443" and "host_ip" not in ports[0], ports
volumes = hub["volumes"]
assert len(volumes) == 1, volumes
assert (volumes[0]["type"], volumes[0]["source"], volumes[0]["target"]) == ("volume", "inventory", "/data"), volumes
assert hub["environment"] == {"PORTSNPLUGS_SITE": "/app/fixtures/generic/site.json"}, hub["environment"]
assert "pull_policy" not in hub, hub["pull_policy"]
policy = {key: hub.get(key) for key in ("read_only", "cap_drop", "security_opt", "tmpfs")}
assert policy == {
    "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
    "tmpfs": ["/tmp:size=64m,mode=1777,noexec,nosuid,nodev"],
}, policy
print("generic compose file: one service, published latest image, 8443 on all interfaces, one data volume, "
      "read-only root, no capabilities, no-new-privileges, 64 MiB tmpfs /tmp")
'
    # A4b: the test override keeps the generic site; the fixture override replaces it.
    "${compose[@]}" config --format json | python3 -c '
import json
import sys

environment = json.load(sys.stdin)["services"]["hub"]["environment"]
assert environment["PORTSNPLUGS_SITE"] == "/app/fixtures/generic/site.json", environment
assert "PORTSNPLUGS_FIXTURE" not in environment, environment
'
    PORTSNPLUGS_FIXTURE=dual "${compose[@]}" -f deploy/tests/compose.fixture-test.yaml config --format json | python3 -c '
import json
import sys

environment = json.load(sys.stdin)["services"]["hub"]["environment"]
if environment.get("PORTSNPLUGS_SITE") != "":
    raise SystemExit("fixture override: PORTSNPLUGS_SITE expected \"\"")
assert environment["PORTSNPLUGS_FIXTURE"] == "dual", environment
print("test overrides: generic site kept; fixture override clears the site and selects dual")
'

    # A1b: a fresh volume with no CLI step and no origin starts healthy over generated HTTPS.
    browser_origin=$PORTSNPLUGS_ORIGIN
    PORTSNPLUGS_ORIGIN=
    start_hub
    "${compose[@]}" exec -T hub python -c '
import os
import stat
from pathlib import Path

for path, mode in ((Path("/data/tls"), 0o700), (Path("/data/tls/key.pem"), 0o600), (Path("/data/tls/cert.pem"), 0o600)):
    info = path.stat()
    assert (stat.S_IMODE(info.st_mode), info.st_uid) == (mode, 10001), (path, oct(info.st_mode), info.st_uid)
site = Path("/app/fixtures/generic/site.json").stat()
assert f"{stat.S_IMODE(site.st_mode):o}" == "644", oct(site.st_mode)
print("generated pair 0700/0600 owned by 10001; generic site mode 644")
'
    "${compose[@]}" exec -T hub cat /data/tls/cert.pem > "$artifact/cert.pem"
    "${probe[@]}" der-equal "$PORTSNPLUGS_PORT" "$artifact/cert.pem"
    # The served certificate is an end-entity server certificate, read with the image's OpenSSL.
    "${compose[@]}" exec -T hub openssl x509 -noout -ext basicConstraints,extendedKeyUsage \
        < "$artifact/cert.pem" > "$artifact/profile.txt"
    python3 -c '
import re
import sys

text = open(sys.argv[1], encoding="ascii").read()


def extension(name):
    match = re.search(rf"^X509v3 {name}:( critical)?[ \t]*\n[ \t]+(\S.*?)[ \t]*$", text, re.M)
    if match is None:
        return "absent"
    return ("critical " if match[1] else "") + match[2]


constraints, usage = extension("Basic Constraints"), extension("Extended Key Usage")
if (constraints, usage) != ("critical CA:FALSE", "TLS Web Server Authentication"):
    raise SystemExit("certificate profile: expected critical CA:FALSE and TLS Web Server Authentication, "
                     f"observed basicConstraints {constraints!r} and extendedKeyUsage {usage!r}")
print(f"certificate profile: basicConstraints {constraints}, extendedKeyUsage {usage}")
' "$artifact/profile.txt"
    "${probe[@]}" plain "$PORTSNPLUGS_PORT"
    before=$("${probe[@]}" fingerprint "$PORTSNPLUGS_PORT")
    "${compose[@]}" restart --timeout 10 hub
    start_hub
    after=$("${probe[@]}" fingerprint "$PORTSNPLUGS_PORT")
    if [[ "$before" != "$after" ]]; then
        printf 'certificate fingerprint changed after restart: %s then %s\n' "$before" "$after" >&2
        exit 1
    fi
    printf 'certificate fingerprint unchanged after restart: %s\n' "$after"

    # A8: the guide's account command, then a browser session on the generic site.
    username="editor-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
    password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
    printf '%s\n' "$password" | "${compose[@]}" exec -T hub \
        python -m hub.cli --site "$generic_site" accounts create "$username" --role editor --operator test
    mkdir "$artifact/browser"
    PORTSNPLUGS_TEST_PASSWORD="$password" run_browser_test deploy/tests/container-browser.cjs \
        "$browser_origin" "$artifact/browser" "$username"
    (
        hub_compose() { "${compose[@]}" "$@"; }
        export TMPDIR="$artifact"
        WEB_EXPORT_STAGE=$(hub_compose exec -T hub mktemp -d /tmp/portsnplugs-web-export.XXXXXXXX)
        WEB_EXPORT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/portsnplugs-web-export.XXXXXXXX")
        hub_compose exec -T hub python -m hub.cli --site /app/fixtures/generic/site.json export --for-web --operator migration --file "$WEB_EXPORT_STAGE/inventory.json"
        hub_compose exec -T hub python -c '
import stat
import sys
from pathlib import Path

staging = Path(sys.argv[1])
assert stat.S_IMODE(staging.stat().st_mode) == 0o700
assert stat.S_IMODE((staging / "inventory.json").stat().st_mode) == 0o600
' "$WEB_EXPORT_STAGE"
        # The staged file sits on the service's tmpfs /tmp, which docker cp cannot read; the guide streams it.
        copy_status=0
        hub_compose exec -T hub cat -- "$WEB_EXPORT_STAGE/inventory.json" > "$WEB_EXPORT_DIR/inventory.json" || copy_status=$?
        if (( copy_status != 0 )) || [[ ! -s "$WEB_EXPORT_DIR/inventory.json" ]]; then
            printf 'Web export copy exited %s and left no host file at %s\n' "$copy_status" "$WEB_EXPORT_DIR/inventory.json" >&2
            exit 1
        fi
        staged_sum=$(hub_compose exec -T hub sha256sum -- "$WEB_EXPORT_STAGE/inventory.json")
        hub_compose exec -T hub rm -- "$WEB_EXPORT_STAGE/inventory.json"
        hub_compose exec -T hub rmdir -- "$WEB_EXPORT_STAGE"
        if ! hub_compose exec -T hub test ! -e "$WEB_EXPORT_STAGE"; then
            echo 'Web export left the source staging directory behind' >&2
            exit 1
        fi
        python3 -c '
import hashlib
import json
import stat
import sys
from pathlib import Path

staging = Path(sys.argv[1])
assert stat.S_IMODE(staging.stat().st_mode) == 0o700
path = staging / "inventory.json"
assert stat.S_IMODE(path.stat().st_mode) == 0o600
raw = path.read_bytes()
assert raw.startswith(b"{"), "The copied web export must be JSON"
bundle = json.loads(raw)
assert (bundle["schema_version"], bundle["site_id"], bundle["profile"]) == (2, "site", "live:site")
assert [(asset["kind"], asset["name"]) for asset in bundle["assets"]] == [("ups", "Rack UPS")]
staged = sys.argv[2].split()[0]
copied = hashlib.sha256(raw).hexdigest()
if copied != staged:
    raise SystemExit(f"Web export on the host has SHA-256 {copied}, the staged file had {staged}")
print(f"Web inventory export streamed from private staging (SHA-256 {copied} matches) and source staging removed")
' "$WEB_EXPORT_DIR" "$staged_sum"
    )
    result='1 case passed: generic compose start over generated HTTPS, CLI editor, browser sign-in, edit and web inventory export'
elif [[ "$case_name" == tls ]]; then
    # Verify each name against the generated certificate from a container sharing the hub's network.
    expect_names() {
        local good=$1 bad=$2 hub actual expected
        hub=$("${compose[@]}" ps --quiet hub)
        actual=$(docker run --rm -i --network "container:$hub" --volumes-from "$hub:ro" --pull never \
            --label "portsnplugs.test=$project" --entrypoint python "$image" - verify 8443 /data/tls/cert.pem \
            "$good" "$bad" < deploy/tests/tls-probe.py)
        printf '%s\n' "$actual"
        expected=$(printf '%s verified\n%s CERTIFICATE_VERIFY_FAILED' "$good" "$bad")
        if [[ "$actual" != "$expected" ]]; then
            printf 'certificate names: expected %s verified and %s refused\n' "$good" "$bad" >&2
            return 1
        fi
    }
    # A1c: a generated certificate verifies its DNS or IP origin name and no other.
    start_hub
    expect_names portsnplugs.localhost other.localhost
    "${compose[@]}" down --volumes
    PORTSNPLUGS_ORIGIN="https://127.0.0.1:$PORTSNPLUGS_PORT"
    start_hub
    expect_names 127.0.0.1 127.0.0.2
    "${compose[@]}" down --volumes
    PORTSNPLUGS_ORIGIN="https://portsnplugs.localhost:$PORTSNPLUGS_PORT"

    # A1d: an owner pair mounted read-only is served unchanged.
    export PORTSNPLUGS_TLS_INPUT="$artifact/tls-input"
    mkdir -m 0755 "$PORTSNPLUGS_TLS_INPUT"
    docker run --rm --network none --pull never --label "portsnplugs.test=$project" --user 0:0 \
        --volume "$PORTSNPLUGS_TLS_INPUT:/pair" --workdir /pair --entrypoint sh "$image" -ec '
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=Owner pair" \
    -addext subjectAltName=DNS:portsnplugs.localhost -keyout key.pem -out cert.pem 2>/dev/null
chmod 0644 cert.pem key.pem'
    shasum -a 256 "$PORTSNPLUGS_TLS_INPUT/cert.pem" "$PORTSNPLUGS_TLS_INPUT/key.pem" > "$artifact/pair.sha256"
    base_compose=("${compose[@]}")
    compose+=(-f deploy/tests/compose.tls-test.yaml)
    start_hub
    "${probe[@]}" der-equal "$PORTSNPLUGS_PORT" "$PORTSNPLUGS_TLS_INPUT/cert.pem"
    "${compose[@]}" down --volumes
    shasum -a 256 -c "$artifact/pair.sha256"
    compose=("${base_compose[@]}")

    # An in-volume key without its certificate, then a certificate with another key, refuse startup.
    pair_case() {
        local name=$1 line=$2 script=$3
        "${compose[@]}" run --rm --no-deps -T --pull never --entrypoint sh hub -ec "
cd /tmp
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=first -keyout first.key -out first.pem 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=second -keyout second.key -out second.pem 2>/dev/null
mkdir -m 0700 /data/tls
$script"
        volume=$(hub_volume)
        startup_case "$name" exit-1 "$line" --env "PORTSNPLUGS_SITE=$generic_site"
        # The refused container keeps the volume in use until it is removed.
        for subject in $(docker container ls --all --quiet --filter "label=portsnplugs.test=$project"); do
            docker rm --force "$subject" > /dev/null
        done
        "${compose[@]}" down --volumes
        if [[ -n "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")" ]]; then
            echo "pair case $name left its volume behind" >&2
            return 1
        fi
    }
    pair_case key-only \
        'TLS needs both /data/tls/cert.pem and /data/tls/key.pem; supply both or remove /data/tls to generate a new pair' \
        'cp first.key /data/tls/key.pem'
    pair_case other-key 'TLS certificate and key in /data/tls do not load as a pair' \
        'cp first.pem /data/tls/cert.pem && cp second.key /data/tls/key.pem'
    result='1 case passed: DNS and IP certificate names verified, mounted pair served, incomplete and mismatched pairs refused'
elif [[ "$case_name" == machine ]]; then
    # Keep container logs in memory for this case. The probe validates their disclosure boundary.
    trap 'cleanup_test --skip-logs' EXIT
    machine_host="Host=portsnplugs.localhost:$PORTSNPLUGS_PORT"
    start_hub
    expect_status 404 GET /api/machine/v1/sources "$machine_host"
    expect_status 200 GET /auth/bootstrap "$machine_host"
    hub=$("${compose[@]}" ps --quiet hub)
    docker exec "$hub" cat /data/tls/cert.pem > "$artifact/replacement.pem"
    geometry() {
        local subject=$1
        docker inspect --format '{{json .HostConfig.PortBindings}} {{json .HostConfig.NetworkMode}} {{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$subject"
        docker exec "$subject" python -c '
from pathlib import Path
listeners = set()
for file in Path("/proc/net").glob("tcp*"):
    for line in file.read_text().splitlines()[1:]:
        _, address, _, state, *_ = line.split()
        if state == "0A" and not address.startswith("0B00007F:"):
            listeners.add(address)
assert listeners == {"00000000:20FB"}
print("one IPv4 HTTPS listener on port 8443")
'
    }
    stock=$(geometry "$hub")
    volume=$(hub_volume)
    startup_case machine-missing-origin exit-1 'Machine access requires an exact HTTPS origin' \
        --env PORTSNPLUGS_ORIGIN= --env PORTSNPLUGS_MACHINE_API=1 --env "PORTSNPLUGS_SITE=$generic_site"
    for subject in $(docker container ls --all --quiet --filter "label=portsnplugs.test=$project"); do
        docker rm --force "$subject" >/dev/null
    done
    "${compose[@]}" down --volumes
    cat > "$artifact/machine.yaml" <<'YAML'
services:
  hub:
    environment:
      PORTSNPLUGS_MACHINE_API: "${PORTSNPLUGS_MACHINE_API:?Set the test flag}"
YAML
    compose+=(-f "$artifact/machine.yaml")
    export PORTSNPLUGS_MACHINE_API=true
    start_hub
    expect_status 404 GET /api/machine/v1/sources "$machine_host"
    expect_status 200 GET /auth/bootstrap "$machine_host"
    "${compose[@]}" down --volumes
    PORTSNPLUGS_MACHINE_API=1
    start_hub
    hub=$("${compose[@]}" ps --quiet hub)
    [[ "$(geometry "$hub")" == "$stock" ]] || { echo 'Machine listener geometry changed' >&2; exit 1; }
    for mode in backup restore; do
        PORTSNPLUGS_BACKUP_DIR="$artifact" PORTSNPLUGS_RESTORE_FILE="$artifact/replacement.pem" \
            "${compose[@]}" -f "deploy/compose.$mode.yaml" config --format json | python3 -c '
import json
import sys
hub = json.load(sys.stdin)["services"]["hub"]
assert hub["network_mode"] == "none" and not hub.get("networks") and not hub.get("ports")
'
    done
    python3 -m deploy.tests.machine_probe "$PORTSNPLUGS_PORT" "$artifact/leaf.pem" "$artifact/replacement.pem" "${compose[@]}"
    result='1 case passed: machine opt-in, verified HTTPS, unchanged listener geometry, interactive credentials and sanitized access logs'
elif [[ "$case_name" == address ]]; then
    # A3e: without an origin each Host works for reads; an unsafe request needs its own Origin.
    configured=$PORTSNPLUGS_ORIGIN
    PORTSNPLUGS_ORIGIN=
    start_hub
    for host in "a.test:$PORTSNPLUGS_PORT" "127.0.0.1:$PORTSNPLUGS_PORT"; do
        expect_status 200 GET /readyz "Host=$host"
    done
    expect_status 403 POST /auth/login "Host=a.test:$PORTSNPLUGS_PORT" "Origin=https://b.test:$PORTSNPLUGS_PORT"
    "${compose[@]}" down --volumes
    # A16: a fixed origin refuses every other Host, loopback addresses included. Status and body, in order.
    PORTSNPLUGS_ORIGIN=https://portsnplugs.localhost:8443
    start_hub
    expect_response() {
        local status=$1 body=$2 host=$3 actual
        actual=$("${probe[@]}" response "$PORTSNPLUGS_PORT" GET /readyz "Host=$host")
        if ! python3 -c '
import json
import sys

status, _, body = sys.argv[1].partition(" ")
try:
    matched = status == sys.argv[2] and json.loads(body) == json.loads(sys.argv[3])
except ValueError:
    matched = False
raise SystemExit(0 if matched else 1)
' "$actual" "$status" "$body"; then
            printf 'address: expected %s %s for Host %s, got %s\n' "$status" "$body" "$host" "$actual" >&2
            return 1
        fi
        printf 'HTTP %s for Host %s\n' "$actual" "$host"
    }
    expect_response 200 '{"status":"ready"}' portsnplugs.localhost:8443
    expect_response 400 '{"detail":"Invalid Host"}' 127.0.0.1:8443
    expect_response 400 '{"detail":"Invalid Host"}' other.localhost:8443
    "${compose[@]}" down --volumes
    PORTSNPLUGS_ORIGIN=$configured
    start_hub
    expect_status 200 GET /readyz "Host=portsnplugs.localhost:$PORTSNPLUGS_PORT"
    expect_status 400 GET /readyz "Host=a.test:$PORTSNPLUGS_PORT"
    result='1 case passed: any-Host reads and Origin binding without an origin, fixed origin refuses loopback and other hosts, configured origin refuses other hosts'
elif [[ "$case_name" == setup || "$case_name" == setup-firefox ]]; then
    # A2h: web setup on the generic site with the origin unset. Codes stay in shell variables and reach the
    # helper and the scanner only on stdin. The project is torn down without dumping the hub log.
    capture=
    cleanup_setup() {
        local status=$?
        if [[ -n "$capture" ]]; then rm -rf "$capture" || status=1; fi
        if (( status != 0 )); then result=; fi
        cleanup_test --skip-logs
    }
    trap cleanup_setup EXIT
    browser_origin=$PORTSNPLUGS_ORIGIN
    PORTSNPLUGS_ORIGIN=
    codes_logged() {
        "${compose[@]}" logs --no-log-prefix hub | awk '/^Setup code: /{count++} END{print count + 0}'
    }
    # The guide's pipeline for the newest code.
    newest_code() {
        local line
        line=$("${compose[@]}" logs --no-log-prefix hub | grep '^Setup code: ' | tail -n 1)
        printf '%s' "${line#Setup code: }"
    }
    run_setup_browser() {
        # Playwright debug output would bypass the helper's redaction.
        local helper=(env -u DEBUG -u DEBUG_FILE -u PWDEBUG node deploy/tests/setup-browser.cjs
            "$1" "$browser_origin" "$artifact/browser")
        if [[ "$(uname -s)" == Darwin ]]; then helper=(caffeinate -d -i "${helper[@]}"); fi
        "${helper[@]}"
    }
    start_hub
    [[ "$(codes_logged)" == 1 ]] || { echo 'setup: expected one Setup code line after the first start' >&2; exit 1; }
    older=$(newest_code)
    if [[ "$case_name" == setup-firefox ]]; then
        mkdir "$artifact/browser"
        helper_status=0
        printf '%s\n' "$older" | run_setup_browser --firefox > "$artifact/browser.log" 2>&1 || helper_status=$?
        printf '%s\n' "$older" | python3 deploy/tests/scan-codes.py "$artifact"
        cat "$artifact/browser.log"
        if (( helper_status != 0 )); then exit "$helper_status"; fi
        result='1 case passed: Firefox web setup, sign-in, and session restoration'
        exit 0
    fi
    "${compose[@]}" restart --timeout 10 hub
    start_hub
    [[ "$(codes_logged)" == 2 ]] || { echo 'setup: expected two Setup code lines after a restart' >&2; exit 1; }
    newest=$(newest_code)
    if [[ "$older" == "$newest" ]]; then
        echo 'setup: the restart announced the same code' >&2
        exit 1
    fi
    echo 'setup codes: one line after the first start, two different lines after a restart'
    mkdir "$artifact/browser"
    printf '%s\n%s\n' "$older" "$newest" | run_setup_browser --run

    # Once an account exists, a restart arms nothing.
    "${compose[@]}" restart --timeout 10 hub
    start_hub
    [[ "$(codes_logged)" == 2 ]] || { echo 'setup: a restart after setup printed a code' >&2; exit 1; }
    python3 - "$PORTSNPLUGS_PORT" <<'PY'
import http.client
import json
import ssl
import sys

connection = http.client.HTTPSConnection("127.0.0.1", int(sys.argv[1]), timeout=10,
                                         context=ssl._create_unverified_context())
connection.request("GET", "/auth/setup")
response = connection.getresponse()
body = json.loads(response.read())
if (response.status, body) != (200, {"required": False}):
    raise SystemExit(f"setup status after restart: {response.status} {body}")
print("restart after setup: no new Setup code line, setup status required false")
PY

    # A2j: the failure paths redact codes. Capture the cleanup log dump and a failing helper's error in an
    # isolated directory, scan before asserting the markers, and report only counts and fixed messages.
    capture=$(mktemp -d "$artifact/capture.XXXXXX")
    cleanup_status=0
    ( trap cleanup_test EXIT; exit 7 ) > "$capture/cleanup.out" 2> "$capture/cleanup.err" || cleanup_status=$?
    helper_status=0
    printf '%s\n' "$newest" | node deploy/tests/setup-browser.cjs --inject-error \
        > "$capture/helper.out" 2> "$capture/helper.err" || helper_status=$?
    scan() {
        printf '%s\n%s\n' "$older" "$newest" | python3 deploy/tests/scan-codes.py "$@"
    }
    aggregate_status=0
    aggregate=$(scan "$artifact" "$capture" "$run/container.log") || aggregate_status=$?
    cleanup_scan_status=0
    cleanup_scan=$(scan "$capture/cleanup.err") || cleanup_scan_status=$?
    helper_scan_status=0
    helper_scan=$(scan "$capture/helper.err") || helper_scan_status=$?
    printf 'aggregate scan exit %s: %s\n' "$aggregate_status" "$aggregate"
    printf 'cleanup.err scan exit %s: %s\n' "$cleanup_scan_status" "$cleanup_scan"
    printf 'helper.err scan exit %s: %s\n' "$helper_scan_status" "$helper_scan"
    failed=0
    expect() {
        if "${@:2}"; then printf 'redaction control: %s\n' "$1"; else printf 'redaction control failed: %s\n' "$1" >&2; failed=1; fi
    }
    expect 'cleanup path exited 7' test "$cleanup_status" = 7
    expect 'injected helper error exited 3' test "$helper_status" = 3
    expect 'cleanup path dumped the hub log' grep -Fq 'Application startup complete' "$capture/cleanup.err"
    expect 'cleanup dump shows Setup code: [redacted]' grep -Fq 'Setup code: [redacted]' "$capture/cleanup.err"
    expect 'helper error shows injected setup failure [redacted]' \
        grep -Fq 'injected setup failure [redacted]' "$capture/helper.err"
    expect 'aggregate scan clean' test "$aggregate_status" = 0
    expect 'cleanup.err scan clean' test "$cleanup_scan_status" = 0
    expect 'helper.err scan clean' test "$helper_scan_status" = 0
    # Bash 3.2 does not apply set -e to a false (( )) or [[ ]], so each check exits explicitly.
    (( failed == 0 )) || exit 1
    result='1 case passed: web setup under enforcing browser policy, code rotation, retry, closure, and redacted failure paths'
elif [[ "$case_name" == browser-http ]]; then
    revision=$(git rev-parse HEAD)
    # The source is a disposable CLI-seeded dual fixture. The generic destination stays empty.
    "${compose[@]}" run --rm --no-deps -T --pull never hub sh -eu -c '
        dir=$(mktemp -d)
        python -m hub.cli --database "$dir/source.db" --fixture dual init
        python -m hub.cli --database "$dir/source.db" --fixture dual seed --operator browser-fixture
        python -m hub.cli --database "$dir/source.db" --fixture dual export --for-web --operator browser-fixture --file "$dir/export.json"
        cat "$dir/export.json"
    ' > "$artifact/export.json"
    start_hub
    mkdir "$artifact/setup"
    run_browser_test deploy/tests/container-browser-http.cjs \
        setup "$PORTSNPLUGS_ORIGIN" "$artifact/setup" "$revision"
    browser_editor --site "$generic_site"
    mkdir "$artifact/generic"
    generic_status=0
    PORTSNPLUGS_TEST_PASSWORD="$password" run_browser_test deploy/tests/container-browser-http.cjs \
        generic "$PORTSNPLUGS_ORIGIN" "$artifact/generic" "$revision" "$username" "$artifact/export.json" || generic_status=$?
    "${compose[@]}" down --volumes --remove-orphans

    compose+=(-f deploy/tests/compose.fixture-test.yaml)
    run_cli init
    run_cli seed --operator browser-fixture
    start_hub
    browser_editor --fixture dual
    mkdir "$artifact/populated"
    populated_status=0
    PORTSNPLUGS_TEST_PASSWORD="$password" run_browser_test deploy/tests/container-browser-http.cjs \
        populated "$PORTSNPLUGS_ORIGIN" "$artifact/populated" "$revision" "$username" || populated_status=$?
    (( generic_status == 0 && populated_status == 0 )) || exit 1
    result='1 case passed: packaged browser policy, setup, sign-in, signed-in routes, source offer, and dialogs'
elif [[ "$case_name" == browser-upgrade ]]; then
    revision=$(git rev-parse HEAD)
    build="$artifact/web-b"
    (
        umask 022
        mkdir "$build"
        cp web/index.html web/package.json web/package-lock.json web/tsconfig.json web/vite.config.ts "$build/"
        cp -R web/src "$build/src"
        ln -s "$(pwd)/web/node_modules" "$build/node_modules"
        python3 - "$build/src/main.tsx" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
source = path.read_text()
anchor = "      <AccountControls />"
assert source.count(anchor) == 1, "Expected one application marker insertion point"
path.write_text(source.replace(anchor, anchor + "\n      <p>Browser upgrade B</p>"))
PY
        diff_status=0
        diff -u web/src/main.tsx "$build/src/main.tsx" > "$artifact/marker.diff" || diff_status=$?
        if (( diff_status != 0 && diff_status != 1 )); then exit "$diff_status"; fi
        APP_VERSION=v88.12.5 SOURCE_URL=https://source.example.test/portsnplugs/upgrade-b \
            npm --prefix "$build" run build
    )
    start_hub
    browser_editor --site "$generic_site"
    "${compose[@]}" exec -T hub cat /data/tls/cert.pem > "$artifact/certificate.pem"
    export PORTSNPLUGS_UPGRADE_DIST="$build/dist"
    PORTSNPLUGS_TEST_PASSWORD="$password" run_browser_test deploy/tests/container-browser-upgrade.cjs \
        "$PORTSNPLUGS_ORIGIN" "$artifact" "$username" "$PORTSNPLUGS_UPGRADE_DIST" "$revision" "${compose[@]}"
    result='1 case passed: warm Chromium revalidated the shell and displayed the replacement version and source offer'
elif [[ "$case_name" == readiness ]]; then
    launcher=(python -m hub.serve ready)
    docker image inspect --format '{{json .Config.Healthcheck}}' "$image" | python3 -c '
import json
import sys

health = json.load(sys.stdin)
expected = {
    "Test": ["CMD", *sys.argv[1:]],
    "Interval": 5_000_000_000,
    "Timeout": 3_000_000_000,
    "StartPeriod": 20_000_000_000,
    "Retries": 5,
}
assert {key: health.get(key) for key in expected} == expected, health
print("staged health check: expected launcher, interval, timeout, start period and retries")
' "${launcher[@]}"
    start_hub
    hub_instance() {
        local id
        id=$("${compose[@]}" ps --quiet hub)
        docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' "$id"
    }
    instance=$(hub_instance)
    [[ "$(docker inspect --format '{{.State.Health.Status}}' "${instance%% *}")" == healthy ]] ||
        { echo 'readiness: expected a healthy fresh container' >&2; exit 1; }
    authority=${PORTSNPLUGS_ORIGIN#https://}

    expect_readiness() {
        local phase=$1 status=$2 state=$3 expected_exit=$4 actual rc=0
        local launcher_log="$artifact/launcher-$phase.log"
        actual=$("${probe[@]}" response "$PORTSNPLUGS_PORT" GET /readyz "Host=$authority")
        [[ "$actual" == "$status {\"status\":\"$state\"}" ]] ||
            { printf 'readiness: expected HTTP %s (%s), got %s\n' "$status" "$state" "$actual" >&2; return 1; }
        "${compose[@]}" exec -T hub "${launcher[@]}" > "$launcher_log" 2>&1 || rc=$?
        [[ "$rc" == "$expected_exit" ]] ||
            { printf 'readiness: expected launcher exit %s for HTTP %s, got %s\n' "$expected_exit" "$status" "$rc" >&2; return 1; }
        if [[ "$status" == 503 ]]; then
            [[ "$(cat "$launcher_log")" == 'Readiness failed with HTTP 503' ]] ||
                { echo 'readiness: the launcher failed before observing HTTP 503' >&2; return 1; }
        fi
        [[ "$(hub_instance)" == "$instance" ]] || { echo 'readiness: the hub restarted' >&2; return 1; }
        printf 'readiness: HTTP %s (%s), launcher exit %s, same container start\n' "$status" "$state" "$rc"
    }

    change_schema() {
        "${compose[@]}" exec -T hub python - "$1" <<'PY'
import sys
from contextlib import closing
from pathlib import Path

from hub.db import MIGRATIONS, connect

database = Path("/data/inventory.db")
current = len(MIGRATIONS)
before, after = (current, 0) if sys.argv[1] == "invalidate" else (0, current)
with closing(connect(database)) as conn:
    assert conn.execute("PRAGMA user_version").fetchone()[0] == before
    conn.execute(f"PRAGMA user_version = {after}")
with closing(connect(database, read_only=True)) as conn:
    assert conn.execute("PRAGMA user_version").fetchone()[0] == after
PY
    }

    expect_readiness boot 200 ready 0
    change_schema invalidate
    expect_readiness invalidated 503 unavailable 1
    change_schema repair
    expect_readiness repaired 200 ready 0
    result='1 case passed: staged HTTPS readiness and launcher fail on volume invalidation and recover without restart'
elif [[ "$case_name" == sign-in-limit ]]; then
    # Two clients keep their addresses on the hub's network while they run. Only the proxy's is trusted.
    cat > "$artifact/limit.yaml" <<'YAML'
services:
  hub:
    environment:
      PORTSNPLUGS_ADDRESS_LIMIT: "1"
      PORTSNPLUGS_TRUSTED_PROXY: "${PORTSNPLUGS_TRUSTED_PROXY-}"
  proxy: &client
    image: "${PORTSNPLUGS_IMAGE:?Use the staged image}"
    pull_policy: never
    init: true
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    entrypoint: [sleep, infinity]
    healthcheck:
      disable: true
  direct: *client
YAML
    export PORTSNPLUGS_TRUSTED_PROXY=
    compose+=(-f "$artifact/limit.yaml")
    client_address() {
        docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$("${compose[@]}" ps --quiet "$1")"
    }
    "${compose[@]}" up --detach --no-build --pull never proxy direct
    proxy_address=$(client_address proxy)
    direct_address=$(client_address direct)
    [[ -n "$proxy_address" && -n "$direct_address" && "$proxy_address" != "$direct_address" ]] ||
        { echo 'sign-in limit: expected two client addresses' >&2; exit 1; }
    PORTSNPLUGS_TRUSTED_PROXY=$proxy_address
    start_hub
    browser_editor --site "$generic_site"
    other_address=203.0.113.9
    expect_sign_in() {
        local label=$1 expected=$2 client=$3 actual
        shift 3
        actual=$("${compose[@]}" exec -T -e PORTSNPLUGS_TEST_PASSWORD "$client" \
            python - "${PORTSNPLUGS_ORIGIN#https://}" "$username" "$@" < deploy/tests/sign_in_limit.py)
        if [[ "$actual" != "$expected" ]]; then
            printf 'sign-in limit: %s, %ss after the first attempt: expected\n%s\ngot\n%s\n' \
                "$label" "$((SECONDS - first_attempt))" "$expected" "$actual" >&2
            return 1
        fi
        printf 'sign-in limit: %s: %s\n' "$label" "$(tr '\n' ';' <<< "$actual")"
    }
    wrong='401 Invalid username or password'
    limited='429 Sign-in temporarily unavailable'
    first_attempt=$SECONDS
    export PORTSNPLUGS_TEST_PASSWORD=wrong
    expect_sign_in 'direct client, five attempts' "$(printf '%s\n' "$wrong" "$wrong" "$wrong" "$wrong" "$limited")" direct 5
    expect_sign_in 'proxy forwarding the direct client' "$limited" proxy 1 "$direct_address"
    expect_sign_in 'direct client sending the header' '400 Forwarding headers are refused' direct 1 "$other_address"
    PORTSNPLUGS_TEST_PASSWORD=$password
    expect_sign_in 'proxy forwarding another client' '200 Signed in' proxy 1 "$other_address"
    result='1 case passed: four checks per address, separate clients behind the trusted proxy, untrusted forwarding header refused'
else
    # A11: a restrictive source mode for the generic site still yields a readable 0644 file.
    revision=$(git rev-parse HEAD)
    context="$artifact/context"
    mkdir -m 0700 "$context"
    (
        archive="$artifact/source.tar"
        cleanup_archive() {
            local status=$?
            if ! rm -f -- "$archive"; then
                echo 'container mode: archive cleanup failed' >&2
                if (( status == 0 )); then status=1; fi
            fi
            exit "$status"
        }
        trap cleanup_archive EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        trap 'exit 124' ALRM
        git -c tar.umask=022 archive "$revision" > "$archive" || {
            status=$?
            printf 'container mode: archive creation failed (exit %s)\n' "$status" >&2
            exit "$status"
        }
        tar -x -p -C "$context" -f "$archive" || {
            status=$?
            printf 'container mode: archive extraction failed (exit %s)\n' "$status" >&2
            exit "$status"
        }
    )
    chmod 0600 "$context/fixtures/generic/site.json"
    python3 - "$context" <<'PY'
import stat
import sys
from pathlib import Path

root = Path(sys.argv[1])
for name, expected in (("hub/live.py", 0o644), ("fixtures/generic/site.json", 0o600)):
    mode = stat.S_IMODE((root / name).stat().st_mode)
    if mode != expected:
        raise SystemExit(f"restrictive-source control: {name} has mode {mode:04o}, expected {expected:04o}")
PY
    tag="portsnplugs-mode:$project"
    cleanup_mode() {
        local status=$? remaining
        if docker image inspect "$tag" >/dev/null 2>&1; then docker image rm "$tag" >/dev/null || status=1; fi
        remaining=$(docker image ls --quiet --filter "reference=$tag") || status=1
        [[ -z "$remaining" ]] || status=1
        if (( status != 0 )); then result=; fi
        cleanup_test
    }
    trap cleanup_mode EXIT
    docker build --quiet --platform linux/arm64 --build-arg "VCS_REF=$revision" --build-arg APP_VERSION=v77.2.9 \
        --build-arg SOURCE_URL=https://source.example.test/portsnplugs/build-42 \
        --file "$context/deploy/Dockerfile" --tag "$tag" "$context"
    deploy/tests/image-labels.sh "$tag" "$revision"
    docker run --rm --network none --pull never --label "portsnplugs.test=$project" --user 10001:10001 \
        --entrypoint python "$tag" -c '
import json
import re
import stat
from pathlib import Path

from hub.live import load_site

path = Path("/app/fixtures/generic/site.json")
try:
    site = load_site(path)
except PermissionError:
    raise SystemExit("restrictive-source control: generic site unreadable by 10001") from None
mode = stat.S_IMODE(path.stat().st_mode)
if mode != 0o644:
    raise SystemExit(f"restrictive-source control: mode {mode:o}")
assert (site.site_id, site.name) == ("site", "Site"), site
print("generic site readable: site Site")

dist = Path("/app/web/dist")
entry = json.loads((dist / ".vite/manifest.json").read_text())["index.html"]["file"]
assert re.fullmatch(r"assets/[\w-]+-[\w-]{8}\.js", entry), entry
bundle = (dist / entry).read_text()
assert "Version v77.2.9" in bundle, "Hashed web entry did not embed the synthetic stable version"
assert "https://source.example.test/portsnplugs/build-42" in bundle, "Hashed web entry did not embed the explicit source URL"
print("hashed Vite entry embeds the synthetic release version and source offer")
'
    result='1 case passed: generic site readable by 10001 at 0644 and the hashed web entry embeds the stable tag and source offer'
fi
