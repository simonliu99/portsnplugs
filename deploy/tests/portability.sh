#!/bin/bash
set -euo pipefail
umask 077

image=$1
run=$2
base_project=$3
case_name=${4:-}
expected_image=$(docker image inspect --format '{{.Id}}' "$image")
[[ "$expected_image" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
[[ "$expected_image" == "${PORTSNPLUGS_PORTABILITY_IMAGE_ID:-$expected_image}" ]] || exit 1
printf 'Portability staged image %s\n' "$expected_image"

if [[ -z "$case_name" ]]; then
    for case_name in demo-dual staff-dual demo-minimal staff-minimal demo-training staff-training site-mismatch transport; do
        PORTSNPLUGS_PORTABILITY_IMAGE_ID="$expected_image" "$0" "$image" "$run" "$base_project" "$case_name"
    done
    echo '8 cases passed: six viewer profile/site boots, cross-site volume rejection, offline fixture transport'
    exit
fi

case "$case_name" in
    demo-dual|staff-dual|demo-minimal|staff-minimal|demo-training|staff-training)
        profile=${case_name%%-*}
        fixture=${case_name#*-}
        ;;
    site-mismatch) profile=demo; fixture=minimal ;;
    transport) profile=demo; fixture=dual ;;
    *) printf 'Unknown portability case %s\n' "$case_name" >&2; exit 2 ;;
esac

source deploy/tests/support.sh
configure_test "$profile" "$image" "$run/portability-$case_name" "$base_project-portability-$case_name"
export PORTSNPLUGS_FIXTURE="$fixture"
fixture_cli=(python -m hub.cli --database /data/inventory.db --fixture "$fixture")

assert_image() {
    local actual
    actual=$(docker inspect --format '{{.Image}}' "$1")
    [[ "$actual" == "$expected_image" ]] || exit 1
    printf 'Container staged image %s\n' "$actual"
}

if [[ "$case_name" == transport ]]; then
    docker run --init --rm -i --network none --pull never --label "portsnplugs.test=$project" \
        "$expected_image" python - <<'PY'
import asyncio
import socket
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from hub.demo import fixture_import, fixture_initialize, fixture_open
from hub.readers.refresh import Refresh

attempts = []


def reject_network(event, args):
    internet_socket = event == "socket.__new__" and args[1] in (socket.AF_INET, socket.AF_INET6)
    if internet_socket or event in {
        "socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
        "socket.getnameinfo", "socket.sendto", "socket.sendmsg",
    }:
        attempts.append(event)
        raise OSError("Fixture network guard")


async def check(database):
    volume = fixture_open(database, "dual")
    # Exercise the actual scheduler dispatch and default packaged transport.
    refresh = Refresh(database, volume, clock=lambda: datetime(2026, 12, 6, tzinfo=UTC))
    refresh.tick()
    await refresh.drain()
    assert not attempts, f"Packaged fixture transport attempted network access: {attempts}"
    with closing(sqlite3.connect(database)) as db:
        rows = db.execute("SELECT source_id, sample_json, failure FROM observations").fetchall()
    assert {row[0] for row in rows} == {source.id for source in volume.settings.sources}
    assert len(rows) >= 5 and all(sample and failure is None for _, sample, failure in rows), rows
    print(f"Accepted {len(rows)} packaged observations with no network access")


with TemporaryDirectory() as directory:
    database = Path(directory) / "inventory.db"
    fixture_initialize(database, "dual")
    fixture_import(database, "dual", "fixture-operator")
    sys.addaudithook(reject_network)
    try:
        socket.socket(socket.AF_INET).close()
    except OSError:
        assert attempts == ["socket.__new__"], attempts
    else:
        raise AssertionError("Fixture network guard did not intercept the control")
    attempts.clear()
    asyncio.run(check(database))
PY
    result='1 case passed: fixture scheduler dispatch succeeds with socket and DNS audit guard'
    exit
fi

# The Compose profile must have no runtime build or registry pull path.
"${compose[@]}" config --format json | python3 -c '
import json
import sys

for name, service in json.load(sys.stdin)["services"].items():
    assert service["pull_policy"] == "never" and "build" not in service, name
'

# Each case begins with a new project and empty inventory volume.
existing_volumes=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")
[[ -z "$existing_volumes" ]] || exit 1
if [[ "$profile" == staff ]]; then prepare_staff_socket; fi
run_cli init
run_cli seed --operator fixture-operator
if [[ "$case_name" != site-mismatch ]]; then
    username="viewer-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
    password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
    printf '%s\n' "$password" | run_cli accounts create "$username" --role viewer --operator fixture-operator
fi
if [[ "$case_name" == *-minimal || "$case_name" == *-dual ]]; then
    single_psu=host-1
    if [[ "$case_name" == *-dual ]]; then single_psu=inventory-only; fi
    "${compose[@]}" run --rm --no-deps --pull never -T hub python - "$single_psu" <<'PY'
import sqlite3
import sys
from contextlib import closing

with closing(sqlite3.connect("file:/data/inventory.db?mode=ro", uri=True)) as db:
    assert db.execute("SELECT id FROM components WHERE asset_id = ? AND kind = 'psu'", sys.argv[1:]).fetchall() == [("ps1",)]
PY
fi

start_service hub
hub=$("${compose[@]}" ps --quiet hub)
assert_image "$hub"
ingress=hub
if [[ "$profile" == staff ]]; then
    [[ "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$hub")" == none ]] || exit 1
    start_service browser-bridge
    assert_image "$("${compose[@]}" ps --quiet browser-bridge)"
    ingress=browser-bridge
fi
assert_loopback "$ingress"

if [[ "$case_name" == site-mismatch ]]; then
    volume=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$hub")
    [[ -n "$volume" ]] || exit 1
    "${compose[@]}" stop hub

    fingerprint() {
        docker run --init --rm --network none --pull never --label "portsnplugs.test=$project" \
            --mount "type=volume,source=$volume,target=/data,readonly" "$expected_image" \
            python -c 'from hashlib import file_digest
with open("/data/inventory.db", "rb") as db:
    print(file_digest(db, "sha256").hexdigest())'
    }

    before=$(fingerprint)
    subject=$(docker create --init --network none --pull never --label "portsnplugs.test=$project" \
        --mount "type=volume,source=$volume,target=/data" \
        --env "PORTSNPLUGS_ORIGIN=$PORTSNPLUGS_ORIGIN" \
        --env PORTSNPLUGS_FIXTURE=training --env PORTSNPLUGS_SETTINGS=/app/fixtures/settings/training.json \
        --health-cmd 'python -m deploy.runtime ready tcp' --health-interval 1s --health-timeout 2s \
        --health-retries 3 "$expected_image")
    assert_image "$subject"
    created=$(docker inspect --format '{{.Created}}' "$subject")
    docker start "$subject" >/dev/null
    outcome=$(python3 deploy/tests/container-outcome.py "$subject" "$created")
    docker logs "$subject" > "$artifact/site-mismatch.log" 2>&1
    if [[ "$outcome" != 1 && "$outcome" != 3 ]] || ! grep -Fq 'Database site or profile does not match settings' "$artifact/site-mismatch.log"; then
        printf 'Expected cross-site volume refusal, got %s\n' "$outcome" >&2
        cat "$artifact/site-mismatch.log" >&2
        exit 1
    fi
    [[ "$(fingerprint)" == "$before" ]] || exit 1
    result='1 case passed: matching volume boots and different packaged site refuses it without changing the database'
    exit
fi

runner=(node - "$PORTSNPLUGS_ORIGIN" "$fixture" "$artifact" "$username")
if [[ "$(uname -s)" == Darwin ]]; then runner=(caffeinate -d -i "${runner[@]}"); fi
PORTSNPLUGS_TEST_PASSWORD="$password" "${runner[@]}" <<'JS'
const assert = require("node:assert/strict");
const { mkdirSync } = require("node:fs");
const { join } = require("node:path");
const { chromium } = require("./web/node_modules/playwright");

const [origin, fixture, artifact, username] = process.argv.slice(2);
const password = process.env.PORTSNPLUGS_TEST_PASSWORD;
delete process.env.PORTSNPLUGS_TEST_PASSWORD;
const sites = {
    dual: ["demo-dual", "Dual Feed Demo", "Demo switch", "Demo PDU A", "compute", "Dual-fed node", "source-switch"],
    minimal: ["demo", "Workshop Demo", "Workshop switch", "Workshop PDU", "host-1", "Bench workstation", "No bound sources"],
    training: ["training-inventory", "Training Inventory", "Training switch A", "Training PDU A", "training-workstation", "Training workstation", "No bound sources"],
};

async function json(page, path) {
    const response = await page.request.get(origin + path, { timeout: 5_000 });
    assert.equal(response.status(), 200, path);
    return response.json();
}

async function check(browser) {
    const [id, name, switchName, pduName, nodeId, nodeName, sourceLabel] = sites[fixture];
    const page = await browser.newPage();
    page.setDefaultTimeout(8_000);
    page.setDefaultNavigationTimeout(8_000);
    assert.deepEqual(await json(page, "/readyz"), { status: "ready" });

    await page.goto(origin + "/networking");
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByText(switchName, { exact: true }).waitFor();
    assert.equal((await json(page, "/auth/session")).role, "viewer");

    const networking = await json(page, "/api/v1/networking");
    const power = await json(page, "/api/v1/power");
    const nodes = await json(page, "/api/v1/nodes");
    const { node, site } = await json(page, "/api/v1/nodes/" + nodeId);
    const sources = await json(page, "/api/v1/sources");
    for (const observed of [networking.site, power.site, nodes.site, site, sources.site]) {
        assert.equal(observed.id, id);
        assert.equal(observed.name, name);
    }
    assert.ok(nodes.nodes.some((asset) => asset.id === nodeId && asset.name === nodeName));

    const ports = networking.switches.flatMap((device) => device.ports);
    const outlets = power.pdus.flatMap((device) => device.banks.flatMap((bank) => bank.outlets));
    const wiring = [...new Set([...ports, ...outlets].flatMap(({ link }) => link ? [link.id] : []))].sort();
    if (fixture === "dual") {
        assert.deepEqual(wiring, ["network-compute", "power-compute-a", "power-compute-b"]);
        assert.ok(outlets.some(({ id, link }) => id === "o2" && link === null));
        assert.equal(sources.sources.length, 5);
        assert.ok(sources.sources.every((source) => source.capability === "fixture"));
    } else if (fixture === "minimal") {
        assert.deepEqual(wiring, ["cable-net-1", "cable-power-1"]);
        assert.equal(networking.switches.length, 1);
        assert.equal(power.pdus.length, 1);
        assert.deepEqual(power.ups, []);
        assert.deepEqual(sources.sources, []);
        assert.equal(node.grafana_url, null);
        assert.equal(node.cpu.reason, "No metrics binding");
        const feeds = outlets.filter(({ link }) => link?.b.asset.id === nodeId);
        assert.deepEqual(feeds.map(({ link }) => link.b.component_id), ["ps1"]);
        assert.equal(outlets.find(({ id }) => id === "o2").link, null);
    } else if (fixture === "training") {
        assert.deepEqual(wiring, []);
        assert.equal(networking.switches.length, 3);
        assert.equal(power.pdus.length, 3);
        assert.equal(power.ups.length, 1);
        assert.equal(nodes.nodes.length, 5);
        assert.deepEqual(sources.sources, []);
        for (const asset of nodes.nodes) {
            const detail = await json(page, "/api/v1/nodes/" + asset.id);
            assert.deepEqual(detail.node.switches, []);
            assert.deepEqual(detail.node.pdus, []);
        }
    } else {
        throw new Error("Unknown fixture " + fixture);
    }

    for (const [path, label] of [["/power", pduName], ["/nodes/" + nodeId, nodeName], ["/sources", sourceLabel]]) {
        await page.goto(origin + path);
        await page.getByText(label, { exact: true }).first().waitFor();
    }
    console.log("Viewer API and rendered pages verified for", id, name, "wiring", JSON.stringify(wiring));
}

async function main() {
    const browserHome = join(artifact, "browser-home");
    mkdirSync(browserHome, { mode: 0o700 });
    const browser = await chromium.launch({
        timeout: 20_000,
        env: { ...process.env, HOME: browserHome, TMPDIR: browserHome },
    });
    try {
        await check(browser);
    } finally {
        await browser.close();
    }
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
JS
result="1 case passed: $profile $fixture fresh volume, staged image, viewer API and pages"
