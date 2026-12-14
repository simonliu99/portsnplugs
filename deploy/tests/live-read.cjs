const assert = require("node:assert/strict");
const { mkdirSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { login, open, request, withBrowser } = require("./browser-session.cjs");

const [origin, artifact, phase, username] = process.argv.slice(2);
const password = process.env.PORTSNPLUGS_TEST_PASSWORD;
delete process.env.PORTSNPLUGS_TEST_PASSWORD;

async function getJson(page, path) {
    const response = await request(page, path);
    assert.equal(response.status, 200, path);
    assert.ok(response.body && typeof response.body === "object", path + " did not return JSON");
    return response.body;
}

async function checkRead(browser) {
    const page = await open(browser, origin);
    assert.equal((await request(page, "/api/v1/networking")).status, 401);
    await login(page, origin, { username, password }, "editor");

    const { switches } = await getJson(page, "/api/v1/networking");
    const device = switches.find(({ asset }) => asset.id === "sw-1");
    assert.ok(device, "Missing seeded switch sw-1");
    const port = device.ports.find(({ id }) => id === "p3");
    assert.ok(port, "Missing seeded switch port p3");
    assert.equal(port.link?.id, "cable-net-1");

    const { sources } = await getJson(page, "/api/v1/sources");
    if (phase === "before") {
        assert.deepEqual(sources, []);
        assert.equal(device.observation, null);
        return;
    }

    const c1 = JSON.parse(readFileSync(join(artifact, "input", "c1.json"), "utf8"));
    const observation = device.observation;
    assert.ok(observation, "Missing imported switch observation after restart");
    assert.equal(observation.mode, "captured_snapshot");
    assert.equal(observation.capability, "snapshot");
    assert.equal(observation.identity, "attested");
    assert.equal(observation.quality, "fresh");
    assert.equal(typeof observation.sample_at, "string");
    assert.equal(Date.parse(observation.sample_at), Date.parse(c1.captured_at));
    assert.equal(observation.provenance, c1.provenance);
    assert.deepEqual(port.speed, { value: 1000, unit: "Mbps", reason: null });
    assert.deepEqual(port.vlans.value, [20]);
    assert.deepEqual(port.macs.value, ["02:00:00:00:00:01"]);
    assert.deepEqual(sources.map(({ id }) => id), ["source-sw-1"]);

    const audit = await getJson(page, "/api/v1/audit?limit=100");
    assert.equal(audit.next_cursor, null);
    const readerEvents = audit.events.filter(({ action }) => action.startsWith("readers."))
        .sort((a, b) => a.id - b.id);
    assert.deepEqual(readerEvents.map(({ action, after }) => [action, after.outcome, after.code]), [
        ["readers.import", "refused", "not_commissioned"],
        ["readers.commission", "accepted", null],
        ["readers.import", "accepted", null],
        ["readers.import", "refused", "identity_mismatch"],
        ["readers.import", "refused", "source_mismatch"],
        ["readers.import", "refused", "not_newer"],
    ]);
    for (const { actor } of readerEvents) {
        assert.equal(actor.kind, "host");
        assert.equal(actor.label, "live-operator");
    }
}

async function main() {
    assert.ok(phase === "before" || phase === "after", "Expected a before or after read");
    assert.ok(username && password, "Missing the CLI-provisioned editor credentials");
    const endpoint = new URL(origin);
    assert.equal(endpoint.hostname, "portsnplugs.localhost");
    assert.equal(endpoint.protocol, "https:");
    assert.equal(endpoint.origin, origin);
    const browserArtifact = join(artifact, "read-" + phase);
    mkdirSync(browserArtifact, { mode: 0o700 });
    await withBrowser(browserArtifact, checkRead);
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
