const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const { assertBuildInfo, localBuild } = require("./browser-build-info.cjs");
const { login, open, request, withBrowser } = require("./browser-session.cjs");

const [origin, artifact, revision, docker, ...composeArgs] = process.argv.slice(2);
const build = localBuild(revision);

function compose(args, input) {
    const result = spawnSync(docker, [...composeArgs, ...args], {
        encoding: "utf8",
        input,
        timeout: 45_000,
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, `Compose ${args[0]} failed: ${result.stderr}`);
}

function accounts(args, input) {
    compose([
        "exec", "-T", "hub", "python", "-m", "hub.cli",
        "--database", "/data/inventory.db", "--fixture", "dual", "accounts",
        ...args, "--operator", "fixture-operator",
    ], input);
}

async function seededNodes(page) {
    const nodes = await request(page, "/api/v1/nodes");
    assert.equal(nodes.status, 200);
    assert.deepEqual(nodes.body.nodes.map((node) => node.id).sort(), ["compute", "inventory-only"]);
    const detail = await request(page, "/api/v1/nodes/compute");
    assert.equal(detail.status, 200);
    const seededPort = detail.body.node.switches.flatMap((device) => device.ports)
        .find((port) => port.id === "p3");
    assert.equal(seededPort.link.id, "network-compute");
    assert.equal(seededPort.link.source_revision, "dual-001");
}

async function addUps(page, csrf, name, etag) {
    return request(page, "/api/v1/inventory/assets", {
        method: "POST",
        headers: { "Content-Type": "application/json", "If-Match": etag, "X-CSRF-Token": csrf },
        body: { kind: "ups", name },
    });
}

async function checkProfile(browser) {
    const profile = new URL(origin);
    assert.equal(profile.hostname, "portsnplugs.localhost");
    const viewer = { username: `viewer${randomBytes(6).toString("hex")}`, password: randomBytes(24).toString("hex") };
    const editor = { username: `editor${randomBytes(6).toString("hex")}`, password: randomBytes(24).toString("hex") };
    const name = `Packaged test UPS ${randomBytes(6).toString("hex")}`;
    accounts(["create", viewer.username, "--role", "viewer"], `${viewer.password}\n`);
    accounts(["create", editor.username, "--role", "editor"], `${editor.password}\n`);

    const viewerPage = await open(browser, origin);
    assert.equal((await request(viewerPage, "/api/v1/nodes")).status, 401);
    const viewerCsrf = await login(viewerPage, origin, viewer, "viewer");
    await seededNodes(viewerPage);
    await viewerPage.setViewportSize({ width: 390, height: 844 });
    await viewerPage.goto(`${origin}/nodes/compute`);
    await viewerPage.getByRole("heading", { name: "Dual-fed node", level: 1 }).waitFor();
    const tabs = viewerPage.getByRole("navigation", { name: "Inventory" });
    assert.equal(await tabs.getByRole("link").count(), 4);
    assert.equal(await viewerPage.getByRole("button", { name: "More", exact: true }).count(), 0);
    console.log("390-pixel viewer opened the node detail with four tabs and no More button");
    await assertBuildInfo(viewerPage, build, "Narrow viewer", true);

    const editorPage = await open(browser, origin);
    const editorCsrf = await login(editorPage, origin, editor, "editor");
    await editorPage.goto(`${origin}/settings`);
    await editorPage.getByRole("heading", { name: "Settings", level: 1 }).waitFor();
    await assertBuildInfo(editorPage, build, "Fixture editor", true);
    // Use the same inventory ETag and write payload for the viewer and editor.
    const inventory = await request(editorPage, "/api/v1/inventory");
    assert.equal(inventory.status, 200);
    assert.match(inventory.etag, /^"[^"]+"$/);
    const refused = await addUps(viewerPage, viewerCsrf, name, inventory.etag);
    assert.equal(refused.status, 403, "Current viewer write should be refused");
    const created = await addUps(editorPage, editorCsrf, name, inventory.etag);
    assert.ok([200, 201].includes(created.status), `Editor UPS creation returned ${created.status}`);

    accounts(["disable", viewer.username]);
    assert.equal((await request(viewerPage, "/api/v1/nodes")).status, 401);
    await viewerPage.context().close();
    await editorPage.context().close();

    compose(["restart", "--timeout", "10", "hub"]);
    compose(["up", "--detach", "--wait", "--wait-timeout", "30", "--no-build", "--pull", "never", "hub"]);
    const afterRestart = await open(browser, origin);
    await login(afterRestart, origin, editor, "editor");
    await seededNodes(afterRestart);
    const power = await request(afterRestart, "/api/v1/power");
    assert.equal(power.status, 200);
    const [ups, ...duplicates] = power.body.ups.filter((device) => device.asset.name === name);
    assert.ok(ups && duplicates.length === 0, "Editor UPS was not persisted exactly once");

    compose(["exec", "-T", "hub", "python", "-", ups.asset.id, name, editor.username], `
import sqlite3
import sys

asset_id, name, actor = sys.argv[1:]
with sqlite3.connect("file:/data/inventory.db?mode=ro", uri=True) as db:
    rows = db.execute("""
        SELECT a.id, e.actor_label, e.subject_id
        FROM assets a JOIN audit_events e ON a.id = e.subject_id
        WHERE a.kind = 'ups' AND a.name = ? AND e.action = 'asset.create'
    """, (name,)).fetchall()
    assert rows == [(asset_id, actor, asset_id)], "Expected exactly one persisted editor audit event"
    assert db.execute("SELECT COUNT(*) FROM assets WHERE kind = 'ups' AND name = ?", (name,)).fetchone() == (1,)
`);
}

withBrowser(artifact, checkProfile).catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
