const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { login, open, request, withBrowser } = require("./browser-session.cjs");

const [origin, artifact, username] = process.argv.slice(2);
const [password, machine] = readFileSync(0, "utf8").trim().split("\n");
const api = "/api/v1/test-operator-controls";

async function check(browser) {
    const page = await open(browser, origin);
    const csrf = await login(page, origin, { username, password }, "editor");
    const power = await page.goto(origin + "/power");
    assert.equal(power.status(), 200);
    await page.getByRole("heading", { name: "Power", exact: true }).waitFor();
    assert.equal(await page.getByRole("button", { name: /preview synthetic action|confirm synthetic action/i }).count(), 0);
    const authority = { Authorization: "Bearer " + machine };
    assert.equal((await request(page, "/api/v1/power")).status, 200);
    const reader = await open(browser, origin);
    assert.equal((await request(reader, "/api/machine/v1/sources", { headers: authority })).status, 200);
    for (const path of ["/view/outlet", "/status/" + "0".repeat(32)]) {
        assert.equal((await request(page, api + path)).status, 404);
        assert.equal((await request(reader, api + path, { headers: authority })).status, 404);
    }
    for (const path of ["/preview", "/confirm", "/reconcile"]) {
        const denied = await request(page, api + path, { method: "POST", headers: { "X-CSRF-Token": csrf } });
        assert.equal(denied.status, 404);
    }
    await reader.close();
    await page.close();
}

withBrowser(artifact, check).catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
