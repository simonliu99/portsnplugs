const assert = require("node:assert/strict");
const { newPage, request, withBrowser } = require("./browser-session.cjs");

const [origin, artifact, username] = process.argv.slice(2);
const password = process.env.PORTSNPLUGS_TEST_PASSWORD;
delete process.env.PORTSNPLUGS_TEST_PASSWORD;

// The page header's site meta, such as "Site · Revision 0".
async function siteMeta(page) {
    const meta = page.getByText(/^.+ · Revision [0-9]+$/).first();
    await meta.waitFor();
    return meta.textContent();
}

async function check(browser) {
    const page = await newPage(browser);
    page.setDefaultTimeout(10_000);
    page.setDefaultNavigationTimeout(10_000);
    const ready = await page.goto(`${origin}/readyz`);
    assert.equal(ready.status(), 200);
    assert.equal(await page.evaluate(() => window.isSecureContext), true);

    await page.goto(`${origin}/networking`);
    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByText("No switches", { exact: true }).waitFor();
    assert.equal(await siteMeta(page), "Site · Revision 0");

    const host = new URL(origin).hostname;
    const cookies = await page.context().cookies(origin);
    assert.ok(cookies.some((cookie) => cookie.name === "__Host-pp-session" && cookie.path === "/"
        && cookie.domain === host && cookie.secure && cookie.httpOnly && cookie.sameSite === "Strict"),
    "Chromium has no protected session cookie");

    const networking = await request(page, "/api/v1/networking");
    assert.equal(networking.status, 200);
    assert.deepEqual(networking.body.switches, []);
    assert.equal(networking.body.site.id, "site");
    assert.equal(networking.body.site.name, "Site");
    assert.equal(networking.body.site.revision, 0);

    const session = await request(page, "/auth/session");
    assert.equal(session.status, 200);
    assert.equal(session.body.role, "editor");
    const inventory = await request(page, "/api/v1/inventory");
    assert.equal(inventory.status, 200);
    assert.equal(inventory.etag, '"inventory-0"');
    const created = await request(page, "/api/v1/inventory/assets", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": session.body.csrf_token,
            "If-Match": inventory.etag,
        },
        body: { kind: "ups", name: "Rack UPS" },
    });
    assert.equal(created.status, 201);

    await page.goto(`${origin}/power`);
    await page.getByRole("heading", { name: "Rack UPS", level: 2, exact: true }).waitFor();
    assert.equal(await siteMeta(page), "Site · Revision 1");

    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
    assert.equal((await request(page, "/auth/session")).status, 401);
    console.log("Generic site sign-in, empty Networking, editor UPS create on Power, and sign-out verified");
}

withBrowser(artifact, check).catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
