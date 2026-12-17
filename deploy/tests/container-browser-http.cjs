const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { assertBuildInfo, localBuild } = require("./browser-build-info.cjs");
const { assertSecurity, observePolicy, shellAssets } = require("./browser-policy.cjs");
const { login, newPage, open, withBrowser } = require("./browser-session.cjs");

const [profile, origin, artifact, revision, username, exportFile] = process.argv.slice(2);
const build = localBuild(revision);
const password = process.env.PORTSNPLUGS_TEST_PASSWORD;
delete process.env.PORTSNPLUGS_TEST_PASSWORD;
const html = { Accept: "text/html" };

async function packagedResponses(page) {
    const shell = await page.request.get(`${origin}/networking`);
    assert.equal(shell.status(), 200);
    assertSecurity(shell.headers());
    assert.equal(shell.headers()["cache-control"], "no-cache");
    assert.equal(shell.headers()["last-modified"], undefined);
    const etag = shell.headers().etag;
    assert.match(etag, /^"[^"]+"$/);
    const same = await page.request.get(`${origin}/networking`, { headers: { "If-None-Match": `"other", W/${etag}` } });
    assert.equal(same.status(), 304);
    assert.equal((await same.body()).length, 0);
    assert.equal(same.headers().etag, etag);
    assert.equal(same.headers()["cache-control"], "no-cache");
    assertSecurity(same.headers());
    const modifiedSince = await page.request.get(`${origin}/networking`, {
        headers: { "If-Modified-Since": "Wed, 01 Jan 2053 00:00:00 GMT" },
    });
    assert.equal(modifiedSince.status(), 200);
    assert.equal(await modifiedSince.text(), await shell.text());

    const { scripts, styles } = shellAssets(await shell.text());
    for (const path of [...scripts, ...styles]) {
        const asset = await page.request.get(`${origin}${path}`);
        assert.equal(asset.status(), 200, path);
        assertSecurity(asset.headers());
        assert.match(asset.headers()["content-type"], path.endsWith(".js")
            ? /^(text|application)\/javascript\b/ : /^text\/css\b/);
        assert.equal(asset.headers()["cache-control"], "public, max-age=31536000, immutable", path);
    }
    console.log(`Packaged shell revalidated ${etag}, JS ${scripts.join(", ")}, CSS ${styles.join(", ")}`);

    const missing = await page.goto(`${origin}/missing-document`);
    assert.equal(missing.status(), 404);
    assertSecurity(await missing.allHeaders());
    assert.match((await missing.allHeaders())["content-type"], /^text\/html\b/);
    assert.equal((await missing.allHeaders())["cache-control"], "no-store");
    assert.equal((await missing.allHeaders()).vary, "Accept");
    await page.getByRole("heading", { name: "Page not found" }).waitFor();
    assert.equal(await page.getByRole("link", { name: "Return to Ports and Plugs" }).getAttribute("href"), "/");
    const unauthenticated = await newPage(page.context().browser());
    try {
        for (const [path, headers, status, detail] of [
            ["/missing-document", {}, 404, "Not Found"],
            ["/auth/missing", html, 404, "Not Found"],
            ["/api/v1/missing", html, 404, "Not Found"],
            ["/assets/missing.js", html, 404, "Not Found"],
            ["/", { ...html, Forwarded: "for=127.0.0.1" }, 400, "Forwarding headers are refused"],
            ["/auth/session", html, 401, "Sign in required"],
        ]) {
            const response = await unauthenticated.request.get(`${origin}${path}`, { headers });
            assert.equal(response.status(), status, path);
            assertSecurity(response.headers());
            assert.match(response.headers()["content-type"], /^application\/json\b/);
            assert.deepEqual(await response.json(), { detail });
            if (path.startsWith("/auth/") || path.startsWith("/api/v1/")) {
                assert.equal(response.headers()["cache-control"], "no-store");
            }
        }
        const refused = await unauthenticated.request.post(`${origin}/auth/login`, { data: {} });
        assert.equal(refused.status(), 403);
        assertSecurity(refused.headers());
        const invalid = await unauthenticated.request.post(`${origin}/auth/login`, { headers: { Origin: origin }, data: {} });
        assert.equal(invalid.status(), 422);
        assertSecurity(invalid.headers());
        assert.equal(invalid.headers()["cache-control"], "no-store");
    } finally {
        await unauthenticated.context().close();
    }
}

async function populated(browser, page, policy) {
    const cases = [
        ["/", "Networking", page.getByRole("heading", { name: "Demo switch" })],
        ["/networking", "Networking", page.getByRole("heading", { name: "Demo switch" })],
        ["/power", "Power", page.getByRole("heading", { name: "Demo PDU A" })],
        ["/nodes", "Nodes", page.getByRole("link", { name: "Dual-fed node" })],
        ["/nodes/compute", "Dual-fed node", page.getByRole("link", { name: "Demo PDU A / o1", exact: true })],
        ["/sources", "Sources", page.getByText("source-switch", { exact: true })],
        ["/audit", "Audit", page.getByRole("cell", { name: "seed", exact: false }).first()],
        ["/accounts", "Accounts", page.getByRole("table", { name: "Accounts", exact: true })],
        ["/settings", "Settings", page.getByLabel("Site name")],
    ];
    for (const [path, heading, data] of cases) {
        try {
            const response = await page.goto(`${origin}${path}`);
            assert.equal(response.status(), 200, path);
            await page.getByRole("heading", { level: 1, name: heading, exact: true }).waitFor();
            assert.equal(await page.locator("main").evaluate((main) => getComputedStyle(main).display),
                "grid", "Packaged CSS did not apply the app shell grid");
            await data.waitFor();
            await assertBuildInfo(page, build, `Editor ${path}`, true);
        } catch (error) {
            await policy.report(path);
            throw error;
        }
        await policy.assertClean(path);
    }
    assert.equal(await page.getByLabel("Site name").inputValue(), "Dual Feed Demo");
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${origin}/networking`);
    await page.getByRole("button", { name: "More", exact: true }).click();
    const sheet = page.getByRole("dialog", { name: "More" });
    const settings = sheet.getByRole("link", { name: "Settings" });
    await settings.waitFor();
    await policy.assertClean("Narrow navigation sheet open");
    await settings.click();
    await sheet.waitFor({ state: "hidden" });
    await page.getByLabel("Site name").waitFor();
    await policy.assertClean("Narrow Settings navigation");
    await framing(browser);
    await observerControl(browser);
    await packagedResponses(page);
}

async function generic(page, policy) {
    await page.goto(`${origin}/settings`);
    const input = page.getByLabel("Inventory export");
    await input.setInputFiles(exportFile);
    const preview = page.getByRole("group", { name: "Import preview" });
    const source = JSON.parse(readFileSync(exportFile, "utf8"));
    assert.ok(source.assets.length > 0 && source.links.length > 0, "Seeded CLI export is empty");
    await preview.getByText(source.site_name, { exact: true }).waitFor();
    await preview.getByText(source.inventory_revision, { exact: true }).waitFor();
    assert.ok(await page.getByRole("button", { name: "Import into Site", exact: true }).isEnabled());
    await policy.assertClean("Generic Settings inventory preview");

    const [configured] = await Promise.all([
        page.waitForResponse((response) => response.url() === `${origin}/api/v1/reader-sources`
            && response.request().method() === "GET"),
        page.goto(`${origin}/sources`),
    ]);
    assert.equal(configured.status(), 200, "Generic reader configuration did not load");
    await page.getByRole("button", { name: "Add reader source" }).click();
    const dialog = page.getByRole("dialog", { name: "Add reader source" });
    await dialog.getByLabel("Reader type").waitFor();
    console.log("Generic Sources Add reader source dialog opened with Reader type");
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await policy.assertClean("Generic Sources reader dialog through close");
}

async function framing(browser) {
    const page = await newPage(browser);
    try {
        const parent = `${origin}/policy-frame-parent`;
        const target = `${origin}/networking`;
        await page.route(parent, (route) => route.fulfill({ contentType: "text/html",
            body: '<iframe src="/policy-frame-control" title="Policy frame test"></iframe>' }));
        await page.route(`${origin}/policy-frame-control`, (route) => route.fulfill({
            contentType: "text/html", body: "<h1>Unprotected frame control</h1>",
        }));
        await page.goto(parent);
        const child = page.frameLocator("iframe");
        await child.getByRole("heading", { name: "Unprotected frame control" }).waitFor();
        const cdp = await page.context().newCDPSession(page);
        await cdp.send("Network.enable");
        const targetRequests = new Set();
        cdp.on("Network.requestWillBeSent", (event) => {
            if (event.request.url === target) targetRequests.add(event.requestId);
        });
        let status;
        cdp.on("Network.responseReceivedExtraInfo", (event) => {
            if (targetRequests.has(event.requestId)) status = event.statusCode;
        });
        const [outcome] = await Promise.all([
            Promise.race([
                page.waitForEvent("console", { predicate: (message) => message.type() === "error"
                    && /frame-ancestors|x-frame-options/i.test(message.text()) }).then(() => "refused"),
                child.getByRole("button", { name: "Sign in", exact: true }).waitFor().then(() => "rendered"),
            ]),
            page.locator("iframe").evaluate((frame, url) => { frame.src = url; }, target),
        ]);
        assert.equal(status, 200, "The real HTTPS child response did not reach Chromium");
        assert.equal(outcome, "refused", "The real shell rendered inside a frame");
        assert.equal(await child.getByRole("button", { name: "Sign in", exact: true }).count(), 0);
        console.log("Unprotected frame rendered and Chromium refused to frame the real HTTPS shell");
    } finally {
        await page.context().close();
    }
}

async function observerControl(browser) {
    const page = await newPage(browser);
    try {
        const policy = await observePolicy(page);
        const control = `${origin}/policy-observer-control`;
        await page.route(control, (route) => route.fulfill({
            contentType: "text/html", headers: { "Content-Security-Policy": "default-src 'none'" },
            body: '<h1>Observer control</h1><script>document.body.dataset.marker = "ran"</script>',
        }));
        await page.goto(control);
        await page.waitForFunction(() => window.policyViolations.includes("script-src-elem"));
        const { events, consoleMessages } = await policy.report("Restrictive observer control");
        assert.ok(events.includes("script-src-elem") && consoleMessages.length > 0);
        assert.equal(await page.locator("body").getAttribute("data-marker"), null);
    } finally {
        await page.context().close();
    }
}

withBrowser(artifact, async (browser) => {
    const page = await open(browser, origin);
    page.setDefaultTimeout(10_000);
    page.setDefaultNavigationTimeout(10_000);
    const policy = await observePolicy(page);
    await page.goto(`${origin}/networking`);
    if (profile === "setup") {
        await page.getByRole("heading", { name: "Set up Ports and Plugs" }).waitFor();
        console.log("Fresh volume opened first-account setup");
        await assertBuildInfo(page, build, "Setup", true);
        await policy.assertClean("Setup");
        return;
    }
    await page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
    assert.equal((await page.request.get(`${origin}/auth/session`)).status(), 401);
    console.log("Signed-out browser opened sign-in with no session");
    await assertBuildInfo(page, build, "Sign-in", true);
    await policy.assertClean("Sign-in");
    await login(page, origin, { username, password }, "editor");
    if (profile === "populated") await populated(browser, page, policy);
    else if (profile === "generic") await generic(page, policy);
    else assert.fail(`Unknown browser profile ${profile}`);
}).catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
