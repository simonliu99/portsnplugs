const assert = require("node:assert/strict");
const { existsSync, mkdirSync } = require("node:fs");
const { createRequire } = require("node:module");
const { join } = require("node:path");

const webRequire = createRequire(join(__dirname, "../../web/package.json"));
const { chromium, firefox } = webRequire("playwright");

async function request(page, path, { method = "GET", headers = {}, body } = {}) {
    return page.evaluate(async ({ path, method, headers, body }) => {
        const response = await fetch(path, {
            method,
            headers,
            body: body === undefined ? undefined : JSON.stringify(body),
            signal: AbortSignal.timeout(5_000),
        });
        return {
            status: response.status,
            etag: response.headers.get("etag"),
            body: response.headers.get("content-type")?.includes("application/json")
                ? await response.json()
                : null,
        };
    }, { path, method, headers, body });
}

// The staged hub serves a self-signed certificate.
function newPage(browser) {
    return browser.newPage({ ignoreHTTPSErrors: true });
}

async function open(browser, origin) {
    const page = await newPage(browser);
    const response = await page.goto(`${origin}/readyz`);
    assert.equal(response.status(), 200);
    assert.deepEqual(await response.json(), { status: "ready" });
    assert.equal(await page.evaluate(() => window.isSecureContext), true);
    return page;
}

async function login(page, origin, { username, password }, role) {
    const bootstrap = await request(page, "/auth/bootstrap");
    assert.equal(bootstrap.status, 200);
    const loginCsrf = bootstrap.body.csrf_token;
    assert.ok(typeof loginCsrf === "string" && loginCsrf.length > 0, "Missing bootstrap CSRF");
    const beforeLogin = await page.context().cookies(origin);

    const response = await request(page, "/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": loginCsrf },
        body: { username, password },
    });
    assert.equal(response.status, 200, `${role} login failed`);

    const session = await request(page, "/auth/session");
    assert.equal(session.status, 200, `Chromium did not return the ${role} session cookie`);
    assert.equal(session.body.username, username);
    assert.equal(session.body.role, role);
    const { csrf_token: csrf } = session.body;
    assert.ok(typeof csrf === "string" && csrf.length > 0 && csrf !== loginCsrf);
    assert.ok(response.body.csrf_token === csrf, "Login and session CSRF differ");

    const cookies = await page.context().cookies(origin);
    const host = new URL(origin).hostname;
    assert.ok(cookies.some((cookie) => cookie.name === "__Host-pp-session"
        && cookie.path === "/" && cookie.domain === host && cookie.secure
        && cookie.httpOnly && cookie.sameSite === "Strict"
        && !beforeLogin.some((prior) => prior.name === cookie.name && prior.value === cookie.value)),
    "Chromium has no newly issued protected session cookie");
    return csrf;
}

async function withBrowser(artifact, check, args = [], engine = chromium) {
    const browserHome = join(artifact, "browser-home");
    mkdirSync(browserHome, { mode: 0o700 });
    const browser = await engine.launch({
        ...(engine === chromium ? { args } : {}),
        timeout: 20_000,
        env: {
            ...process.env,
            HOME: browserHome,
            TMPDIR: browserHome,
            ...(engine === firefox ? { CFFIXED_USER_HOME: browserHome } : {}),
        },
    });
    try {
        if (engine === firefox && process.platform === "darwin") {
            assert.ok(
                existsSync(join(browserHome, "Library/Application Support/Firefox")),
                "Firefox did not create its folder inside the browser home",
            );
        }
        await check(browser);
    } finally {
        await browser.close();
    }
}

module.exports = { request, newPage, open, login, withBrowser, firefox };
