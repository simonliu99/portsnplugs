// Drives first-run web setup. Reads setup codes from stdin and never
// writes a code: every caught error passes through redact() before it reaches stdout or stderr.
const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { firefox, newPage, request, withBrowser } = require("./browser-session.cjs");
const { assertSecurity, observePolicy } = require("./browser-policy.cjs");

const CODE = /[0-9a-f]{4}(?:-[0-9a-f]{4}){7}/g;
const INVALID = "The setup code is not valid. Use the newest code in the container log.";
const UNAVAILABLE = "Setup is unavailable. Try again.";
const USERNAME_RULE = "Username must be 1 to 64 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit";

function redact(text) {
    return String(text).replace(CODE, "[redacted]");
}

async function readCodes() {
    let input = "";
    for await (const chunk of process.stdin) input += chunk;
    const codes = input.split("\n").filter(Boolean);
    assert.ok(codes.length >= 1 && codes.every((code) => /^[0-9a-f]{4}(?:-[0-9a-f]{4}){7}$/.test(code)),
        "expected setup codes on stdin");
    return codes;
}

function nearMiss(code) {
    return (code[0] === "0" ? "1" : "0") + code.slice(1);
}

// Each setup POST must follow its own bootstrap GET and send that response's token.
function recordSubmissions(page) {
    const events = [];
    page.on("response", (response) => {
        const url = new URL(response.url());
        if (response.request().method() === "GET" && url.pathname === "/auth/bootstrap") {
            const token = response.json().then((body) => body.csrf_token, () => null);
            events.push({ kind: "bootstrap", token });
        }
    });
    page.on("request", (request) => {
        if (request.method() === "POST" && new URL(request.url()).pathname === "/auth/setup") {
            events.push({ kind: "setup", token: request.headers()["x-csrf-token"] });
        }
    });
    return async function verify(expected) {
        let fresh;
        let submission = 0;
        for (const event of events) {
            if (event.kind === "bootstrap") {
                fresh = event;
                continue;
            }
            submission += 1;
            if (fresh === undefined) throw new Error(`expected a fresh bootstrap before setup submission ${submission}`);
            if (await fresh.token !== event.token) {
                throw new Error(`setup submission ${submission} did not send its bootstrap token`);
            }
            fresh = undefined;
            if (submission === expected) break;
        }
        assert.equal(submission, expected, "setup submission count");
    };
}

async function siteMeta(page) {
    const meta = page.getByText(/^.+ · Revision [0-9]+$/).first();
    await meta.waitFor();
    return meta.textContent();
}

function setupForm(page) {
    return {
        code: page.getByLabel("Setup code", { exact: true }),
        username: page.getByLabel("Username", { exact: true }),
        password: page.getByLabel("Password", { exact: true }),
        confirm: page.getByLabel("Confirm password", { exact: true }),
        submit: page.getByRole("button", { name: "Create account", exact: true }),
    };
}

async function fillSetup(fields, code, username, password) {
    await fields.code.fill(code);
    await fields.username.fill(username);
    await fields.password.fill(password);
    await fields.confirm.fill(password);
}

async function signIn(page, username, password) {
    await page.getByLabel("Username", { exact: true }).fill(username);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

function editorIdentity(page, username) {
    return page.getByText(`${username} · editor`, { exact: true });
}

function responseTo(page, method, path, trigger) {
    const response = page.waitForResponse((response) => response.request().method() === method
        && new URL(response.url()).pathname === path);
    // Wait for both and attach rejection handlers before the UI action runs.
    return Promise.all([response, Promise.resolve().then(trigger)]).then(([response]) => response);
}

async function check(browser, origin, [older, newest]) {
    const username = `editor-${randomBytes(6).toString("hex")}`;
    const password = randomBytes(18).toString("hex");
    const page = await newPage(browser);
    page.setDefaultTimeout(10_000);
    page.setDefaultNavigationTimeout(10_000);
    const ready = await page.goto(`${origin}/readyz`);
    assert.equal(ready.status(), 200);

    // A restart replaced the older code.
    const boot = await request(page, "/auth/bootstrap");
    const stale = await request(page, "/auth/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": boot.body.csrf_token },
        body: { setup_code: older, username, password },
    });
    assert.deepEqual([stale.status, stale.body.detail], [403, "Invalid setup code"], "older code after restart");
    console.log("Older setup code refused after restart: 403 Invalid setup code");

    const verify = recordSubmissions(page);
    const policy = await observePolicy(page);
    const shell = await page.goto(`${origin}/networking`);
    assertSecurity(await shell.allHeaders());
    await page.getByRole("heading", { name: "Set up Ports and Plugs", exact: true }).waitFor();
    const fields = setupForm(page);
    const { submit } = fields;

    // Submission 1: a wrong code.
    await fillSetup(fields, nearMiss(newest), username, password);
    await submit.click();
    await page.getByText(INVALID, { exact: true }).waitFor();
    console.log("Wrong setup code shows the invalid-code notice");

    // Submission 2: the valid code with a username the hub refuses, answered 400 with the hub's rule.
    await fields.code.fill(newest);
    await fields.username.fill("Admin");
    await submit.click();
    await page.getByText(USERNAME_RULE, { exact: true }).waitFor();
    await fields.username.fill(username);
    console.log("Refused username shows the hub's 400 rule text");

    // A second page holds a filled form until an account exists.
    const late = await newPage(browser);
    const latePolicy = await observePolicy(late);
    late.setDefaultTimeout(10_000);
    late.setDefaultNavigationTimeout(10_000);
    const lateShell = await late.goto(`${origin}/networking`);
    assertSecurity(await lateShell.allHeaders());
    await late.getByRole("heading", { name: "Set up Ports and Plugs", exact: true }).waitFor();
    const lateForm = setupForm(late);
    await fillSetup(lateForm, newest, `late-${username}`, password);

    // Submission 3: the valid code pasted with surrounding spaces, answered 503 before it reaches the hub.
    const padded = `  ${newest} `;
    await page.route("**/auth/setup", (route) => route.request().method() === "POST"
        ? route.fulfill({ status: 503, contentType: "application/json", body: '{"detail":"Setup is unavailable"}' })
        : route.continue());
    await fields.code.fill(padded);
    await submit.click();
    await page.getByText(UNAVAILABLE, { exact: true }).waitFor();
    assert.ok(await submit.isEnabled(), "the setup form is not enabled after a failure");
    const kept = await fields.code.inputValue() === padded && await fields.username.inputValue() === username
        && await fields.password.inputValue() === password && await fields.confirm.inputValue() === password;
    assert.ok(kept, "the setup form lost its values after a failure");
    const status = await request(page, "/auth/setup");
    assert.deepEqual([status.status, status.body], [200, { required: true }], "setup status after a failed submission");
    await page.unroute("**/auth/setup");
    console.log("Unavailable setup keeps the form, its values and the setup code armed");

    // Submission 4: the same values again, the padded code included.
    await submit.click();
    await page.getByText("Account created. Sign in.", { exact: true }).waitFor();
    await verify(4);
    console.log("A setup code pasted with surrounding spaces created the account");
    console.log("Each of 4 setup submissions sent the token of its own fresh bootstrap");

    // The second page submits after the account exists: the hub answers 409 and the page shows Sign in.
    const conflict = await responseTo(late, "POST", "/auth/setup", () => lateForm.submit.click());
    assert.equal(conflict.status(), 409, "setup after an account exists");
    await late.getByRole("button", { name: "Sign in", exact: true }).waitFor();
    assert.equal(await late.getByText("Account created. Sign in.", { exact: true }).count(), 0,
        "a 409 answer showed the account-created notice");
    await latePolicy.assertClean("Setup in second tab through sign-in");
    await late.close();
    console.log("Setup after an account exists answers 409 and shows Sign in");

    await signIn(page, username, password);
    await editorIdentity(page, username).waitFor();
    assert.equal(await siteMeta(page), "Site · Revision 0");
    const session = await request(page, "/auth/session");
    const inventory = await request(page, "/api/v1/inventory");
    const created = await request(page, "/api/v1/inventory/assets", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": session.body.csrf_token, "If-Match": inventory.etag },
        body: { kind: "ups", name: "Rack UPS" },
    });
    assert.equal(created.status, 201);
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
    await policy.assertClean("Setup through sign-in and sign-out");
    console.log("Setup editor signed in on Site · Revision 0, created a UPS and signed out");
}

async function firefoxSmoke(browser, origin, code) {
    assert.equal(browser.browserType().name(), "firefox", "setup smoke browser engine");
    const username = `editor-${randomBytes(6).toString("hex")}`;
    const password = randomBytes(18).toString("hex");
    const page = await newPage(browser);
    page.setDefaultTimeout(10_000);
    page.setDefaultNavigationTimeout(10_000);
    const url = `${origin}/networking`;
    const fresh = await responseTo(page, "GET", "/auth/setup", () => page.goto(url));
    assert.equal(fresh.status(), 200, "Firefox fresh setup status");
    assert.deepEqual(await fresh.json(), { required: true }, "Firefox setup must be required");
    await page.getByRole("heading", { name: "Set up Ports and Plugs", exact: true }).waitFor();
    console.log("Firefox fresh setup: GET 200, required true");

    const fields = setupForm(page);
    await fillSetup(fields, code, username, password);
    const setup = await responseTo(page, "POST", "/auth/setup", () => fields.submit.click());
    assert.equal(setup.status(), 204, "Firefox setup POST status");
    await page.getByText("Account created. Sign in.", { exact: true }).waitFor();
    console.log("Firefox setup: POST 204, account-created notice shown");

    const login = await responseTo(page, "POST", "/auth/login", () => signIn(page, username, password));
    assert.equal(login.status(), 200, "Firefox login POST status");
    await editorIdentity(page, username).waitFor();
    console.log(`Firefox login: POST 200, rendered ${username} · editor`);

    const session = await responseTo(page, "GET", "/auth/session", () => page.reload());
    assert.equal(session.status(), 200, "Firefox session GET status after reload");
    const { username: restored, role } = await session.json();
    assert.deepEqual([restored, role], [username, "editor"], "Firefox restored session identity");
    await editorIdentity(page, username).waitFor();
    console.log(`Firefox reloaded session: GET 200, rendered ${username} · editor`);
}

// The deploy case: the shipped Compose file on localhost:8443 with the generated certificate.
async function deploy(browser, origin, code) {
    // A context without a certificate exception must refuse the generated certificate.
    const untrusted = await browser.newContext();
    let trusted = false;
    try {
        const page = await untrusted.newPage();
        try {
            await page.goto(`${origin}/`, { timeout: 15_000 });
            trusted = true;
        } catch (error) {
            const first = String(error && error.message).split("\n")[0].replace(/^page\.goto: /, "");
            if (!first.startsWith("net::ERR_CERT_")) throw error;
            console.log(`Untrusted context refused the generated certificate: ${first.split(" ")[0]}`);
        }
    } finally {
        await untrusted.close();
    }
    if (trusted) throw new Error("deploy: the generated certificate was trusted without an exception");

    const username = "deploy-editor";
    const password = randomBytes(18).toString("hex");
    const page = await newPage(browser);
    page.setDefaultTimeout(15_000);
    page.setDefaultNavigationTimeout(15_000);
    await page.goto(`${origin}/`);
    await page.getByRole("heading", { name: "Set up Ports and Plugs", exact: true }).waitFor();
    const fields = setupForm(page);
    await fillSetup(fields, code, username, password);
    await fields.submit.click();
    await page.getByText("Account created. Sign in.", { exact: true }).waitFor();
    await signIn(page, username, password);
    await editorIdentity(page, username).waitFor();
    assert.equal(await siteMeta(page), "Site · Revision 0");
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
    await page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
    console.log("Certificate exception, web setup, sign-in as deploy-editor · editor on Site · Revision 0, and sign-out");
}

async function main() {
    const [mode, origin, artifact] = process.argv.slice(2);
    const codes = await readCodes();
    if (mode === "--inject-error") {
        const error = new Error(`injected setup failure ${codes.at(-1)}`);
        error.injected = true;
        throw error;
    }
    if (mode === "--deploy") {
        assert.equal(codes.length, 1, "expected one setup code");
        setTimeout(() => {
            console.error("deploy: browser helper timed out after 90 s");
            process.exit(1);
        }, 90_000).unref();
        await withBrowser(artifact, (browser) => deploy(browser, origin, codes[0]));
        return;
    }
    if (mode === "--firefox") {
        assert.equal(codes.length, 1, "expected one setup code");
        await withBrowser(artifact, (browser) => firefoxSmoke(browser, origin, codes[0]), [], firefox);
        return;
    }
    assert.equal(mode, "--run");
    assert.equal(codes.length, 2, "expected the older and newest setup codes");
    await withBrowser(artifact, (browser) => check(browser, origin, codes));
}

main().catch((error) => {
    console.error(redact(error && error.stack ? error.stack : error));
    process.exitCode = error && error.injected ? 3 : 1;
});
