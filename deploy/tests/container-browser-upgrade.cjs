const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { request } = require("node:https");
const { join } = require("node:path");
const { promisify } = require("node:util");
const { assertBuildInfo, localBuild } = require("./browser-build-info.cjs");
const { shellAssets } = require("./browser-policy.cjs");
const { login, withBrowser } = require("./browser-session.cjs");

const [origin, artifact, username, dist, revision, docker, ...compose] = process.argv.slice(2);
const buildA = localBuild(revision);
const buildB = { version: "Version v88.12.5", source: "https://source.example.test/portsnplugs/upgrade-b" };
const password = process.env.PORTSNPLUGS_TEST_PASSWORD;
delete process.env.PORTSNPLUGS_TEST_PASSWORD;
const certificate = readFileSync(join(artifact, "certificate.pem"));
const publicKey = new X509Certificate(certificate).publicKey.export({ type: "spki", format: "der" });
const pin = createHash("sha256").update(publicKey).digest("base64");
const documentPath = "/networking";
const marker = "Browser upgrade B";
const run = promisify(execFile);

function get(path, headers = {}) {
    const url = new URL(origin);
    return new Promise((resolve, reject) => {
        const connection = request({
            hostname: "127.0.0.1", port: url.port, servername: url.hostname, path, ca: certificate,
            headers: { Host: url.host, ...headers }, signal: AbortSignal.timeout(10_000), agent: false,
        }, (response) => {
            const chunks = [];
            response.on("data", (chunk) => chunks.push(chunk));
            response.on("error", reject);
            response.on("end", () => resolve({
                status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks),
            }));
        });
        connection.on("error", reject);
        connection.end();
    });
}

async function containerId() {
    const { stdout } = await run(docker, [...compose, "ps", "--quiet", "hub"], { timeout: 10_000 });
    assert.match(stdout.trim(), /^[0-9a-f]{64}$/);
    return stdout.trim();
}

async function containerBindings(id) {
    const { stdout } = await run(docker, ["inspect", id], { timeout: 10_000 });
    const [record] = JSON.parse(stdout);
    const volume = record.Mounts.find((mount) => mount.Destination === "/data");
    const override = record.Mounts.find((mount) => mount.Destination === "/app/web/dist");
    assert.ok(volume && volume.Type === "volume", "Expected the named inventory volume");
    assert.deepEqual(record.HostConfig.PortBindings, {
        "8443/tcp": [{ HostIp: "127.0.0.1", HostPort: new URL(origin).port }],
    });
    return { image: record.Image, volume: volume.Name, override };
}

async function replace() {
    const source = await containerId();
    const before = await containerBindings(source);
    assert.equal(before.override, undefined);
    const { stdout, stderr } = await run(docker, [
        ...compose, "-f", "deploy/tests/compose.browser-upgrade-test.yaml",
        "up", "--detach", "--force-recreate", "--wait", "--wait-timeout", "35", "--no-build", "--pull", "never", "hub",
    ], { timeout: 50_000 });
    process.stdout.write(stdout);
    process.stderr.write(stderr);
    const destination = await containerId();
    assert.notEqual(destination, source, "Upgrade should replace the container");
    const after = await containerBindings(destination);
    assert.equal(after.image, before.image);
    assert.equal(after.volume, before.volume);
    assert.ok(after.override && after.override.Type === "bind" && !after.override.RW,
        "Expected the second build mounted read-only");
    const ready = await get("/readyz");
    assert.equal(ready.status, 200);
    assert.deepEqual(JSON.parse(ready.body), { status: "ready" });
}

withBrowser(artifact, async (browser) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    page.setDefaultNavigationTimeout(10_000);
    try {
        const ready = await page.goto(`${origin}/readyz`);
        assert.equal(ready.status(), 200);
        assert.equal(await page.evaluate(() => window.isSecureContext), true);
        await login(page, origin, { username, password }, "editor");

        const loads = new Set();
        page.on("response", (response) => {
            const url = new URL(response.url());
            if (url.origin === origin && response.ok()) loads.add(url.pathname);
        });
        const first = await page.goto(`${origin}${documentPath}`);
        assert.equal(first.status(), 200);
        const etagA = (await first.allHeaders()).etag;
        const a = shellAssets(await first.text());
        assert.equal(a.scripts.length, 1);
        const [scriptA] = a.scripts;
        await page.getByRole("heading", { name: "Networking", level: 1 }).waitFor();
        assert.equal(await page.getByText(marker, { exact: true }).count(), 0);
        await assertBuildInfo(page, buildA, "Warm build A");
        for (const asset of [...a.scripts, ...a.styles]) assert.ok(loads.has(asset), `A loaded ${asset}`);

        const expectedB = shellAssets(readFileSync(join(dist, "index.html"), "utf8"));
        assert.equal(expectedB.scripts.length, 1);
        const [scriptB] = expectedB.scripts;
        const bytesA = await get(scriptA);
        assert.equal(bytesA.status, 200);
        assert.notEqual(scriptB, scriptA, "Vite should change the asset name for changed JS");
        assert.ok(!bytesA.body.equals(readFileSync(join(dist, scriptB))), "The two emitted JS assets have identical bytes");
        console.log(`Locked builds A ${scriptA}, B ${scriptB}; synthetic B marker ${marker}`);

        await page.goto(`${origin}/readyz`);
        const warm = await page.goto(`${origin}${documentPath}`);
        assert.equal(warm.status(), 200);
        const validator = (await warm.request().allHeaders())["if-none-match"];
        console.log(`Chromium warm If-None-Match ${validator ?? "absent"}; A ETag ${etagA}`);
        const checkedA = await get(documentPath, { "If-None-Match": etagA });
        assert.equal(checkedA.status, 304, "An independent HTTPS request should revalidate build A");
        assert.equal(checkedA.headers.etag, etagA);
        assert.equal(checkedA.body.length, 0);

        await page.goto(`${origin}/readyz`);
        await replace();
        const checkedB = await get(documentPath, { "If-None-Match": etagA });
        assert.equal(checkedB.status, 200, "The old validator should receive the new shell");
        assert.notEqual(checkedB.headers.etag, etagA);
        assert.deepEqual(shellAssets(checkedB.body.toString()), expectedB);
        console.log(`Old validator ${etagA} received 200 with B ETag ${checkedB.headers.etag}`);

        loads.clear();
        const afterUpgrade = await page.goto(`${origin}${documentPath}`);
        assert.equal(afterUpgrade.status(), 200);
        await page.getByText(marker, { exact: true }).waitFor();
        assert.ok(loads.has(scriptB), "Ordinary navigation should load the new hashed JS asset");
        assert.equal(validator, etagA, "Chromium should conditionally request the warm build A shell");
        console.log(`Warm navigation rendered ${marker} from ${scriptB}`);
        await assertBuildInfo(page, buildB, "Replacement build B");
    } finally {
        await context.close();
    }
}, [`--ignore-certificate-errors-spki-list=${pin}`]).catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
