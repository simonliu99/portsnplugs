const assert = require("node:assert/strict");

const directives = {
    "default-src": "'none'", "script-src": "'self'", "connect-src": "'self'", "style-src": "'self'",
    "style-src-elem": "'self' 'unsafe-inline'", "style-src-attr": "'none'", "img-src": "'self'",
    "font-src": "'self'", "form-action": "'self'", "base-uri": "'none'", "object-src": "'none'",
    "frame-ancestors": "'none'",
};

function assertSecurity(headers) {
    assert.ok(headers["content-security-policy"], "Content-Security-Policy header missing");
    const policy = headers["content-security-policy"].split(";").map((directive) => {
        const [name, ...values] = directive.trim().split(/\s+/);
        return [name, values.join(" ")];
    });
    assert.equal(policy.length, Object.keys(directives).length);
    assert.deepEqual(Object.fromEntries(policy), directives);
    assert.equal(headers["x-frame-options"], "DENY");
    assert.equal(headers["x-content-type-options"], "nosniff");
    assert.equal(headers["referrer-policy"], "no-referrer");
    assert.equal(headers["strict-transport-security"], undefined);
}

async function observePolicy(page) {
    const consoleMessages = [];
    const errors = [];
    page.on("console", (message) => {
        if (message.type() === "error" && /content security policy/i.test(message.text())) {
            consoleMessages.push(message.text());
        }
    });
    page.on("pageerror", (error) => errors.push(error.message));
    await page.addInitScript(() => {
        window.policyViolations = [];
        document.addEventListener("securitypolicyviolation", (event) => {
            window.policyViolations.push(event.effectiveDirective);
        });
    });

    async function report(label) {
        const events = await page.evaluate(() => window.policyViolations || []);
        console.log(`${label}: CSP events=${events.length} console=${consoleMessages.length} page errors=${errors.length}`
            + (events.length > 0 ? ` directives=${events.join(",")}` : ""));
        return { events, consoleMessages: [...consoleMessages], errors: [...errors] };
    }

    return {
        report,
        async assertClean(label) {
            assert.deepEqual(await report(label), { events: [], consoleMessages: [], errors: [] }, label);
        },
    };
}

function shellAssets(html) {
    const scripts = [...html.matchAll(/<script\b[^>]*\bsrc="(\/assets\/[^"/]+\.js)"/g)].map((match) => match[1]);
    const styles = [...html.matchAll(/<link\b[^>]*\bhref="(\/assets\/[^"/]+\.css)"/g)].map((match) => match[1]);
    assert.ok(scripts.length > 0 && styles.length > 0, "Vite shell should reference both JS and CSS");
    return { scripts, styles };
}

module.exports = { assertSecurity, observePolicy, shellAssets };
