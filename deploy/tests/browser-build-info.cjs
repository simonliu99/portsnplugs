const assert = require("node:assert/strict");

function localBuild(revision) {
    assert.match(revision, /^[a-f0-9]{40}$/);
    return {
        version: `Version dev (${revision.slice(0, 12)})`,
        source: `https://github.com/simonliu99/portsnplugs/tree/${revision}`,
    };
}

async function assertBuildInfo(page, { version, source }, screen, keyboard = false) {
    const about = page.getByRole("region", { name: "About", exact: true });
    const link = about.getByRole("link", { name: "Source code", exact: true });
    assert.equal(await link.count(), 1, `${screen}: expected one Source code link in About`);
    assert.equal(await about.count(), 1, `${screen}: expected one About region`);
    assert.ok(await link.isVisible(), `${screen}: Source code link must be visible`);
    assert.equal(await link.getAttribute("href"), source, `${screen}: source offer URL`);
    assert.equal(await link.getAttribute("target"), null, `${screen}: source offer opens in the same tab`);
    assert.ok(await about.getByText(version, { exact: true }).isVisible(), `${screen}: expected ${version}`);
    if (keyboard) {
        const skip = page.getByRole("link", { name: "Skip to main content", exact: true });
        await page.keyboard.press("Tab");
        assert.ok(await skip.evaluate((element) => element === document.activeElement), `${screen}: skip link first`);
        await page.keyboard.press("Tab");
        assert.ok(await link.evaluate((element) => {
            const outline = getComputedStyle(element);
            const bounds = element.getBoundingClientRect();
            return element === document.activeElement && element.matches(":focus-visible")
                && outline.outlineStyle !== "none" && Number.parseFloat(outline.outlineWidth) > 0
                && bounds.top >= 0 && bounds.bottom <= innerHeight && bounds.left >= 0 && bounds.right <= innerWidth;
        }), `${screen}: Source code keyboard focus must be visible in the viewport`);
    }
}

module.exports = { assertBuildInfo, localBuild };
