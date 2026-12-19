const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const lock = require("../web/package-lock.json");
const installed = require("../web/node_modules/playwright-core/package.json");
const { browsers } = require("../web/node_modules/playwright-core/browsers.json");

const lockedVersion = lock.packages["node_modules/playwright-core"].version;
assert.equal(installed.version, lockedVersion, "Installed Playwright version differs from the lock");

const rows = [["playwright-core", lockedVersion]];
for (const name of ["chromium-headless-shell", "firefox"]) {
  const browser = browsers.find((entry) => entry.name === name);
  assert.ok(browser?.browserVersion && browser.revision, "Missing Playwright browser metadata for " + name);
  rows.push([name, browser.browserVersion, browser.revision]);
}
const expected = rows.map((row) => row.join("\t")).join("\n") + "\n";
const recorded = readFileSync(join(__dirname, "../web/playwright-browsers.tsv"), "utf8");
assert.equal(recorded, expected, "Tracked Playwright browser pins differ from the installed manifest");
console.log("Playwright browser pins match the locked package");
