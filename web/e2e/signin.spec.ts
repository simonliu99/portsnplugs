import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { closeSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, watch, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { chromium, expect } from '@playwright/test';
import { test } from './fixtures';

const title = 'holds the synthetic fixture in independently launched Chromium';

function publish(file: string, value: object) {
  const pending = file + '.pending';
  writeFileSync(pending, JSON.stringify(value), { mode: 0o600, flag: 'wx' });
  renameSync(pending, file);
}

function browserEndpoint(log: string, child: ChildProcess): Promise<string> {
  return new Promise((resolve, reject) => {
    const fail = (error: Error) => {
      cleanup();
      reject(error);
    };
    const exited = (code: number | null, signal: NodeJS.Signals | null) => {
      fail(new Error('Independent Chromium exited before readiness ' + String(code ?? signal)));
    };
    const observe = () => {
      const output = readFileSync(log, 'utf8');
      const endpoint = /^DevTools listening on (ws:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/devtools\/browser\/[a-f0-9-]+)\r?$/m.exec(output);
      if (endpoint) {
        cleanup();
        resolve(endpoint[1]);
      }
    };
    const watcher = watch(log, () => {
      try {
        observe();
      } catch (error) {
        fail(error instanceof Error ? error : new Error(String(error)));
      }
    });
    const timer = setTimeout(() => fail(new Error('Independent Chromium did not report a loopback endpoint')), 10_000);
    const cleanup = () => {
      clearTimeout(timer);
      watcher.close();
      child.off('exit', exited);
      child.off('error', fail);
    };
    watcher.on('error', fail);
    child.once('exit', exited);
    child.once('error', fail);
    try {
      observe();
    } catch (error) {
      fail(error instanceof Error ? error : new Error(String(error)));
    }
  });
}

test(title, async ({ fixtureServer }, testInfo) => {
  const run = process.env.PORTSNPLUGS_BROWSER_RUN;
  const browsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
  const job = process.env.RUN_QUEUE_JOB;
  const attempt = process.env.RUN_QUEUE_ATTEMPT;
  if (!run || !browsers || browsers !== join(dirname(run), 'browsers') || !job || !attempt ||
      process.platform !== 'darwin' || process.arch !== 'arm64') {
    throw new Error('The independent Chromium probe requires its Mac local sequence run');
  }
  const manifest = JSON.parse(readFileSync(new URL('../node_modules/playwright-core/browsers.json', import.meta.url), 'utf8')) as
    { browsers: { name: string; revision: string; browserVersion: string }[] };
  const locked = manifest.browsers.find((item) => item.name === 'chromium-headless-shell');
  if (!locked || !/^\d+$/.test(locked.revision)) throw new Error('Missing locked Chromium shell');
  const expected = join(browsers, 'chromium_headless_shell-' + locked.revision, 'chrome-headless-shell-mac-arm64',
                        'chrome-headless-shell');
  const executable = realpathSync(expected);
  expect(executable).toBe(expected);
  const profile = join(run, 'chromium', 'independent-profile');
  mkdirSync(profile, { mode: 0o700 });
  const browserHome = join(profile, 'home');
  mkdirSync(browserHome, { mode: 0o700 });
  const log = join(run, 'independent-chromium.log');
  const output = openSync(log, 'wx', 0o600);
  let child: ChildProcess;
  try {
    child = spawn(executable, [
      '--headless', '--no-sandbox', '--no-first-run', '--no-default-browser-check', '--use-mock-keychain',
      '--disable-background-networking', '--disable-component-update', '--disable-default-apps', '--disable-sync',
      '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank',
    ], {
      cwd: profile,
      detached: true,
      env: { HOME: browserHome, TMPDIR: join(run, 'chromium'), PATH: '/usr/bin:/bin' },
      stdio: ['ignore', output, output],
    });
  } finally {
    closeSync(output);
  }
  const endpoint = browserEndpoint(log, child);
  child.unref();
  const pid = child.pid;
  if (!pid) {
    await endpoint;
    throw new Error('Independent Chromium did not spawn');
  }
  const launch = { job, attempt, run, pid, profile, executable, revision: locked.revision, version: locked.browserVersion };
  publish(join(run, 'probe-launch.json'), launch);
  const address = await endpoint;
  const connection = await chromium.connectOverCDP(address);
  expect(connection.version()).toBe(locked.browserVersion);
  const [context] = connection.contexts();
  const page = await context.newPage();
  const origin = new URL(fixtureServer.origin);
  expect(origin.protocol).toBe('http:');
  expect(origin.hostname).toBe('127.0.0.1');
  const response = await page.goto(new URL('/networking', origin).href, { waitUntil: 'domcontentloaded' });
  expect(response?.ok()).toBe(true);
  expect(new URL(page.url()).origin).toBe(origin.origin);
  const runnerGroup = Number(execFileSync('/bin/ps', ['-o', 'pgid=', '-p', String(process.pid)], { encoding: 'utf8' }).trim());
  publish(join(run, 'probe-ready.json'), {
    ...launch, title: testInfo.title, file: testInfo.file, runnerGroup,
    port: Number(new URL(address).port), response: response?.status(), origin: origin.origin,
  });
  await new Promise<void>(() => {});
});
