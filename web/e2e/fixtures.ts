import { spawn } from 'node:child_process';
import { mkdir, mkdtemp } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { expect, test as base, type Page } from '@playwright/test';
import type { Schema } from '../src/api';

type Credentials = { username: string; password: string };
type FixtureInfo = {
  origin: string;
  control: string;
  nutPort: number | null;
  snmpPort: number | null;
  switchPort: number | null;
  snmpv3: { port: number; engineId: string; credential: Schema['SnmpV3Credential'] } | null;
  bmcPort: number | null;
  bmcFingerprint: string | null;
  bmcIpmiPort: number | null;
  accounts: { viewer: Credentials; editor?: Credentials; otherEditor?: Credentials };
  exportFile: string | null;
};

type FixtureServer = FixtureInfo & {
  restart: () => Promise<void>;
  removeSnmpV3Key: () => Promise<void>;
  restoreBackup: () => Promise<void>;
  setNutIdentity: (matches: boolean) => Promise<void>;
  pollBmcCase: (state: 'poll' | 'bmc-mismatch' | 'bmc-timeout' | 'bmc-uncertain' | 'ups-mismatch' | 'ups-timeout') => Promise<void>;
};

export const test = base.extend<{
  seeded: boolean; live: boolean; webExport: boolean; manualBmc: boolean; mixedAudit: boolean;
  fixtureServer: FixtureServer;
}>({
  seeded: [true, { option: true }],
  live: [false, { option: true }],
  webExport: [false, { option: true }],
  manualBmc: [false, { option: true }],
  mixedAudit: [false, { option: true }],
  fixtureServer: async ({ seeded, live, webExport, manualBmc, mixedAudit }, use) => {
    const run = process.env.PORTSNPLUGS_BROWSER_RUN;
    const python = process.env.PORTSNPLUGS_BROWSER_PYTHON;
    if (!run || !python) throw new Error('Run the browser suite through hub.tests.browser');
    const profile = live ? 'live' : seeded ? 'seeded' : 'empty';
    const directory = await mkdtemp(join(run, profile + '-'));
    const caseHome = join(directory, 'home');
    await mkdir(caseHome);
    const args = ['-m', 'hub.tests.browser', '--serve', directory, profile];
    if (webExport) args.push('--web-export');
    if (manualBmc) args.push('--manual-bmc');
    if (mixedAudit) args.push('--mixed-audit');
    const child = spawn(python, args, {
      cwd: resolve(import.meta.dirname, '../..'),
      env: { ...process.env, HOME: caseHome },
      stdio: ['pipe', 'pipe', 'inherit'],
    });
    const output = createInterface({ input: child.stdout });
    const lines = output[Symbol.asyncIterator]();
    const finished = new Promise<{ code: number | null; error?: Error }>((done) => {
      child.once('error', (error) => done({ code: null, error }));
      child.once('close', (code) => done({ code }));
    });
    child.stdin.on('error', () => {
      // Startup and restart failures surface through the harness exit result.
    });

    async function receive() {
      const line = await Promise.race([lines.next(), finished.then(() => ({ done: true as const }))]);
      if (line.done) {
        const result = await finished;
        throw result.error ?? new Error('Browser fixture exited with code ' + result.code);
      }
      return line.value;
    }

    async function command(name: string) {
      child.stdin.write(name + '\n');
      if (await receive() !== 'ready') throw new Error('Browser fixture did not confirm ' + name);
    }

    let result;
    try {
      const info = JSON.parse(await receive()) as FixtureInfo;
      await use({
        ...info,
        restart: () => command('restart'),
        removeSnmpV3Key: () => command('remove-key'),
        restoreBackup: () => command('restore-backup'),
        setNutIdentity: (matches) => command(matches ? 'restore-identity' : 'mismatch'),
        pollBmcCase: command,
      });
    } finally {
      child.stdin.end();
      result = await finished;
      output.close();
    }
    if (result.code !== 0) throw result.error ?? new Error('Browser fixture exited with code ' + result.code);
  },
  baseURL: async ({ fixtureServer }, use) => {
    await use(fixtureServer.origin);
  },
});

export async function signIn(page: Page, path: string, account: Credentials) {
  await page.goto(path);
  await page.getByLabel('Username').fill(account.username);
  await page.getByLabel('Password').fill(account.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
}
