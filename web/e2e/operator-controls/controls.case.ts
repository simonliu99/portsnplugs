import { spawn } from 'node:child_process';
import { mkdir, mkdtemp } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { expect, test as base, type Page } from '@playwright/test';

type Credentials = { username: string; password: string };
type Fixture = {
  origin: string;
  operator: Credentials;
  other: Credentials;
  command: (action: string, token?: string) => Promise<{ handoffs: number; effects: number; password?: string }>;
};

const api = '/api/v1/test-operator-controls';
const fenceKey = 'synthetic-control-fence';

const test = base.extend<{ fixture: Fixture }>({
  fixture: async ({ context }, use, info) => {
    const run = process.env.PORTSNPLUGS_CONTROLS_RUN;
    const staticDir = process.env.PORTSNPLUGS_CONTROLS_STATIC;
    const python = process.env.PORTSNPLUGS_BROWSER_PYTHON;
    if (!run || !staticDir || !python) throw new Error('Run through the synthetic controls sequence');
    const directory = await mkdtemp(join(run, 'case-' + info.workerIndex + '-'));
    const caseHome = join(directory, 'home');
    await mkdir(caseHome);
    const server = spawn(python, ['-m', 'hub.tests.operator_controls.browser', '--serve', directory, staticDir], {
      cwd: resolve(import.meta.dirname, '../../..'), env: { ...process.env, HOME: caseHome },
      stdio: ['pipe', 'pipe', 'inherit'],
    });
    const output = createInterface({ input: server.stdout });
    const lines = output[Symbol.asyncIterator]();
    const ended = new Promise<number | null>((done) => {
      server.once('error', () => done(null));
      server.once('close', done);
    });
    let inputError: Error | undefined;
    server.stdin.on('error', (error) => { inputError = error; });
    async function receive() {
      const line = await Promise.race([lines.next(), ended.then(() => ({ done: true as const }))]);
      if (line.done) throw new Error('Synthetic TLS fixture ended with code ' + await ended);
      return line.value;
    }
    try {
      const info = JSON.parse(await receive()) as Omit<Fixture, 'command'>;
      await use({
        ...info,
        command: async (action, token) => {
          server.stdin.write(JSON.stringify({ action, token }) + '\n');
          return JSON.parse(await receive()) as { handoffs: number; effects: number; password?: string };
        },
      });
    } finally {
      await context.close();
      server.stdin.end();
      expect(await ended).toBe(0);
      output.close();
    }
    if (inputError) throw inputError;
  },
});

async function operatorCookie(page: Page) {
  const session = (await page.context().cookies()).find((cookie) => cookie.name === '__Host-pp-session');
  if (!session) throw new Error('Synthetic operator session was not issued');
  return session.value;
}

async function login(page: Page, fixture: Fixture) {
  await page.goto(fixture.origin + '/power');
  await page.getByLabel('Username').fill(fixture.operator.username);
  await page.getByLabel('Password').fill(fixture.operator.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Power' })).toBeVisible();
  await expect(page.getByLabel('Synthetic observation')).toContainText('Current · on');
  await fixture.command('arm', await operatorCookie(page));
}

async function showPreview(page: Page) {
  await page.getByRole('button', { name: 'Preview synthetic action' }).click();
  await expect(page.getByRole('dialog')).toContainText('load-1 · on → off');
}

async function replaceLogin(page: Page, fixture: Fixture, account: Credentials) {
  const bootstrap = await page.request.get(fixture.origin + '/auth/bootstrap');
  expect(bootstrap.ok()).toBe(true);
  const { csrf_token } = await bootstrap.json();
  const replacement = await page.request.post(fixture.origin + '/auth/login', {
    headers: { Origin: fixture.origin, 'X-CSRF-Token': csrf_token },
    data: account,
  });
  expect(replacement.ok()).toBe(true);
}

const sourceText = {
  current: /^Fresh · synthetic/,
  historical: /^Historical · Stale · synthetic/,
  unavailable: /^Unknown · synthetic/,
};

async function expectSource(page: Page, name: string, state: keyof typeof sourceText) {
  const panel = page.getByRole('region', { name, exact: true });
  await expect(panel.locator('.source-meta')).toHaveText(sourceText[state]);
}

function barrier() {
  let release!: () => void;
  const reached = new Promise<void>((done) => { release = done; });
  return { reached, release };
}

test('keeps the fence across a dropped reply and the actual linked node', async ({ page, fixture }) => {
  await login(page, fixture);
  await expectSource(page, 'Demo PDU A', 'current');
  await fixture.command('defer');
  const requestHeld = barrier();
  const maySend = barrier();
  const replyDropped = barrier();
  let submits = 0;
  await page.route('**' + api + '/confirm', async (route) => {
    submits++;
    requestHeld.release();
    await maySend.reached;
    try {
      const result = await route.fetch({ maxRetries: 0 });
      expect(result.ok()).toBe(true);
      expect(await result.json()).toEqual({ outcome: 'held' });
      await route.abort();
    } finally {
      replyDropped.release();
    }
  });
  const oldCaptured = barrier();
  const releaseOld = barrier();
  let delayOld = true;
  await page.route(/\/api\/v1\/test-operator-controls\/view\/outlet(?:\?|$)/, async (route) => {
    if (!delayOld) return route.continue();
    delayOld = false;
    const response = await route.fetch();
    oldCaptured.release();
    await releaseOld.reached;
    await route.fulfill({ response }).catch(() => undefined);
  });
  await page.evaluate(() => {
    const original = window.fetch;
    window.fetch = (input, init) => {
      if (typeof input === 'string' && input.includes('/test-operator-controls/view/outlet') && init?.signal) {
        window.fetch = original;
        document.documentElement.dataset.heldViewAborted = 'false';
        init.signal.addEventListener('abort', () => {
          document.documentElement.dataset.heldViewAborted = 'true';
        }, { once: true });
      }
      return original(input, init);
    };
  });
  await page.getByRole('button', { name: 'Refresh synthetic view' }).click();
  try {
    await oldCaptured.reached;
    await showPreview(page);
    await page.getByRole('button', { name: 'Confirm', exact: true }).click();
    await requestHeld.reached;
    await expect(page.getByRole('status')).toHaveText('Outcome pending');
    await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
    await expect(page.locator('html')).toHaveAttribute('data-held-view-aborted', 'true');
  } finally {
    releaseOld.release();
    maySend.release();
  }
  await replyDropped.reached;
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
  await expectSource(page, 'Demo PDU A', 'historical');

  const correlation = await page.evaluate((key) => JSON.parse(sessionStorage.getItem(key) ?? '{}'), fenceKey);
  expect(Object.keys(correlation).sort()).toEqual(['operation', 'recovery', 'scope']);
  const original = page.getByRole('link', { name: /Dual-fed node \/ ps1/i }).first();
  await expect(original).toHaveAttribute('href', '/nodes/compute');
  await original.click();
  await expect(page).toHaveURL(/\/nodes\/compute$/);
  await expect(page.getByRole('status')).toHaveText('Outcome pending');
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
  await expectSource(page, 'Demo PDU A', 'historical');
  await page.route(/\/api\/v1\/test-operator-controls\/view\/outlet/, (route) => route.fulfill({ status: 503 }), { times: 1 });
  await page.getByRole('button', { name: 'Refresh synthetic view' }).click();
  await expect(page.getByRole('alert')).toHaveText('Synthetic observation unavailable');
  await expect(page.getByRole('status')).toHaveText('Outcome pending');
  await page.getByRole('button', { name: 'Refresh synthetic view' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);

  await replaceLogin(page, fixture, fixture.other);
  const status = await page.request.get(fixture.origin + api + '/status/' + correlation.operation);
  expect(status.status()).toBe(404);
  const combined = await page.request.get(fixture.origin + api + '/view/outlet?operation=' + correlation.operation);
  expect((await combined.json()).operation).toBeNull();
  expect((await page.request.get(fixture.origin + '/api/v1/power')).ok()).toBe(true);
  const returnLink = page.getByRole('link', { name: /Demo PDU A \/ o1/i });
  await expect(returnLink).toHaveAttribute('href', '/power#strip-a/o1');
  await returnLink.click();
  await expect(page).toHaveURL(/\/power#strip-a\/o1$/);
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
  await expect(page.getByRole('status')).toHaveCount(0);
  expect(await page.evaluate((key) => sessionStorage.getItem(key), fenceKey)).toBeNull();

  await replaceLogin(page, fixture, fixture.operator);
  expect(await fixture.command('settle', await operatorCookie(page))).toEqual({ handoffs: 1, effects: 1 });
  const session = await page.request.get(fixture.origin + '/auth/session');
  const result = await page.request.post(fixture.origin + api + '/reconcile', {
    headers: { Origin: fixture.origin, 'X-CSRF-Token': (await session.json()).csrf_token },
    data: { operation: correlation.operation },
  });
  expect(await result.json()).toEqual({ outcome: 'reconciled' });
  const completed = await page.request.get(fixture.origin + api + '/status/' + correlation.operation);
  expect((await completed.json()).outcome).toBe('reconciled');
  await page.evaluate(({ key, value }) => sessionStorage.setItem(key, JSON.stringify(value)),
    { key: fenceKey, value: correlation });
  await page.reload();
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
  expect(await fixture.command('poll')).toEqual({ handoffs: 1, effects: 1 });
  await page.getByRole('button', { name: 'Refresh synthetic view' }).click();
  await expect(page.getByRole('status')).toHaveText('Outcome: reconciled');
  await expect(page.getByLabel('Synthetic observation')).toContainText('Current · off');
  await expectSource(page, 'Demo PDU A', 'current');
  await replaceLogin(page, fixture, fixture.other);
  const denied = await page.request.get(fixture.origin + api + '/status/' + correlation.operation);
  expect(denied.status()).toBe(404);
  const completedView = await page.request.get(fixture.origin + api + '/view/outlet?operation=' + correlation.operation);
  expect((await completedView.json()).operation).toBeNull();
  expect(submits).toBe(1);
});

test('keeps an unreceived confirmation pending until the host stops it', async ({ page, fixture }) => {
  await login(page, fixture);
  await showPreview(page);
  let submits = 0;
  await page.route('**' + api + '/confirm', async (route) => {
    submits++;
    await route.abort();
  });
  await page.getByRole('button', { name: 'Confirm', exact: true }).click();
  await expect(page.getByRole('status')).toHaveText('Outcome pending');
  expect(await fixture.command('stop')).toEqual({ handoffs: 0, effects: 0 });
  const node = page.getByRole('link', { name: /Dual-fed node \/ ps1/i }).first();
  await node.click();
  await expect(page).toHaveURL(/\/nodes\/compute$/);
  await expect(page.getByRole('status')).toHaveText('Outcome: no-attempt');
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
  expect(await fixture.command('poll')).toEqual({ handoffs: 0, effects: 0 });
  await page.getByRole('button', { name: 'Refresh synthetic view' }).click();
  await expect(page.getByLabel('Synthetic observation')).toContainText('Current · on');
  expect(submits).toBe(1);
});

test('keeps the waiting tab pending after the copied journal loses the operation', async ({ page, fixture }) => {
  await login(page, fixture);
  expect(await fixture.command('poll-port')).toEqual({ handoffs: 0, effects: 0 });
  await page.goto(fixture.origin + '/networking');
  await expect(page.getByLabel('Synthetic observation')).toContainText('Current · enabled');
  await expectSource(page, 'Demo switch', 'current');
  await expect(page.getByRole('row').filter({ has: page.locator('[id="fabric/p3"]') }).getByText('Up', { exact: true }))
    .toBeVisible();
  await page.goto(fixture.origin + '/power');
  await fixture.command('snapshot');
  await fixture.command('defer');
  await showPreview(page);
  let submits = 0;
  const delivered = barrier();
  await page.route('**' + api + '/confirm', async (route) => {
    submits++;
    try {
      const response = await route.fetch({ maxRetries: 0 });
      expect(await response.json()).toEqual({ outcome: 'held' });
      await route.abort();
    } finally {
      delivered.release();
    }
  });
  await page.getByRole('button', { name: 'Confirm', exact: true }).click();
  await delivered.reached;
  await expect(page.getByRole('status')).toHaveText('Outcome pending');
  await page.goto('about:blank');
  const copy = await fixture.command('rollback');
  expect(copy.handoffs).toBe(1);
  expect(copy.effects).toBe(0);
  if (!copy.password) throw new Error('Missing synthetic re-enrollment');
  await replaceLogin(page, fixture, { username: fixture.operator.username, password: copy.password });
  await page.goto(fixture.origin + '/networking');
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · enabled');
  await expectSource(page, 'Demo switch', 'historical');
  await page.goto(fixture.origin + '/power');
  await expect(page.getByRole('status')).toHaveText('Outcome pending');
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · on');
  expect(await fixture.command('recover')).toEqual({ handoffs: 1, effects: 1 });
  expect(await fixture.command('poll')).toEqual({ handoffs: 1, effects: 1 });
  const { operation } = await page.evaluate((key) => JSON.parse(sessionStorage.getItem(key) ?? '{}'), fenceKey);
  const response = await page.request.get(fixture.origin + api + '/view/outlet?operation=' + operation);
  const combined = await response.json();
  expect(combined.operation.outcome).toBe('unknown');
  expect(combined.observation).toMatchObject({ state: 'off', quality: 'current' });
  await page.getByRole('button', { name: 'Refresh synthetic view' }).click();
  await expect(page.getByLabel('Synthetic observation')).toContainText('Historical · off');
  await expect(page.getByRole('status')).toHaveText('Outcome pending');
  expect(submits).toBe(1);
});

test('refuses a mismatched preview without submitting a confirmation', async ({ page, fixture }) => {
  await login(page, fixture);
  await page.goto(fixture.origin + '/networking');
  await expect(page.getByRole('heading', { name: 'Networking' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Preview synthetic action' })).toHaveCount(0);
  await expect(page.getByLabel('Synthetic observation')).toHaveText('Unavailable');
  await expectSource(page, 'Demo switch', 'unavailable');
  await fixture.command('arm-port', await operatorCookie(page));
  await page.goto(fixture.origin + '/power');
  await page.getByRole('button', { name: 'Preview synthetic action' }).click();
  await expect(page.getByRole('alert')).toHaveText('Synthetic preview unavailable');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(await fixture.command('stop')).toEqual({ handoffs: 0, effects: 0 });
});
