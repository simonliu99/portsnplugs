import { expect, type Locator, type Page } from '@playwright/test';
import type { Schema } from '../src/api';
import { signIn, test } from './fixtures';

const nodePath = '/nodes/compute';
const sourcesRead = '/api/v1/sources';
const inventoryNavigation = { name: 'Inventory', exact: true };

async function holdRead(page: Page, path: string) {
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(path, async (route) => {
    await held;
    await route.continue();
  }, { times: 1 });
  return release;
}

async function loadedTable(scope: Locator, name: string, column: string, cell: string | RegExp) {
  const fixtureCell = { name: cell, exact: true };
  await expect(scope.getByRole('cell', fixtureCell), `${name} fixture row`).toBeVisible();
  const table = scope.getByRole('table', { name, exact: true });
  await expect(table.getByRole('columnheader', { name: column, exact: true })).toHaveAttribute('scope', 'col');
  await expect(table.getByRole('cell', fixtureCell)).toBeVisible();
  await expect(table).toHaveAttribute('data-slot', 'table');
  await expect(table.locator('..')).toHaveAttribute('data-slot', 'table-container');
  return table;
}

function region(scope: Page | Locator, name: string) {
  return scope.getByRole('region', { name, exact: true });
}

test('names populated dashboard tables', async ({ page, fixtureServer }) => {
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
  const main = page.getByRole('main');
  await loadedTable(region(main, 'Demo switch'), 'Demo switch ports', 'Port', 'p3');

  await page.goto('/nodes');
  await loadedTable(main, 'Nodes', 'Node', 'Dual-fed node');
  await page.goto(nodePath);
  await loadedTable(region(main, 'Metrics'), 'Filesystems', 'Mount', '/');
  await loadedTable(region(region(main, 'Networking'), 'Demo switch'), 'Demo switch ports', 'Port', 'p3');

  for (const path of [nodePath, '/power']) {
    if (path === '/power') await page.goto(path);
    const power = path === nodePath ? region(main, 'Power') : main;
    for (const name of ['Demo PDU A', 'Demo PDU B']) {
      await test.step(`${path} ${name}`, async () => {
        const panel = region(power, name);
        await expect(panel.getByRole('cell', { name: 'o1', exact: true })).toBeVisible();
        await expect(panel.locator('caption')).toHaveText('Bank b1');
        await expect(panel.locator('caption')).toBeVisible();
        await loadedTable(panel, 'Bank b1', 'Outlet', 'o1');
      });
    }
  }

  await page.goto('/sources');
  await loadedTable(main, 'Sources', 'Source', /^source-switch(?: |$)/);
});

test('names the busy Nodes table until the real data loads', async ({ page, fixtureServer }) => {
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
  const release = await holdRead(page, '/api/v1/nodes');
  const main = page.getByRole('main');
  try {
    await page.goto('/nodes');
    await expect(main.getByRole('heading', { name: 'Nodes', level: 1 })).toBeVisible();
    await expect(main.getByRole('table', { name: 'Nodes', exact: true })).toHaveAttribute('aria-busy', 'true');
  } finally {
    release();
  }
  await loadedTable(main, 'Nodes', 'Node', 'Dual-fed node');
});

async function verifySignInScreen(page: Page) {
  const main = page.getByRole('main');
  await expect(main).toHaveCount(1);
  await expect(main.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(main.getByLabel('Username', { exact: true })).toBeVisible();
  await expect(main.getByLabel('Password', { exact: true })).toBeVisible();
}

test('sets titles across dashboard and session screens', async ({ page, fixtureServer }) => {
  const release = await holdRead(page, '/auth/session');
  try {
    await page.goto('/');
    await expect(page.getByRole('status', { name: 'Checking session' })).toBeVisible();
    await expect(page).toHaveTitle('Ports and Plugs');
  } finally {
    release();
  }
  await verifySignInScreen(page);
  await expect(page).toHaveTitle('Sign in | Ports and Plugs');
  const { username, password } = fixtureServer.accounts.viewer;
  await page.getByLabel('Username', { exact: true }).fill(username);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  const screens = [
    { path: '/', title: 'Networking', heading: 'Networking' },
    { path: '/networking', title: 'Networking', heading: 'Networking' },
    { path: '/power', title: 'Power', heading: 'Power' },
    { path: '/nodes', title: 'Nodes', heading: 'Nodes' },
    { path: nodePath, title: 'Node details', heading: 'Dual-fed node' },
    { path: '/nodes/absent', title: 'Node details', heading: 'Node', notice: 'Node not found' },
    { path: '/sources', title: 'Sources', heading: 'Sources' },
    { path: '/audit', title: 'Audit', heading: 'Audit', notice: 'Access denied. Audit history requires editor access.' },
    { path: '/settings', title: 'Settings', heading: 'Settings', notice: 'Access denied. Settings requires editor access.' },
  ];
  for (const { path, title, heading, notice } of screens) {
    await test.step(path, async () => {
      if (path !== '/') expect((await page.goto(path))?.status()).toBe(200);
      await expect(page.getByRole('heading', { name: heading, level: 1, exact: true })).toBeVisible();
      const main = page.getByRole('main');
      await expect(main).toHaveCount(1);
      await expect(main.getByRole('heading', { name: heading, level: 1, exact: true })).toBeVisible();
      const navigation = page.getByRole('navigation', inventoryNavigation);
      await expect(navigation).toHaveCount(1);
      await expect(navigation).toBeVisible();
      if (notice) await expect(main.getByText(notice, { exact: true })).toBeVisible();
      await expect(page).toHaveTitle(`${title} | Ports and Plugs`);
    });
  }
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await verifySignInScreen(page);
  await expect(page).toHaveTitle('Sign in | Ports and Plugs');
});

test('sets the setup screen title', async ({ page, fixtureServer }) => {
  await forwardRead<Schema['SetupStatus']>(page, '/auth/setup', (status) => {
    expect(status.required).toBe(false);
    return { required: true };
  });
  const [session] = await Promise.all([
    page.waitForResponse((response) =>
      response.url() === fixtureServer.origin + '/auth/session' && response.request().method() === 'GET'),
    page.goto('/'),
  ]);
  expect(session.status()).toBe(401);
  await expect(page.getByRole('heading', { name: 'Set up Ports and Plugs' })).toBeVisible();
  const main = page.getByRole('main');
  await expect(main).toHaveCount(1);
  for (const label of ['Setup code', 'Username', 'Password', 'Confirm password']) {
    await expect(main.getByLabel(label, { exact: true })).toBeVisible();
  }
  await expect(main.getByRole('button', { name: 'Create account' })).toBeVisible();
  await expect(page).toHaveTitle('Setup | Ports and Plugs');
});

for (const { title, width, height } of [
  { title: 'on desktop', width: 1280, height: 720 },
  { title: 'on narrow screens', width: 390, height: 844 },
]) {
  test(`skips navigation ${title}`, async ({ page, fixtureServer }) => {
    await page.setViewportSize({ width, height });
    await signIn(page, '/power', fixtureServer.accounts.viewer);
    await page.goto('/networking');
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { name: 'Networking', level: 1 })).toBeVisible();
    const initial = await main.boundingBox();
    expect(initial).not.toBeNull();
    const link = page.getByRole('link', { name: 'Skip to main content', exact: true });
    await page.keyboard.press('Tab');
    await expect(link).toBeFocused();
    await expect(link).toBeInViewport({ ratio: 1 });
    const focused = await main.boundingBox();
    expect(focused, 'Focusing the skip link preserves the main layout').toMatchObject({
      x: initial?.x, y: initial?.y, width: initial?.width,
    });
    const navigation = page.getByRole('navigation', inventoryNavigation);
    const navElement = await navigation.elementHandle();
    try {
      expect(await link.evaluate((anchor, nav) => Boolean(anchor.compareDocumentPosition(nav) &
        Node.DOCUMENT_POSITION_FOLLOWING), navElement)).toBe(true);
    } finally {
      await navElement.dispose();
    }
    await expect(link).toHaveAttribute('data-slot', 'button');
    await page.keyboard.press('Enter');
    await expect(main).toBeFocused();
    expect(await main.evaluate((element) => element.matches(':target'))).toBe(true);
    await page.keyboard.press('Tab');
    await expect(main.locator(':focus')).toHaveCount(1);
    expect(await main.evaluate((element) => element.matches(':target'))).toBe(true);
    expect(await main.evaluate((element) => getComputedStyle(element).outlineStyle)).toBe('none');

    if (title === 'on desktop') {
      await page.goto('/networking#fabric/p3');
      await expect(main.getByRole('cell', { name: 'p3', exact: true })).toBeVisible();
      const port = main.locator('[id="fabric/p3"]');
      expect(await port.evaluate((element) => getComputedStyle(element).outlineStyle)).toBe('solid');
    }
  });
}

async function forwardRead<T>(page: Page, path: string, update: (data: T) => T) {
  await page.route(path, async (route) => {
    if (route.request().method() !== 'GET') return route.fallback();
    const response = await route.fetch();
    expect(response.status(), `${path} fixture response`).toBe(200);
    await route.fulfill({ response, json: update(await response.json() as T) });
  });
}

function fixtureSource(data: Schema['Sources']) {
  const source = data.sources.find(({ id }) => id === 'source-switch');
  if (!source) throw new Error('The demo switch observation is missing');
  return source;
}

function sourceRow(page: Page, id: string) {
  return page.getByRole('main').getByRole('table', { name: 'Sources', exact: true }).getByRole('row')
    .filter({ has: page.getByRole('cell', { name: id, exact: true }) });
}

test('shows each observation quality without relying on color', async ({ page, fixtureServer }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ forcedColors: 'active' });
  const cases = [
    ['fresh', 'Fresh', 'circle-check'],
    ['stale', 'Stale', 'clock'],
    ['unknown', 'Unknown', 'circle-help'],
    ['uncertain', 'Time uncertain', 'circle-alert'],
    ['mismatch', 'Identity mismatch', 'shield-x'],
  ] as const;
  await forwardRead<Schema['Sources']>(page, sourcesRead, (data) => {
    const source = fixtureSource(data);
    const sources = cases.map(([quality]) => ({
      ...source, id: `quality-${quality}`, quality, provenance: null, reason: `Synthetic ${quality} reason`,
    }));
    return { ...data, sources };
  });
  await signIn(page, '/sources', fixtureServer.accounts.viewer);
  expect(await page.evaluate(() => matchMedia('(forced-colors: active)').matches)).toBe(true);
  for (const [quality, label, shape] of cases) {
    await test.step(quality, async () => {
      const row = sourceRow(page, `quality-${quality}`);
      await expect(row.getByRole('cell', { name: `quality-${quality}`, exact: true })).toBeVisible();
      const reason = `Synthetic ${quality} reason`;
      const cell = row.getByRole('cell').nth(3);
      await expect(cell.getByText(label, { exact: true })).toBeVisible();
      const icon = cell.locator('svg');
      await expect(icon).toHaveClass(new RegExp(`\\blucide-${shape}\\b`));
      await expect(icon).toHaveAttribute('aria-hidden', 'true');
      await expect(cell.getByText(reason, { exact: true })).toBeVisible();
    });
  }
});

const known = { label: '2 minutes ago', utc: 'Dec 5, 2026, 12:03:00 PM UTC', wire: '2026-12-05T12:03:00.000Z' };
const future = { label: 'Future timestamp', utc: 'Dec 5, 2026, 12:07:00 PM UTC', wire: '2026-12-05T12:07:00Z' };
type ExpectedTime = { label: string; utc: string; wire: string } | { label: 'Unknown'; wire: null };
const unknownTime: ExpectedTime = { label: 'Unknown', wire: null };

async function expectTime(field: Locator, expected: ExpectedTime) {
  const time = field.locator('time');
  if (expected.wire === null) {
    await expect(field).toHaveText(expected.label);
    await expect(time).toHaveCount(0);
  } else {
    await expect(time).toHaveText(`${expected.label} · ${expected.utc}`);
    await expect(time).toHaveAttribute('datetime', expected.wire);
    await expect(time.getByText(expected.utc, { exact: true })).toBeVisible();
  }
}

function observationTimes(
  observation: Schema['SourceState'] | null | undefined,
  [sample, collected, attempt]: readonly ExpectedTime[],
) {
  if (!observation) throw new Error('The demo observation binding is missing');
  return { ...observation, quality: 'fresh' as const, sample_at: sample.wire,
    collected_at: collected.wire, last_attempt_at: attempt.wire };
}

function withObservation<T extends { asset: { id: string }; observation: Schema['SourceState'] | null }>(
  devices: T[], id: string, times: readonly ExpectedTime[],
) {
  expect(devices.some(({ asset }) => asset.id === id), `${id} fixture asset`).toBe(true);
  return devices.map((device) => device.asset.id === id
    ? { ...device, observation: observationTimes(device.observation, times) }
    : device);
}

test.describe('fixed observation clock', () => {
  test.use({ timezoneId: 'America/Los_Angeles' });

  test('shows known, missing and future observation times', async ({ page, fixtureServer }) => {
    const fixed = '2026-12-05T12:05:00Z';
    await page.clock.setFixedTime(new Date(fixed));
    const later = { label: 'Just now', utc: 'Dec 5, 2026, 12:05:30 PM UTC', wire: '2026-12-05T12:05:30Z' };
    const futureBoundary = { label: 'Just now', utc: 'Dec 5, 2026, 12:06:00 PM UTC', wire: '2026-12-05T12:06:00Z' };
    const equal = { label: 'Just now', utc: 'Dec 5, 2026, 12:05:00 PM UTC', wire: fixed };
    const hour = { label: '1 hour ago', utc: 'Dec 5, 2026, 11:05:00 AM UTC', wire: '2026-12-05T11:05:00Z' };
    const day = { label: '1 day ago', utc: 'Dec 4, 2026, 12:05:00 PM UTC', wire: '2026-12-04T12:05:00Z' };
    const second = { label: 'Just now', utc: 'Dec 5, 2026, 12:04:01 PM UTC', wire: '2026-12-05T12:04:01Z' };
    const atMinute = { label: '1 minute ago', utc: 'Dec 5, 2026, 12:04:00 PM UTC', wire: '2026-12-05T12:04:00Z' };
    const rows: { id: string; attempt: ExpectedTime; success: ExpectedTime; invalidSuccess?: string }[] = [
      { id: 'past-first', attempt: known, success: unknownTime },
      { id: 'future-second', attempt: unknownTime, success: future },
      { id: 'future-first', attempt: future, success: known },
      { id: 'clock-tolerance', attempt: later, success: futureBoundary },
      { id: 'clock-equality', attempt: equal, success: hour },
      { id: 'largest-unit', attempt: day, success: atMinute },
      { id: 'under-minute', attempt: second, success: unknownTime, invalidSuccess: 'invalid' },
    ];
    await forwardRead<Schema['Sources']>(page, sourcesRead, (data) => {
      const source = fixtureSource(data);
      const sources = rows.map(({ id, attempt, success, invalidSuccess }) => ({
        ...source, id, provenance: null, last_attempt_at: attempt.wire, collected_at: invalidSuccess ?? success.wire,
      }));
      return { ...data, sources };
    });

    const switchTimes = [known, unknownTime, future] as const;
    const pduTimes = [future, known, unknownTime] as const;
    const upsTimes = [unknownTime, future, known] as const;
    const nodeTimes = [known, future, unknownTime] as const;
    await forwardRead<Schema['Networking']>(page, '/api/v1/networking', (data) => ({
      ...data, switches: withObservation(data.switches, 'fabric', switchTimes),
    }));
    await forwardRead<Schema['Power']>(page, '/api/v1/power', (data) => ({
      ...data, pdus: withObservation(data.pdus, 'strip-a', pduTimes),
      ups: withObservation(data.ups, 'standby', upsTimes),
    }));
    await forwardRead<Schema['NodeDetail']>(page, '/api/v1' + nodePath, (data) => {
      expect(data.node.asset.id).toBe('compute');
      return { ...data, node: { ...data.node, observation: observationTimes(data.node.observation, nodeTimes) } };
    });

    await signIn(page, '/sources', fixtureServer.accounts.viewer);
    for (const { id, attempt, success } of rows) {
      const row = sourceRow(page, id);
      await test.step(`${id} Last attempt`, () => expectTime(row.getByRole('cell').nth(4), attempt));
      await test.step(`${id} Last success`, () => expectTime(row.getByRole('cell').nth(5), success));
    }

    for (const { path, name, times } of [
      { path: '/networking', name: 'Demo switch', times: switchTimes },
      { path: '/power', name: 'Demo PDU A', times: pduTimes },
      { path: '/power', name: 'Demo UPS', times: upsTimes },
      { path: nodePath, name: 'Metrics', times: nodeTimes },
    ]) {
      if (new URL(page.url()).pathname !== path) await page.goto(path);
      const panel = region(page.getByRole('main'), name);
      await expect(panel.getByRole('heading', { name, exact: true })).toBeVisible();
      await expect(panel.getByText('Fresh', { exact: true })).toBeVisible();
      for (const [index, label] of ['Sample', 'Collected', 'Last attempt'].entries()) {
        const field = panel.getByText(label, { exact: true }).locator('xpath=following-sibling::dd[1]');
        await test.step(`${name} ${label}`, () => expectTime(field, times[index]));
      }
    }
  });
});
