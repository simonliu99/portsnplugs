import { expect, type Page } from '@playwright/test';
import type { Schema } from '../src/api';
import { signIn, test } from './fixtures';

test.use({ seeded: false });

function auditResponse(page: Page, trigger: () => Promise<unknown>) {
  return Promise.all([
    page.waitForResponse((reply) => new URL(reply.url()).pathname === '/api/v1/audit'),
    trigger(),
  ]).then(([reply]) => reply);
}

function createAsset(page: Page, kind: 'node' | 'switch' | 'pdu' | 'ups', name: string, managementAddress?: string) {
  return page.evaluate(async ({ kind, name, managementAddress }) => {
    const headers = { cache: 'no-store' as const };
    const session = await fetch('/auth/session', headers);
    const { csrf_token } = await session.json() as { csrf_token: string };
    const inventory = await fetch('/api/v1/inventory', headers);
    const etag = inventory.headers.get('etag');
    if (!etag) throw new Error('The inventory ETag is required');
    const created = await fetch('/api/v1/inventory/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token, 'If-Match': etag },
      body: JSON.stringify({ kind, name, management_address: managementAddress }),
    });
    if (created.status !== 201) throw new Error('The audit fixture asset could not be created');
    const { id } = await created.json() as { id: string };
    return { asset: id, csrf: csrf_token };
  }, { kind, name, managementAddress });
}

test.describe('seeded viewer', () => {
  test.use({ seeded: true });

  test('denies a viewer who navigates directly to Audit', async ({ page, fixtureServer }) => {
    const response = await page.request.get('/api/v1/audit');
    expect(response.status()).toBe(401);
    await signIn(page, '/networking', fixtureServer.accounts.viewer);
    await expect(page.getByRole('heading', { name: 'Networking', level: 1 })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Demo switch', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Audit', exact: true })).toHaveCount(0);
    await expect(page.getByRole('link', { name: /View audit history/, includeHidden: true })).toHaveCount(0);

    const direct = await page.goto('/audit');
    expect(direct?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Audit', level: 1 })).toBeVisible();
    await expect(page.getByText('Access denied. Audit history requires editor access.')).toBeVisible();
    expect((await page.request.get('/api/v1/audit')).status()).toBe(403);
    await expect(page.getByRole('table')).toHaveCount(0);
  });
});

test('opens audit history from an asset and restores its filter on reload', async ({ page, fixtureServer }) => {
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  const fixtures = [
    { kind: 'node', name: 'Audit link node', path: '/nodes' },
    { kind: 'pdu', name: 'Audit link PDU', path: '/power' },
    { kind: 'ups', name: 'Audit link UPS', path: '/power' },
    { kind: 'switch', name: 'Audit link switch', path: '/networking' },
  ] as const;
  const assets = [];
  for (const fixture of fixtures) assets.push(await createAsset(page, fixture.kind, fixture.name));

  for (const [index, { path, name }] of fixtures.entries()) {
    await page.goto(path);
    await page.getByText('Manage assets and components', { exact: true }).click();
    const link = page.getByRole('link', { name: 'View audit history for ' + name, exact: true });
    await expect(link).toHaveAttribute('href', '/audit?asset_id=' + assets[index].asset);
  }

  const selected = assets[3].asset;
  const matching = page.getByRole('row').filter({ hasText: selected });
  const other = page.getByRole('row').filter({ hasText: assets[0].asset });
  const first = await auditResponse(page, () => page.getByRole('link', { name: 'View audit history for Audit link switch' }).click());
  expect(first.status()).toBe(200);
  expect(new URL(first.url()).searchParams.get('asset_id')).toBe(selected);
  await expect(page.getByLabel('Asset ID')).toHaveValue(selected);
  await expect(matching).toBeVisible();
  await expect(other).toHaveCount(0);

  const reloaded = await auditResponse(page, () => page.reload());
  expect(reloaded.status()).toBe(200);
  expect(new URL(reloaded.url()).searchParams.get('asset_id')).toBe(selected);
  await expect(page.getByLabel('Asset ID')).toHaveValue(selected);
  await expect(matching).toBeVisible();
  await expect(other).toHaveCount(0);

  const invalid = await auditResponse(page, () => page.goto('/audit?asset_id=Invalid%20ID'));
  expect(invalid.status()).toBe(200);
  expect(new URL(invalid.url()).searchParams.has('asset_id')).toBe(false);
  await expect(page.getByLabel('Asset ID')).toHaveValue('');
  await expect(matching).toBeVisible();
  await expect(other).toBeVisible();
});

test('shows filtered changes to an editor and clears them when the session ends', async ({
  page, context, fixtureServer,
}) => {
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  const address = 'synthetic-address-canary.invalid';
  const { asset, csrf } = await createAsset(page, 'switch', 'Audit fixture switch', address);
  const sessionCookie = (await context.cookies()).find(({ name }) => name === '__Host-pp-session');
  expect(sessionCookie?.value).toBeTruthy();

  await page.getByRole('link', { name: 'Audit', exact: true }).click();
  await expect(page).toHaveTitle('Audit | Ports and Plugs');
  const change = page.getByRole('table', { name: 'Audit events', exact: true }).getByRole('row')
    .filter({ has: page.getByText('Asset created', { exact: true }) });
  await expect(change).toBeVisible();
  await expect(change).toContainText(asset);
  await expect(change.locator('time')).toHaveAttribute('datetime', /Z$/);
  await expect(change.locator('time')).toHaveText(/^[A-Z][a-z]{2} \d{1,2}, \d{4}, \d{1,2}:\d{2}:\d{2} [AP]M UTC$/);
  await change.getByText('Details', { exact: true }).click();
  await expect(change.getByText('Audit fixture switch', { exact: true })).toBeVisible();
  await expect(change.locator('dl div').filter({ has: page.locator('dt').filter({ hasText: /^Management address on file$/ }) })
    .locator('dd')).toHaveText('true');
  await expect(change.locator('dl div').filter({ has: page.getByText('Kind', { exact: true }) })
    .locator('dd')).toHaveText('switch');

  const surface = page.getByRole('main');
  const serialized = await (await page.request.get('/api/v1/audit')).text();
  for (const secret of [editor.password, address, csrf, sessionCookie?.value ?? '']) {
    expect(serialized).not.toContain(secret);
    await expect(surface).not.toContainText(secret);
  }

  await change.getByRole('button', { name: editor.username, exact: true }).click();
  await expect(page.getByRole('button', { name: 'Clear actor filter for ' + editor.username })).toBeVisible();
  await expect(page.getByText('Signed in', { exact: true })).toBeVisible();
  await expect(page.getByText('Account created', { exact: true })).toHaveCount(0);
  await page.getByLabel('Asset ID').fill(asset);
  await page.getByRole('button', { name: 'Filter by asset' }).click();
  await expect(change).toBeVisible();
  await expect(page.getByText('Signed in', { exact: true })).toHaveCount(0);
  await page.getByLabel('Asset ID').fill('unrecorded-fixture-asset');
  await page.getByRole('button', { name: 'Filter by asset' }).click();
  await expect(page.getByText('No matching events', { exact: true })).toBeVisible();
  await page.getByLabel('Asset ID').fill(asset);
  await page.getByRole('button', { name: 'Filter by asset' }).click();
  await expect(change).toBeVisible();
  await expect(page).toHaveURL('/audit?asset_id=' + asset);
  await page.getByLabel('Asset ID').fill('');
  const actorOnly = await auditResponse(page, () => page.getByRole('button', { name: 'Filter by asset' }).click());
  expect(actorOnly.status()).toBe(200);
  const actorQuery = new URL(actorOnly.url()).searchParams;
  expect(actorQuery.get('actor_kind')).toBe('account');
  expect(actorQuery.has('asset_id')).toBe(false);
  await expect(change).toBeVisible();
  await expect(page).toHaveURL('/audit');
  const unfiltered = await auditResponse(page, () => page.reload());
  expect(unfiltered.status()).toBe(200);
  expect(new URL(unfiltered.url()).search).toBe('');
  await expect(page.getByLabel('Asset ID')).toHaveValue('');
  await expect(change).toBeVisible();
  await expect(page.getByText('Signed in', { exact: true })).toBeVisible();

  const another = await context.newPage();
  try {
    await another.goto('/networking');
    await another.getByRole('button', { name: 'Sign out', exact: true }).click();
    await expect(another.getByLabel('Username')).toBeVisible();
    const denied = await auditResponse(page, () => page.getByRole('button', { name: 'Refresh' }).click());
    expect(denied.status()).toBe(401);
    await expect(page.getByLabel('Username')).toBeVisible();
    await expect(change).toHaveCount(0);
  } finally {
    await another.close();
  }

  await signIn(page, '/audit', editor);
  await expect(change).toBeVisible();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByLabel('Username')).toBeVisible();
  await expect(change).toHaveCount(0);
});

test.describe('mixed audit history', () => {
  test.use({ mixedAudit: true });

  test('shows an unavailable event and keeps filters while paging', async ({ page, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    await signIn(page, '/networking', editor);
    const assetId = 'fabric';
    const assetSearch = '?asset_id=' + assetId;
    const read = async (trigger: () => Promise<unknown>, expected: Record<string, string>) => {
      const reply = await auditResponse(page, trigger);
      expect(reply.status()).toBe(200);
      expect(Object.fromEntries(new URL(reply.url()).searchParams)).toEqual(expected);
      const raw = await reply.text();
      expect(raw).not.toContain('synthetic-mixed-canary');
      return JSON.parse(raw) as Schema['AuditPage'];
    };
    const older = page.getByRole('button', { name: 'Older events', exact: true });
    const newest = page.getByRole('button', { name: 'Newest events', exact: true });
    const rows = page.locator('table tbody').getByRole('row');
    const placeholder = page.getByText('Event unavailable', { exact: true });
    const seeded = page.getByText('Inventory seeded', { exact: true });
    const first = await read(() => page.goto('/audit' + assetSearch), { asset_id: assetId });
    expect(first.events).toHaveLength(25);
    const marker = first.events[24];
    expect(marker).toEqual({ id: expect.any(Number), action: 'unavailable' });
    expect(first.next_cursor).toBe(marker.id);
    await expect(rows).toHaveCount(25);
    await expect(rows.first().getByText('Asset updated', { exact: true })).toBeVisible();
    await expect(rows.first().locator('time')).toHaveAttribute('datetime', /Z$/);
    await expect(rows.last().getByRole('cell').nth(1)).toHaveText('Event unavailable');
    await expect(rows.last().getByRole('button')).toHaveCount(0);
    await expect(rows.last().locator('details, time')).toHaveCount(0);
    await expect(page.getByRole('main')).not.toContainText('synthetic-mixed-canary');
    await expect(seeded).toHaveCount(0);

    const cursor = String(marker.id);
    const old = await read(() => older.click(), { asset_id: assetId, cursor });
    expect(old.events).toHaveLength(1);
    const [seed] = old.events;
    if (seed.action !== 'seed' || seed.actor.id === null) throw new Error('Expected the seed and its host actor');
    expect(seed.id).toBeLessThan(marker.id);
    expect(old.next_cursor).toBeNull();
    await expect(seeded).toBeVisible();
    await expect(placeholder).toHaveCount(0);
    const seedRow = rows.filter({ has: seeded });
    await seedRow.getByText('Details', { exact: true }).click();
    await expect(seedRow.locator('dl div').filter({ has: page.getByText('Inventory revision', { exact: true }) })
      .locator('dd')).toHaveText('dual-002');

    const filtered = { asset_id: assetId, actor_kind: 'host', actor_id: seed.actor.id };
    const actor = seedRow.getByRole('button', { name: 'browser-fixture', exact: true });
    const actorPage = await read(() => actor.click(), filtered);
    expect(actorPage).toEqual(first);
    expect(new URL(page.url()).search).toBe(assetSearch);
    await expect(placeholder).toBeVisible();
    expect(await read(() => older.click(), { ...filtered, cursor })).toEqual(old);
    expect(new URL(page.url()).search).toBe(assetSearch);
    await expect(seeded).toBeVisible();
    expect(await read(() => newest.click(), filtered)).toEqual(first);
    await expect(placeholder).toBeVisible();

    expect(await read(() => older.click(), { ...filtered, cursor })).toEqual(old);
    await expect(seeded).toBeVisible();
    await page.getByLabel('Asset ID').fill('standby');
    expect(await read(() => page.getByRole('button', { name: 'Filter by asset' }).click(), {
      ...filtered, asset_id: 'standby',
    })).toEqual(old);
    await expect(page).toHaveURL('/audit?asset_id=standby');
    await expect(newest).toHaveCount(0);
    await expect(seeded).toBeVisible();
  });
});

test('opens More on a narrow screen', async ({ page, fixtureServer }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  const navigation = page.locator('nav[aria-label="Inventory"] >> visible=true');
  await expect(navigation.getByRole('link')).toHaveCount(4);
  await expect(page.locator('aside[aria-label="Ports and Plugs"]')).toBeHidden();
  const more = page.getByRole('button', { name: 'More', exact: true });
  await expect(more).toHaveAttribute('aria-expanded', 'false');
  await more.click();

  const dialog = page.getByRole('dialog', { name: 'More', exact: true });
  await expect(dialog.getByRole('link', { name: 'Ports and Plugs', exact: true })).toBeVisible();
  await expect(dialog.getByRole('navigation', { name: 'Inventory' }).getByRole('link')).toHaveCount(7);
  await expect(dialog.getByRole('link', { name: 'Accounts', exact: true })).toBeVisible();
  await expect(dialog.getByRole('link', { name: 'Audit', exact: true })).toBeVisible();
  await expect(dialog.getByRole('link', { name: 'Settings', exact: true })).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Close', exact: true })).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(more).toBeFocused();
  await expect(more).toHaveAttribute('aria-expanded', 'false');

  await more.click();
  await dialog.getByRole('link', { name: 'Audit', exact: true }).click();
  await expect(page).toHaveURL(/\/audit$/);
  await expect(page.getByRole('heading', { name: 'Audit', level: 1 })).toBeVisible();
});
