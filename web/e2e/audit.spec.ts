import { expect } from '@playwright/test';
import { signIn, test } from './fixtures';

test.use({ seeded: false });

test('denies a viewer who navigates directly to Audit', async ({ page, fixtureServer }) => {
  const response = await page.request.get('/api/v1/audit');
  expect(response.status()).toBe(401);
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
  await expect(page.getByRole('heading', { name: 'Networking', level: 1 })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Audit', exact: true })).toHaveCount(0);

  const direct = await page.goto('/audit');
  expect(direct?.status()).toBe(200);
  await expect(page.getByRole('heading', { name: 'Audit', level: 1 })).toBeVisible();
  await expect(page.getByText('Access denied. Audit history requires editor access.')).toBeVisible();
  expect((await page.request.get('/api/v1/audit')).status()).toBe(403);
  await expect(page.getByRole('table', { name: 'Audit events' })).toHaveCount(0);
});

test('shows filtered changes to an editor and clears them when the session ends', async ({
  page, context, fixtureServer,
}) => {
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);

  const address = 'synthetic-address-canary.invalid';
  const { asset, csrf } = await page.evaluate(async (managementAddress) => {
    const headers = { cache: 'no-store' as const };
    const session = await fetch('/auth/session', headers);
    const { csrf_token } = await session.json() as { csrf_token: string };
    const inventory = await fetch('/api/v1/inventory', headers);
    const etag = inventory.headers.get('etag');
    if (!etag) throw new Error('The inventory ETag is required');
    const created = await fetch('/api/v1/inventory/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token, 'If-Match': etag },
      body: JSON.stringify({ kind: 'switch', name: 'Audit fixture switch', management_address: managementAddress }),
    });
    if (created.status !== 201) throw new Error('The audit fixture asset could not be created');
    const { id } = await created.json() as { id: string };
    return { asset: id, csrf: csrf_token };
  }, address);
  const sessionCookie = (await context.cookies()).find(({ name }) => name === '__Host-pp-session');
  expect(sessionCookie?.value).toBeTruthy();

  await page.getByRole('link', { name: 'Audit', exact: true }).click();
  const change = page.getByRole('row').filter({ hasText: 'asset.create' });
  await expect(change).toBeVisible();
  await expect(change).toContainText(asset);
  await expect(change.locator('time')).toHaveAttribute('datetime', /Z$/);
  await change.getByText('Details', { exact: true }).click();
  await expect(change.getByText('Audit fixture switch', { exact: true })).toBeVisible();

  const surface = page.getByRole('main');
  const serialized = await (await page.request.get('/api/v1/audit')).text();
  for (const secret of [editor.password, address, csrf, sessionCookie?.value ?? '']) {
    expect(serialized).not.toContain(secret);
    await expect(surface).not.toContainText(secret);
  }

  await change.getByRole('button', { name: editor.username, exact: true }).click();
  await expect(page.getByRole('button', { name: 'Clear actor filter for ' + editor.username })).toBeVisible();
  await expect(page.getByText('login.success', { exact: true })).toBeVisible();
  await expect(page.getByText('account.create', { exact: true })).toHaveCount(0);
  await page.getByLabel('Asset ID').fill(asset);
  await page.getByRole('button', { name: 'Filter by asset' }).click();
  await expect(change).toBeVisible();
  await expect(page.getByText('login.success', { exact: true })).toHaveCount(0);
  await page.getByLabel('Asset ID').fill('unrecorded-fixture-asset');
  await page.getByRole('button', { name: 'Filter by asset' }).click();
  await expect(page.getByText('No matching events', { exact: true })).toBeVisible();
  await page.getByLabel('Asset ID').fill(asset);
  await page.getByRole('button', { name: 'Filter by asset' }).click();
  await expect(change).toBeVisible();

  const another = await context.newPage();
  try {
    await another.goto('/networking');
    await another.getByRole('button', { name: 'Sign out' }).click();
    await expect(another.getByLabel('Username')).toBeVisible();
    const [denied] = await Promise.all([
      page.waitForResponse((reply) => new URL(reply.url()).pathname === '/api/v1/audit'),
      page.getByRole('button', { name: 'Refresh' }).click(),
    ]);
    expect(denied.status()).toBe(401);
    await expect(page.getByLabel('Username')).toBeVisible();
    await expect(change).toHaveCount(0);
  } finally {
    await another.close();
  }

  await signIn(page, '/audit', editor);
  await expect(change).toBeVisible();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByLabel('Username')).toBeVisible();
  await expect(change).toHaveCount(0);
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
  await expect(dialog.getByRole('navigation', { name: 'Inventory' }).getByRole('link')).toHaveCount(6);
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
