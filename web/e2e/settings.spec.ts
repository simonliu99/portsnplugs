import { readFile } from 'node:fs/promises';
import { expect, type Page } from '@playwright/test';
import { signIn, test } from './fixtures';

test.use({ seeded: false });

const sitePath = '/api/v1/site';
const importPath = '/api/v1/inventory/import';
const siteName = 'Synthetic inventory site';
const description = 'Network and power inventory for the synthetic site.';

async function saveSite(page: Page, name: string) {
  await page.getByLabel('Site name').fill(name);
  await page.getByLabel('Description').fill(description);
  await page.getByRole('button', { name: 'Save site details' }).press('Enter');
  await expect(page.getByRole('status').getByText('Site settings saved.')).toBeVisible();
  await expect(page.locator('main header')).toContainText(name);
}

test('edits site settings across pages', async ({ page, fixtureServer }) => {
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  const settings = page.getByRole('link', { name: 'Settings', exact: true });
  await expect(settings).toBeVisible();
  await settings.click();
  await expect(page.getByRole('heading', { name: 'Settings', level: 1 })).toBeVisible();
  await expect(page).toHaveTitle('Settings | Ports and Plugs');
  await saveSite(page, siteName);
  const node = await page.evaluate(async () => {
    const session = await fetch('/auth/session');
    const { csrf_token } = await session.json() as { csrf_token: string };
    const site = await fetch('/api/v1/site');
    const tag = site.headers.get('ETag');
    if (!tag) throw new Error('The site revision is missing');
    const result = await fetch('/api/v1/inventory/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token, 'If-Match': tag },
      body: JSON.stringify({ kind: 'node', name: 'Synthetic host' }),
    });
    if (result.status !== 201) throw new Error('The fixture node could not be created');
    const body = await result.json() as { id: string };
    return body.id;
  });
  const paths = ['/networking', '/power', '/nodes', '/nodes/' + node, '/sources', '/audit', '/settings'];
  for (const path of paths) {
    expect((await page.goto(path))?.status()).toBe(200);
    await expect(page.locator('main header')).toContainText(siteName);
    await expect(page.locator('main header')).toContainText(description);
  }
  await page.reload();
  await expect(page.getByLabel('Site name')).toHaveValue(siteName);
  await expect(page.getByLabel('Description')).toHaveValue(description);
  await fixtureServer.restart();
  for (const path of paths) {
    expect((await page.goto(path))?.status()).toBe(200);
    await expect(page.locator('main header')).toContainText(siteName);
    await expect(page.locator('main header')).toContainText(description);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/networking');
  await expect(page.locator('main header')).toContainText(description);
  await page.getByRole('button', { name: 'More', exact: true }).click();
  const mobileSettings = page.getByRole('dialog', { name: 'More' }).getByRole('link', { name: 'Settings', exact: true });
  await expect(mobileSettings).toBeVisible();
  await mobileSettings.click();
  await expect(page.getByLabel('Site name')).toHaveValue(siteName);
  await expect(page.getByLabel('Description')).toHaveValue(description);
});

test('shows Settings only to editors', async ({ page, context, fixtureServer }) => {
  const { editor, viewer } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/settings', editor);
  await saveSite(page, siteName);
  await context.clearCookies();
  await signIn(page, '/networking', viewer);
  await expect(page.locator('main header')).toContainText(siteName);
  await expect(page.locator('main header')).toContainText(description);
  await expect(page.getByRole('link', { name: 'Settings', exact: true })).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('button', { name: 'More', exact: true })).toHaveCount(0);
  expect((await page.goto('/settings'))?.status()).toBe(200);
  await expect(page.getByRole('alert')).toContainText('Access denied');
  await expect(page.getByLabel('Site name')).toHaveCount(0);
  await expect(page.getByLabel('Inventory export')).toHaveCount(0);
});

test.describe('with a CLI export', () => {
  test.use({ webExport: true });

  test('ends the session when inventory import is refused', async ({ page, context, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    const file = fixtureServer.exportFile;
    if (!editor || !file) throw new Error('The fixture editor and export are required');
    await signIn(page, '/settings', editor);
    await page.getByLabel('Inventory export').setInputFiles(file);
    await expect(page.getByRole('group', { name: 'Import preview' })).toContainText('Export revision');
    await context.clearCookies();
    const [response] = await Promise.all([
      page.waitForResponse((response) =>
        new URL(response.url()).pathname === importPath && response.request().method() === 'POST'),
      page.getByRole('button', { name: /^Import into / }).click(),
    ]);
    expect(response.status()).toBe(401);
    expect(response.request().headers()['content-type']).toBe('application/octet-stream');
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
    await expect(page.getByText('Inventory imported.', { exact: true })).toHaveCount(0);
    await signIn(page, '/settings', editor);
    await expect(page.getByLabel('Inventory export')).toBeEnabled();
    expect(await page.evaluate(async () => {
      const response = await fetch('/api/v1/inventory');
      if (!response.ok) throw new Error('Editor inventory is unavailable');
      return (await response.json() as { assets: unknown[] }).assets;
    })).toEqual([]);
  });

  test('imports an export through Settings', async ({ page, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    const file = fixtureServer.exportFile;
    if (!editor || !file) throw new Error('The fixture editor and export are required');
    const data = JSON.parse(await readFile(file, 'utf-8')) as {
      site_name: string; site_id: string; inventory_revision: string; assets: { name: string }[]; links: unknown[];
    };
    expect(data.site_name).not.toBe(siteName);
    expect(data.assets.length).toBeGreaterThan(0);
    expect(data.links.length).toBeGreaterThan(0);

    await signIn(page, '/settings', editor);
    await saveSite(page, siteName);
    const input = page.getByLabel('Inventory export');
    const confirm = page.getByRole('button', { name: 'Import into ' + siteName, exact: true });
    let requests = 0;
    page.on('request', (request) => {
      if (new URL(request.url()).pathname === importPath && request.method() === 'POST') requests += 1;
    });
    await page.evaluate(() => {
      const original = File.prototype.text;
      File.prototype.text = function () {
        const root = document.documentElement;
        root.dataset.exportReads = String(Number(root.dataset.exportReads ?? '0') + 1);
        return original.call(this);
      };
    });
    await input.setInputFiles({ name: 'oversize.json', mimeType: 'application/json', buffer: Buffer.alloc(1_048_577) });
    await expect(page.getByRole('alert')).toContainText('1 MiB or smaller');
    await expect(page.locator('html')).not.toHaveAttribute('data-export-reads', /.+/);
    await expect(confirm).toBeDisabled();
    expect(requests).toBe(0);

    await input.setInputFiles({ name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('{') });
    await expect(page.getByText('Preview unavailable.', { exact: false })).toBeVisible();
    const invalid = page.waitForResponse((response) => new URL(response.url()).pathname === importPath);
    await confirm.click();
    expect((await invalid).status()).toBe(422);
    await expect(page.getByRole('alert')).toContainText('Invalid web inventory export.');
    expect(requests).toBe(1);
    requests = 0;

    let allowImport!: () => void;
    const hold = new Promise<void>((resolve) => { allowImport = resolve; });
    await page.route(importPath, async (route) => {
      await hold;
      await route.continue();
    });
    try {
      await input.setInputFiles(file);
      const preview = page.getByRole('group', { name: 'Import preview' });
      await expect(preview).toContainText(data.site_name);
      await expect(preview).toContainText(data.site_id);
      await expect(preview).toContainText(data.inventory_revision);
      await expect(preview.locator('div').filter({ has: page.getByText('Assets', { exact: true }) }).locator('dd'))
        .toHaveText(String(data.assets.length));
      await expect(preview.locator('div').filter({ has: page.getByText('Links', { exact: true }) }).locator('dd'))
        .toHaveText(String(data.links.length));
      await expect(preview).toContainText(siteName);
      expect(requests).toBe(0);
      await confirm.click();
      await expect.poll(() => requests).toBe(1);
      await expect(confirm).toBeDisabled();
      await confirm.evaluate((button: HTMLButtonElement) => button.click());
      expect(requests).toBe(1);
    } finally {
      allowImport();
    }
    await expect(page.getByRole('status').getByText('Inventory imported.')).toBeVisible();
    await expect(input).toBeDisabled();
    await expect(confirm).toBeDisabled();
    await page.getByRole('link', { name: 'Networking', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Demo switch', exact: true })).toBeVisible();
    await expect(page.getByText('Imported verification · fixture-author', { exact: false })).toBeVisible();
    await page.getByRole('link', { name: 'Audit', exact: true }).click();
    const change = page.getByRole('row').filter({ has: page.getByText('Inventory imported', { exact: true }) });
    await change.getByText('Details', { exact: true }).click();
    await expect(change.getByText(data.site_name, { exact: true })).toBeVisible();
  });

  test('keeps the draft after a stale settings request', async ({ page, browser, context, fixtureServer }) => {
    const { editor, otherEditor } = fixtureServer.accounts;
    const file = fixtureServer.exportFile;
    if (!editor || !otherEditor || !file) throw new Error('Two fixture editors and an export are required');
    await signIn(page, '/settings', editor);
    const name = page.getByLabel('Site name');
    await name.fill(siteName);
    await page.getByLabel('Inventory export').setInputFiles(file);
    const preview = page.getByRole('group', { name: 'Import preview' });
    await expect(preview).toContainText('Dual Feed Demo');
    const competing = await browser.newContext({ baseURL: fixtureServer.origin });
    const newName = 'Renamed by second editor';
    try {
      const other = await competing.newPage();
      await signIn(other, '/settings', otherEditor);
      await saveSite(other, newName);
    } finally {
      await competing.close();
    }

    const save = page.getByRole('button', { name: 'Save site details' });
    await save.click();
    await expect(page.getByRole('alert')).toContainText('The inventory revision changed.');
    await expect(name).toHaveValue(siteName);
    await expect(save).toBeDisabled();
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(preview).toContainText(newName);
    await expect(name).toHaveValue(siteName);
    await expect(page.getByRole('button', { name: 'Import into ' + newName })).toBeEnabled();
    const current = await page.request.get(sitePath);
    expect(current.status()).toBe(200);
    expect((await current.json()).name).toBe(newName);
    await save.click();
    await expect(page.getByRole('status').getByText('Site settings saved.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Import into ' + siteName })).toBeEnabled();

    const another = await context.newPage();
    try {
      await another.goto(fixtureServer.origin + '/networking');
      await another.getByRole('button', { name: 'Sign out', exact: true }).click();
      await expect(another.getByLabel('Username')).toBeVisible();
      await page.getByRole('button', { name: 'Import into ' + siteName }).click();
      await expect(page.getByLabel('Username')).toBeVisible();
      await expect(page.getByLabel('Site name')).toHaveCount(0);
    } finally {
      await another.close();
    }
  });

  test('keeps the file after a stale inventory import', async ({ page, browser, fixtureServer }) => {
    const { editor, otherEditor } = fixtureServer.accounts;
    const file = fixtureServer.exportFile;
    if (!editor || !otherEditor || !file) throw new Error('Two fixture editors and an export are required');
    await signIn(page, '/settings', editor);
    await page.getByLabel('Inventory export').setInputFiles(file);
    const original = page.getByRole('button', { name: 'Import into Dual Feed Demo', exact: true });
    await expect(original).toBeEnabled();
    const competing = await browser.newContext({ baseURL: fixtureServer.origin });
    try {
      const other = await competing.newPage();
      await signIn(other, '/settings', otherEditor);
      await saveSite(other, siteName);
    } finally {
      await competing.close();
    }

    let requests = 0;
    page.on('request', (request) => {
      if (new URL(request.url()).pathname === importPath && request.method() === 'POST') requests += 1;
    });
    await original.click();
    await expect(page.getByRole('alert')).toContainText('The inventory revision changed.');
    expect(requests).toBe(1);
    await expect(original).toBeDisabled();
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    const refreshed = page.getByRole('button', { name: 'Import into ' + siteName, exact: true });
    await expect(refreshed).toBeEnabled();
    await expect(page.getByRole('group', { name: 'Import preview' })).toContainText('Dual Feed Demo');
    expect(requests).toBe(1);
    await refreshed.click();
    await expect(page.getByRole('status').getByText('Inventory imported.')).toBeVisible();
    expect(requests).toBe(2);
  });
});
