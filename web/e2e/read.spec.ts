import { rename, writeFile } from 'node:fs/promises';
import { expect } from '@playwright/test';
import { signIn, test } from './fixtures';

test('follows an Ethernet port and both verified PSU feeds', async ({ page, fixtureServer }) => {
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
  await expect(page.getByRole('heading', { name: 'Networking', level: 1 })).toBeVisible();
  await expect(page.getByText('LAG lag1')).toBeVisible();
  await expect(page.getByText('p1, p2')).toBeVisible();
  await expect(page.getByText('02:00:00:00:00:01, 02:00:00:00:00:02')).toBeVisible();
  await page.getByRole('link', { name: 'Dual-fed node / eth0' }).click();
  await expect(page).toHaveURL(/\/nodes\/compute$/);
  await expect(page.getByRole('heading', { name: 'Dual-fed node', level: 1 })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Open Grafana' }))
    .toHaveAttribute('href', 'https://grafana.example.test/d/demo-node');
  await expect(page.getByText('24 %')).toBeVisible();
  await expect(page.getByText('8,589,934,592 bytes')).toBeVisible();
  await expect(page.getByText('power-compute-a')).toBeVisible();
  await expect(page.getByText('power-compute-b')).toBeVisible();

  await page.getByRole('link', { name: 'Demo switch / p3' }).click();
  await expect(page).toHaveURL(/\/networking#fabric\/p3$/);
  await page.getByRole('link', { name: 'Dual-fed node / eth0' }).click();
  for (const [pdu, psu] of [['A', 'ps1'], ['B', 'ps2']]) {
    await page.getByRole('link', { name: 'Demo PDU ' + pdu + ' / o1' }).click();
    await expect(page.getByText('Unmapped').first()).toBeVisible();
    await expect(page.getByText(/Verified by fixture-author · synthetic-demo · Dec 5, 2026, 12:00:00 AM UTC/).first()).toBeVisible();
    await page.getByRole('link', { name: 'Dual-fed node / ' + psu }).click();
    await expect(page.getByRole('heading', { name: 'Dual-fed node', level: 1 })).toBeVisible();
  }

  await page.goto('/nodes');
  await page.getByRole('link', { name: 'Inventory-only node' }).click();
  await expect(page.getByText('No metrics binding', { exact: true }).first()).toBeVisible();
  await page.goto('/nodes/absent');
  await expect(page.getByText('Node not found')).toBeVisible();
});

test('shows loss for each power source while retaining its verified outlet link', async ({ page, fixtureServer }) => {
  const { control } = fixtureServer;
  await signIn(page, '/sources', fixtureServer.accounts.viewer);
  const pdus = ['source-pdu-a', 'source-pdu-b'].map((source) =>
    page.getByRole('row').filter({ hasText: source })
  );
  await expect.poll(async () => {
    await page.getByRole('button', { name: 'Refresh' }).click();
    return pdus[0].getByText('Fresh', { exact: true }).count();
  }).toBe(1);
  await expect(pdus[1].getByText('Fresh', { exact: true })).toBeVisible();

  const updated = control + '.next';
  await writeFile(updated, JSON.stringify({ seconds: 70, lost: ['source-pdu-a', 'source-pdu-b', 'source-ups'] }));
  await rename(updated, control);
  await expect.poll(async () => {
    await page.getByRole('button', { name: 'Refresh' }).click();
    return pdus[1].textContent();
  }).toContain('Source read failed');
  for (const pdu of pdus) await expect(pdu.getByText('Stale', { exact: true })).toBeVisible();
  await expect(pdus[0]).toContainText('Source read failed');
  await expect(page.getByRole('row').filter({ hasText: 'source-ups' })).toContainText('Source read failed');
  await expect(page.getByRole('row').filter({ hasText: 'source-switch' })).toContainText('Observation has expired');

  await page.goto('/power');
  await expect(page.getByRole('link', { name: 'Dual-fed node / ps1' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Dual-fed node / ps2' })).toBeVisible();
  const sourceDetails = page.locator('.source-meta');
  await expect(sourceDetails.getByText('Source read failed')).toHaveCount(3);
  await expect(sourceDetails.getByText('Stale', { exact: true })).toHaveCount(3);
  await expect(page.getByText('Energized', { exact: true })).toHaveCount(2);
});

test('applies the theme', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/networking');
  const signIn = page.getByRole('button', { name: 'Sign in', exact: true });
  await expect(signIn).toBeVisible();
  const { primary, background, button, body } = await signIn.evaluate((element) => {
    const probe = document.createElement('div');
    document.body.append(probe);
    try {
      probe.style.backgroundColor = 'var(--primary)';
      const primary = getComputedStyle(probe).backgroundColor;
      probe.style.backgroundColor = 'var(--background)';
      return {
        primary,
        background: getComputedStyle(probe).backgroundColor,
        button: getComputedStyle(element).backgroundColor,
        body: getComputedStyle(document.body).backgroundColor,
      };
    } finally {
      probe.remove();
    }
  });
  expect(primary).not.toBe('rgba(0, 0, 0, 0)');
  expect(background).not.toBe('rgba(0, 0, 0, 0)');
  expect(primary).not.toBe(background);
  expect(button).toBe(primary);
  expect(body).toBe(background);
});

test('keeps mobile navigation editor-only', async ({ page, fixtureServer }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
  const navigation = page.locator('nav[aria-label="Inventory"] >> visible=true');
  await expect(navigation.getByRole('link')).toHaveCount(4);
  await expect(page.getByRole('button', { name: 'More', exact: true })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Audit', exact: true })).toHaveCount(0);
});

test('shows one Inventory navigation on desktop', async ({ page, fixtureServer }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await signIn(page, '/networking', fixtureServer.accounts.viewer);
  await expect(page.locator('nav[aria-label="Inventory"] >> visible=true')).toHaveCount(1);
});
