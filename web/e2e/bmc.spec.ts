import { expect, type Locator } from '@playwright/test';
import type { Schema } from '../src/api';
import { signIn, test } from './fixtures';

async function captureCollectionTime(panel: Locator) {
  const time = panel.getByText('Collected', { exact: true }).locator('xpath=following-sibling::dd[1]').locator('time');
  await expect(time).toHaveAttribute('datetime', /\S/);
  const exact = time.locator('span');
  await expect(exact).toBeVisible();
  await expect(exact).toHaveText(/UTC$/);
  const datetime = await time.getAttribute('datetime');
  if (!datetime) throw new Error('The Collected time has no datetime');
  return { time, exact, datetime, utc: await exact.innerText() };
}

function confirmIpmiProvenance(text: string | null) {
  expect(text, 'IPMI protocol provenance').toContain('IPMI 2.0');
}

test.describe('Redfish BMC commissioning', () => {
  test.use({ live: true, manualBmc: true });

  test('verifies the Redfish pin and shows marked BMC readings to a viewer', async ({ page, browser, fixtureServer }) => {
    test.setTimeout(60_000);
    const { editor, viewer } = fixtureServer.accounts;
    const { bmcPort, bmcFingerprint } = fixtureServer;
    if (!editor || !bmcPort || !bmcFingerprint) throw new Error('The Redfish fixture did not start');
    const username = 'synth-rf-monitor';
    const password = 'synth-rf-reader-key';
    const title = 'Synthetic browser BMC';
    await signIn(page, '/sources', editor);
    await page.getByRole('button', { name: 'Add reader source' }).click();
    const source = page.getByRole('dialog', { name: 'Add reader source' });
    await source.getByLabel('Reader type').selectOption('bmc');
    await source.getByLabel('Protocol').selectOption('redfish');
    await source.getByLabel('Node display name').fill(title);
    await source.getByLabel('IP address').fill('127.0.0.1');
    await source.getByLabel('HTTPS port').fill(String(bmcPort));
    await source.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(source).toBeHidden();

    const row = page.getByRole('row').filter({ hasText: title });
    const state = row.getByRole('cell').nth(1);
    await expect(state).toHaveText(/^Disabled\s*Redfish credentials needed · Certificate unconfirmed$/);
    await row.getByRole('button', { name: 'Discover' }).click();
    const certificate = page.getByRole('dialog', { name: 'Verify the Redfish certificate' });
    await expect(certificate.getByText(bmcFingerprint, { exact: true })).toBeVisible();
    await certificate.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(certificate).toBeHidden();
    await expect(state).toHaveText(/^Disabled\s*Redfish credentials needed · Certificate pin set$/);
    await row.getByRole('button', { name: 'Discover' }).click();
    await expect(page.getByRole('region', { name: 'Reader configuration' }))
      .toContainText('Set a username and password for the BMC protocol before enabling this reader.');

    await row.getByRole('button', { name: 'Edit', exact: true }).click();
    const edit = page.getByRole('dialog', { name: 'Edit reader source' });
    await expect(edit.getByLabel('Certificate SHA-256 fingerprint')).toHaveValue(bmcFingerprint);
    await edit.getByLabel('Redfish username').fill(username);
    await edit.getByLabel('Redfish password').fill(password);
    await edit.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(edit).toBeHidden();
    await expect(state).toHaveText(/^Disabled\s*Redfish credentials set · Certificate pin set$/);
    await row.getByRole('button', { name: 'Edit', exact: true }).click();
    await expect(edit.getByText(
      'Entering any credentials replaces the saved set. Re-enter each pair you want to keep.',
    )).toBeVisible();
    await edit.getByRole('button', { name: 'Cancel' }).click();
    await row.getByRole('button', { name: 'Discover' }).click();
    const identity = page.getByRole('dialog', { name: 'Confirm device identity' });
    const qualifiedId = await identity.getByLabel('Device identity').inputValue();
    expect(qualifiedId).toMatch(/^redfish:[0-9a-f-]{36}$/);
    await identity.getByRole('button', { name: 'Confirm' }).click();
    await expect(identity).toBeHidden();
    await expect(state).toHaveText(/^Enabled\s*Redfish credentials set · Certificate pin set$/);
    const assetId = await page.evaluate(async (assetName) => {
      const response = await fetch('/api/v1/nodes');
      const info = await response.json() as Schema['Nodes'];
      return info.nodes.find((asset) => asset.name === assetName)?.id;
    }, title);
    if (!assetId) throw new Error('The BMC inventory asset was not created');

    const viewerContext = await browser.newContext({ baseURL: fixtureServer.origin });
    try {
      const readOnly = await viewerContext.newPage();
      await signIn(readOnly, '/nodes/' + assetId, viewer);
      const panel = readOnly.getByRole('region', { name: 'BMC' });
      await expect(panel.getByText('Waiting for an observation')).toBeVisible();
      await fixtureServer.pollBmcCase('poll');
      await readOnly.reload();
      await expect(panel.getByText('on', { exact: true })).toBeVisible();
      await expect(panel.getByText('ok', { exact: true })).toBeVisible();
      const collected = await captureCollectionTime(panel);
      const response = await readOnly.request.get('/api/v1/nodes/' + assetId);
      expect(response.ok()).toBe(true);
      const payload = await response.text();
      for (const marker of [qualifiedId, bmcFingerprint, username, password, '127.0.0.1', 'credential']) {
        expect(payload.includes(marker)).toBe(false);
      }
      await fixtureServer.pollBmcCase('bmc-mismatch');
      await fixtureServer.pollBmcCase('bmc-timeout');
      for (const quality of ['Stale', 'Time uncertain']) {
        if (quality === 'Time uncertain') await fixtureServer.pollBmcCase('bmc-uncertain');
        await readOnly.reload();
        await expect(panel.getByText(quality, { exact: true })).toBeVisible();
        await expect(panel.getByText('Identity mismatch', { exact: true })).toBeVisible();
        await expect(panel.getByText('on', { exact: true })).toBeVisible();
        await expect(panel.getByText('ok', { exact: true })).toBeVisible();
        await expect(collected.time).toHaveAttribute('datetime', collected.datetime);
        await expect(collected.exact).toHaveText(collected.utc);
      }
    } finally {
      await viewerContext.close();
    }
  });
});

test.describe('IPMI BMC commissioning', () => {
  test.use({ live: true, manualBmc: true });

  test('shows IPMI protocol provenance and chassis health', async ({ page, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    const { bmcIpmiPort } = fixtureServer;
    if (!editor || !bmcIpmiPort) throw new Error('The IPMI fixture did not start');
    const title = 'Synthetic IPMI BMC';
    await signIn(page, '/sources', editor);
    await page.getByRole('button', { name: 'Add reader source' }).click();
    const source = page.getByRole('dialog', { name: 'Add reader source' });
    await source.getByLabel('Reader type').selectOption('bmc');
    await expect(source.getByLabel('Protocol')).toHaveValue('auto');
    await expect(source.getByLabel('HTTPS port')).toHaveValue('443');
    await expect(source.getByLabel('IPMI port')).toHaveValue('623');
    await source.getByLabel('Protocol').selectOption('ipmi');
    await source.getByLabel('Node display name').fill(title);
    await source.getByLabel('IP address').fill('127.0.0.1');
    await source.getByLabel('IPMI port').fill(String(bmcIpmiPort));
    await source.getByLabel('IPMI username').fill('fixture-ipmi-ro');
    await source.getByLabel('IPMI password').fill('fixture-ipmi-secret');
    await source.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(source).toBeHidden();
    const row = page.getByRole('row').filter({ hasText: title });
    await expect(row.getByText('IPMI credentials set')).toBeVisible();
    await row.getByRole('button', { name: 'Discover' }).click();
    const confirmation = page.getByRole('dialog', { name: 'Confirm device identity' });
    await expect(confirmation.getByText('IPMI 2.0', { exact: true })).toBeVisible();
    await expect(confirmation.getByLabel('Device identity')).toHaveValue(/^ipmi:[0-9a-f]{32}$/);
    await confirmation.getByRole('button', { name: 'Confirm' }).click();
    await expect(confirmation).toBeHidden();
    await fixtureServer.pollBmcCase('poll');
    await page.getByRole('link', { name: 'Nodes', exact: true }).click();
    await page.getByRole('row').filter({ hasText: title }).getByRole('link', { name: title, exact: true }).click();
    const panel = page.getByRole('region', { name: 'BMC' });
    await expect(panel.getByText(/IPMI 2\.0/)).toBeVisible();
    confirmIpmiProvenance(await panel.textContent());
    expect(() => confirmIpmiProvenance('fresh · verified')).toThrow();
    await expect(panel.getByText('Chassis health', { exact: true })).toBeVisible();
    await expect(panel.getByText('No chassis fault reported')).toBeVisible();
  });
});

test.describe('shared identity status', () => {
  test.use({ manualBmc: true });

  test('marks the retained UPS reading after a timeout', async ({ page, fixtureServer }) => {
    await fixtureServer.pollBmcCase('poll');
    await signIn(page, '/power', fixtureServer.accounts.viewer);
    const ups = page.getByRole('region').filter({ has: page.getByText('Charge', { exact: true }) });
    await expect(ups.getByText('96 %', { exact: true })).toBeVisible();
    const collected = await captureCollectionTime(ups);
    await fixtureServer.pollBmcCase('ups-mismatch');
    await fixtureServer.pollBmcCase('ups-timeout');
    await page.reload();
    await expect(ups.getByText('Stale', { exact: true })).toBeVisible();
    await expect(ups.getByText('Identity mismatch', { exact: true })).toBeVisible();
    await expect(ups.getByText('96 %', { exact: true })).toBeVisible();
    await expect(collected.time).toHaveAttribute('datetime', collected.datetime);
    await expect(collected.exact).toHaveText(collected.utc);
  });
});
