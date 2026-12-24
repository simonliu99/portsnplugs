import { expect, type Locator, type Page } from '@playwright/test';
import type { Schema } from '../src/api';
import { signIn, test } from './fixtures';

const readerPath = '/api/v1/reader-sources';
const serial = 'SYNTH-UPS-0001';
const name = 'Synthetic browser UPS';
const snmpWarning = 'SNMP v2c sends the community string in clear text.';

async function read<T>(page: Page, path: string): Promise<T> {
  return page.evaluate(async (url) => {
    const response = await fetch(url, { cache: 'no-store' });
    if (!response.ok) throw new Error('Read failed with status ' + response.status);
    return await response.json();
  }, path);
}

function panel(page: Page) {
  return page.getByRole('region', { name: 'Reader configuration' });
}

function readerRow(page: Page) {
  return panel(page).getByRole('table', { name: 'Reader sources', exact: true })
    .getByRole('row').filter({ hasText: name });
}

async function expectSnmpWarning(scope: Locator, scenario: string) {
  await expect.soft(scope.getByText(snmpWarning, { exact: true }), scenario).toBeVisible({ timeout: 1_000 });
}

async function selectSnmpReader(dialog: Locator, adapter: 'snmp-sentry' | 'snmp-switch') {
  const type = dialog.getByLabel('Reader type');
  await expect(dialog).toBeVisible();
  await type.selectOption(adapter);
  await expect(type).toHaveValue(adapter);
  await expect(dialog.getByLabel('SNMP community')).toBeVisible();
  await expectSnmpWarning(dialog, `${adapter} Add dialog`);

  for (const [destination, field] of [['nut', 'NUT UPS name'], ['bmc', 'Protocol'], ['snmp-switch-v3', 'Engine ID']]) {
    await type.selectOption(destination);
    await expect(type).toHaveValue(destination);
    await expect(dialog.getByLabel(field)).toBeVisible();
    await expect(dialog.getByText(snmpWarning, { exact: true }),
      `${adapter} Add dialog after switching directly to ${destination}`).toHaveCount(0);
    await type.selectOption(adapter);
    await expect(type).toHaveValue(adapter);
    await expect(dialog.getByLabel('SNMP community')).toBeVisible();
    await expectSnmpWarning(dialog, `${adapter} Add dialog after switching back from ${destination}`);
  }
}

async function openSnmpEdit(page: Page, row: Locator, scenario: string) {
  await row.getByRole('button', { name: 'Edit', exact: true }).click();
  const edit = page.getByRole('dialog', { name: 'Edit reader source' });
  await expect(edit).toBeVisible();
  const input = edit.getByLabel('SNMP community');
  await expect(input).toBeVisible();
  await expect(input).toHaveValue('');
  await expectSnmpWarning(edit, scenario);
  return edit;
}

async function addReader(page: Page, port: number, existing = false) {
  const add = panel(page).getByRole('button', { name: 'Add reader source' });
  await expect(add, 'A live-site editor can open reader configuration').toBeVisible();
  await add.click();
  const dialog = page.getByRole('dialog', { name: 'Add reader source' });
  await expect(dialog.getByLabel('Reader type')).toHaveValue('nut');
  if (existing) {
    await dialog.getByLabel('Inventory asset').selectOption('existing');
    await dialog.getByLabel('UPS asset').selectOption({ label: name });
  } else {
    await dialog.getByLabel('UPS display name').fill(name);
  }
  await dialog.getByLabel('IP address').fill('127.0.0.1');
  await dialog.getByLabel('Port').fill(String(port));
  await dialog.getByLabel('NUT UPS name').fill('ups');
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(readerRow(page).getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible();
}

test.describe('live reader configuration', () => {
  test.use({ live: true });

  test('ends the session when reader asset choices are refused', async ({ page, request, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    await signIn(page, '/audit', editor);
    const inventoryPath = '/api/v1/inventory';
    const anonymous = await request.get(inventoryPath);
    expect(anonymous.status()).toBe(401);
    await page.route(inventoryPath, (route) => route.fulfill({ response: anonymous }), { times: 1 });
    const [readerConfig, refused] = await Promise.all([
      page.waitForResponse((response) =>
        new URL(response.url()).pathname === readerPath && response.request().method() === 'GET'),
      page.waitForResponse((response) =>
        new URL(response.url()).pathname === inventoryPath && response.request().method() === 'GET'),
      page.getByRole('link', { name: 'Sources', exact: true }).click(),
    ]);
    expect(readerConfig.status()).toBe(200);
    expect(refused.status()).toBe(401);
    await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Add reader source' })).toHaveCount(0);
  });

  test('commissions a UPS reader and keeps configuration editor-only', async ({ page, browser, fixtureServer }) => {
    test.setTimeout(75_000);
    const { editor, viewer } = fixtureServer.accounts;
    const port = fixtureServer.nutPort;
    if (!editor || !port) throw new Error('The live site fixture did not start');
    await signIn(page, '/sources', editor);
    expect((await read<Schema['InventorySnapshot']>(page, '/api/v1/inventory')).assets).toEqual([]);
    await addReader(page, port);
    const { sources: [created] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(created).toMatchObject({ enabled: false, identity: null, revision: 1 });
    await expect(readerRow(page).getByRole('cell', { name: 'Unknown', exact: true })).toBeVisible();
    const discovery = page.getByRole('dialog', { name: 'Confirm device identity' });
    const directRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().startsWith(fixtureServer.origin + readerPath + '/' + created.id + '/')) {
        directRequests.push(new URL(request.url()).pathname);
      }
    });
    await readerRow(page).getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(discovery).toContainText('127.0.0.1:' + port);
    await expect(discovery.getByLabel('Device identity')).toHaveValue(serial);
    await discovery.getByRole('button', { name: 'Cancel' }).click();
    const { sources: [canceled] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(canceled, 'Cancel must leave the source disabled and unbound').toMatchObject({
      enabled: false, identity: null, revision: created.revision,
    });
    expect(directRequests).toEqual([readerPath + '/' + created.id + '/discover']);

    await readerRow(page).getByRole('button', { name: 'Enable', exact: true }).click();
    await discovery.getByRole('button', { name: 'Confirm', exact: true }).click();
    await expect(readerRow(page).getByRole('cell', { name: 'Enabled', exact: true })).toBeVisible();
    await expect(readerRow(page).getByRole('cell', { name: serial, exact: true })).toBeVisible();

    await expect.poll(async () => (await read<Schema['Power']>(page, '/api/v1/power'))
      .ups.find(({ asset }) => asset.id === created.asset_id)?.observation?.quality).toBe('fresh');
    await page.getByRole('link', { name: 'Power', exact: true }).click();
    const ups = page.getByRole('region', { name, exact: true });
    await expect(ups.getByText('96 %', { exact: true })).toBeVisible();
    await expect(ups.getByText('Fresh', { exact: true })).toBeVisible();

    const management = page.locator('details').filter({ has: page.locator('summary', { hasText: 'Manage assets and components' }) });
    await management.locator('summary').click();
    await management.getByRole('button', { name: 'Edit ' + name, exact: true }).click();
    const asset = page.getByRole('dialog', { name: 'Edit asset' });
    await asset.getByLabel('Management address').fill('192.0.2.10');
    await asset.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(asset).toBeHidden();
    await page.getByRole('link', { name: 'Sources', exact: true }).click();
    await expect(readerRow(page).getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible();
    const { sources: [suspended] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(suspended).toMatchObject({ host: '127.0.0.1', port, identity: serial, enabled: false });
    directRequests.length = 0;
    await readerRow(page).getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(readerRow(page).getByRole('cell', { name: 'Enabled', exact: true })).toBeVisible();
    expect(directRequests).toEqual([readerPath + '/' + created.id + '/enable']);

    await fixtureServer.setNutIdentity(false);
    await expect.poll(async () => (await read<Schema['Sources']>(page, '/api/v1/sources'))
      .sources.find(({ id }) => id === created.id)?.quality).toBe('mismatch');
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    const observationRow = page.getByRole('table', { name: 'Sources', exact: true })
      .getByRole('row').filter({ hasText: created.id });
    await expect(observationRow.getByText('Identity mismatch', { exact: true })).toBeVisible();
    await expect(observationRow.getByText('Source identity mismatch', { exact: true })).toBeVisible();
    await expect(readerRow(page).getByText('Identity mismatch', { exact: true })).toBeVisible();

    const viewerPage = await browser.newPage({ baseURL: fixtureServer.origin });
    try {
      const configRequests: string[] = [];
      viewerPage.on('request', (request) => {
        if (new URL(request.url()).pathname === readerPath) configRequests.push(request.method());
      });
      await signIn(viewerPage, '/sources', viewer);
      await expect(viewerPage.getByText('Source identity mismatch', { exact: true })).toBeVisible();
      expect(configRequests, 'The viewer must not load reader configuration').toEqual([]);
      await expect(panel(viewerPage)).toHaveCount(0);
    } finally {
      await viewerPage.close();
    }

    await readerRow(page).getByRole('button', { name: 'Edit', exact: true }).click();
    const edit = page.getByRole('dialog', { name: 'Edit reader source' });
    await edit.getByLabel('Timeout (seconds)').fill('12');
    await edit.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(edit).toBeHidden();
    await expect(readerRow(page).getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible();

    await readerRow(page).getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(panel(page).getByRole('alert')).toHaveText('The device did not report the expected identity.');
    await expect(readerRow(page).getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible();
    await fixtureServer.setNutIdentity(true);
    await readerRow(page).getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(readerRow(page).getByRole('cell', { name: 'Enabled', exact: true })).toBeVisible();
    await readerRow(page).getByRole('button', { name: 'Disable', exact: true }).click();
    await expect(readerRow(page).getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible();
    await readerRow(page).getByRole('button', { name: 'Delete', exact: true }).click();
    await page.getByRole('dialog', { name: 'Delete reader source' }).getByRole('button', { name: 'Delete' }).click();
    await expect(panel(page).getByText('No reader sources configured')).toBeVisible();

    const { events } = await read<Schema['AuditPage']>(page, '/api/v1/audit');
    expect(events.map(({ action }) => action).filter((action) => action.startsWith('reader_source.'))).toEqual([
      'reader_source.delete', 'reader_source.disable', 'reader_source.enable',
      'reader_source.update', 'reader_source.enable', 'reader_source.enable', 'reader_source.create',
    ]);
    await addReader(page, port, true);
    const { sources: [attached] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(attached.asset_id).toBe(created.asset_id);
  });

  test('keeps a stale reader source draft after another editor saves', async ({ page, browser, fixtureServer }) => {
    test.setTimeout(45_000);
    const { editor, otherEditor } = fixtureServer.accounts;
    const port = fixtureServer.nutPort;
    if (!editor || !otherEditor || !port) throw new Error('The live site fixture did not start');
    await signIn(page, '/sources', editor);
    await addReader(page, port);
    await readerRow(page).getByRole('button', { name: 'Edit', exact: true }).click();
    const draft = page.getByRole('dialog', { name: 'Edit reader source' });
    await draft.getByLabel('Timeout (seconds)').fill('15');

    const otherPage = await browser.newPage({ baseURL: fixtureServer.origin });
    try {
      await signIn(otherPage, '/sources', otherEditor);
      await readerRow(otherPage).getByRole('button', { name: 'Edit', exact: true }).click();
      const otherDraft = otherPage.getByRole('dialog', { name: 'Edit reader source' });
      await otherDraft.getByLabel('Freshness (seconds)').fill('600');
      const [saved] = await Promise.all([
        otherPage.waitForResponse((response) => response.url().includes(readerPath) && response.request().method() === 'PATCH'),
        otherDraft.getByRole('button', { name: 'Save', exact: true }).click(),
      ]);
      expect(saved.status(), 'The current editor must save with the source revision').toBe(200);
      await expect(otherDraft).toBeHidden();
    } finally {
      await otherPage.close();
    }

    await draft.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(draft.getByRole('alert')).toContainText('Reader source changed');
    await expect(draft.getByLabel('Timeout (seconds)')).toHaveValue('15');
    const { sources: [saved] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(saved).toMatchObject({ revision: 2, timeout_seconds: 10, freshness_seconds: 600 });
  });
});

test.describe('fixture Sources', () => {
  test.use({ seeded: false });

  test('shows source observations and hides reader configuration for fixture editors', async ({ page, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    const [listed] = await Promise.all([
      page.waitForResponse((response) => new URL(response.url()).pathname === readerPath),
      signIn(page, '/sources', editor),
    ]);
    expect(listed.status()).toBe(409);
    await expect(page.getByText('No bound sources', { exact: true })).toBeVisible();
    await expect(page.getByRole('table', { name: 'Sources', exact: true })).toHaveCount(0);
    await expect(panel(page)).toHaveCount(0);
  });
});

test.describe('live Sentry reader configuration', () => {
  test.use({ live: true });

  test('chooses a unit, reads its outlets, and keeps the community write-only', async ({ page, fixtureServer }) => {
    test.setTimeout(75_000);
    const { editor } = fixtureServer.accounts;
    const port = fixtureServer.snmpPort;
    if (!editor || !port) throw new Error('The Sentry test fixture did not start');
    const community = 'SYNTH-RO-COMMUNITY-42';
    const asset = 'Synthetic browser PDU';
    await signIn(page, '/sources', editor);
    await panel(page).getByRole('button', { name: 'Add reader source' }).click();
    const form = page.getByRole('dialog', { name: 'Add reader source' });
    await selectSnmpReader(form, 'snmp-sentry');
    await expect(form.getByLabel('Port')).toHaveValue('161');
    await form.getByLabel('PDU display name').fill(asset);
    await form.getByLabel('IP address').fill('127.0.0.1');
    await form.getByLabel('Port').fill(String(port));
    const input = form.getByLabel('SNMP community');
    await expect(input).toHaveAttribute('type', 'password');
    await input.fill(community);
    await form.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(form).toBeHidden();
    const row = panel(page).getByRole('row').filter({ has: page.getByText(asset, { exact: true }) });
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toContainText('Community set');
    const { sources } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(sources).toHaveLength(1);
    const [source] = sources;
    expect(source).toMatchObject({ adapter: 'snmp-sentry', credential_set: true });
    expect(JSON.stringify(source)).not.toContain(community);
    await expectSnmpWarning(row, 'snmp-sentry saved row Disabled with Community set');

    await row.getByRole('button', { name: 'Enable', exact: true }).click();
    const confirmation = page.getByRole('dialog', { name: 'Confirm device identity' });
    await expect(confirmation).toContainText('Sentry4-MIB');
    const identities = confirmation.getByLabel('Device identity');
    await expect(identities).toHaveValue('');
    await expect(identities.getByRole('option', { name: 'SYNTH-S4-0001' })).toBeAttached();
    const options = await identities.getByRole('option').evaluateAll((items) =>
      items.map((item) => [item.textContent, (item as HTMLOptionElement).value]),
    );
    expect(JSON.stringify(options), 'The identity selector must omit serials containing the community')
      .not.toContain(community);
    await identities.selectOption('SYNTH-S4-0002');
    await confirmation.getByRole('button', { name: 'Confirm', exact: true }).click();
    await expect(row.getByRole('cell', { name: /^Enabled\b/ })).toBeVisible();
    await expectSnmpWarning(row, 'snmp-sentry saved row Enabled');
    await expect(row).toContainText('SYNTH-S4-0002');
    await expect(row).toContainText('10 added');
    await expect.poll(async () => {
      const data = await read<Schema['Power']>(page, '/api/v1/power');
      return data.pdus.find((pdu) => pdu.asset.id === source.asset_id)?.banks
        .flatMap((bank) => bank.outlets).find((outlet) => outlet.label === 'AA1')?.energized.value;
    }).toBe(false);

    const edit = await openSnmpEdit(page, row, 'snmp-sentry Edit dialog before Clear');
    await edit.getByLabel('Clear the stored community').check();
    await edit.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(edit).toBeHidden();
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toContainText('Community needed');
    await expectSnmpWarning(row, 'snmp-sentry saved row Disabled with Community needed');
    const reopened = await openSnmpEdit(page, row, 'snmp-sentry Edit dialog reopened after Clear');
    await reopened.getByRole('button', { name: 'Cancel', exact: true }).click();
    await row.getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(panel(page)).toContainText('Set an SNMP community');
    await page.route('**/api/v1/reader-sources/*/enable', (route) => route.fulfill({
      status: 409, contentType: 'application/json', body: '{"detail":"credential_unavailable"}',
    }), { times: 1 });
    await row.getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(panel(page).getByRole('alert')).toHaveText('The hub cannot read the saved credential. Enter it again.');
  });
});

test.describe('live switch reader configuration', () => {
  test.use({ live: true });

  test('confirms a Dell OS9 bridge address and reads mapped switch ports', async ({ page, fixtureServer }) => {
    test.setTimeout(75_000);
    const { editor } = fixtureServer.accounts;
    const port = fixtureServer.switchPort;
    if (!editor || !port) throw new Error('The switch fixture did not start');
    const name = 'Synthetic browser switch';
    const community = 'SYNTH-RO-COMMUNITY-42';
    await signIn(page, '/sources', editor);
    await panel(page).getByRole('button', { name: 'Add reader source' }).click();
    const add = page.getByRole('dialog', { name: 'Add reader source' });
    await selectSnmpReader(add, 'snmp-switch');
    await expect(add.getByLabel('Port')).toHaveValue('161');
    await add.getByLabel('Switch display name').fill(name);
    await add.getByLabel('IP address').fill('127.0.0.1');
    await add.getByLabel('Port').fill(String(port));
    const input = add.getByLabel('SNMP community');
    await expect(input).toHaveAttribute('type', 'password');
    await input.fill(community);
    await add.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(add).toBeHidden();
    const row = panel(page).getByRole('row').filter({ has: page.getByText(name, { exact: true }) });
    await expect(row).toContainText('Dell OS9 switch over SNMP');
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toContainText('Community set');
    const { sources: [source] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(source).toMatchObject({ adapter: 'snmp-switch', credential_set: true });
    expect(JSON.stringify(source)).not.toContain(community);
    await expectSnmpWarning(row, 'snmp-switch saved row Disabled with Community set');

    await row.getByRole('button', { name: 'Enable', exact: true }).click();
    const confirmation = page.getByRole('dialog', { name: 'Confirm device identity' });
    await expect(confirmation).toContainText('bridge MAC address');
    await expect(confirmation.getByLabel('Device identity')).toHaveValue('02:15:00:00:00:01');
    await confirmation.getByRole('button', { name: 'Confirm', exact: true }).click();
    await expect(row.getByRole('cell', { name: /^Enabled\b/ })).toBeVisible();
    await expectSnmpWarning(row, 'snmp-switch saved row Enabled');
    await expect(row).toContainText('2 added');
    await expect(row).toContainText('2 skipped');
    await expect.poll(async () => {
      const data = await read<Schema['Networking']>(page, '/api/v1/networking');
      return data.switches.find((item) => item.asset.id === source.asset_id)?.ports.map((port) =>
        [port.label, port.speed.value, port.vlans.value, port.macs.value]);
    }).toEqual([
      ['Ethernet 1/1', 10000, [10], ['02:15:00:00:01:10', '02:15:00:00:01:11', '02:15:00:00:01:12']],
      ['Ethernet 1/2', 1000, [], ['02:15:00:00:01:10']],
    ]);

    const edit = await openSnmpEdit(page, row, 'snmp-switch Edit dialog before Clear');
    await edit.getByLabel('Clear the stored community').check();
    await edit.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(edit).toBeHidden();
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toContainText('Community needed');
    await expectSnmpWarning(row, 'snmp-switch saved row Disabled with Community needed');
    const reopened = await openSnmpEdit(page, row, 'snmp-switch Edit dialog reopened after Clear');
    await reopened.getByRole('button', { name: 'Cancel', exact: true }).click();
  });
});

type SnmpV3Credential = Schema['SnmpV3Credential'];
const otherEngine = '800000000473796e74683537';
const credentialLabels = {
  username: 'Username',
  authentication_passphrase: 'Authentication passphrase (SHA-1)',
  privacy_passphrase: 'Privacy passphrase (AES-128)',
} as const;

function credentialFields(dialog: Locator) {
  return Object.values(credentialLabels).map((label) => dialog.getByLabel(label, { exact: true }));
}

async function fillCredential(dialog: Locator, credential: SnmpV3Credential) {
  for (const [name, label] of Object.entries(credentialLabels)) {
    await dialog.getByLabel(label, { exact: true }).fill(credential[name as keyof SnmpV3Credential]);
  }
}

async function expectBlankCredential(dialog: Locator, scenario: string) {
  for (const field of credentialFields(dialog)) await expect(field, scenario).toHaveValue('');
}

function sourceRow(page: Page, asset: string) {
  return panel(page).getByRole('row').filter({ has: page.getByText(asset, { exact: true }) });
}

async function openAdd(page: Page, adapter: Schema['SourceCreate']['adapter']) {
  await panel(page).getByRole('button', { name: 'Add reader source' }).click();
  const dialog = page.getByRole('dialog', { name: 'Add reader source' });
  await expect(dialog.getByLabel('Reader type').locator(`option[value="${adapter}"]`)).toBeAttached();
  await dialog.getByLabel('Reader type').selectOption(adapter);
  return dialog;
}

async function openEdit(page: Page, asset: string) {
  const edit = sourceRow(page, asset).getByRole('button', { name: 'Edit', exact: true });
  await expect(edit).toBeEnabled();
  await edit.click();
  const dialog = page.getByRole('dialog', { name: 'Edit reader source' });
  await expect(dialog).toBeVisible();
  return dialog;
}

async function fillSwitch(dialog: Locator, asset: string, port: number, engine: string) {
  await dialog.getByLabel('Switch display name').fill(asset);
  await dialog.getByLabel('IP address').fill('127.0.0.1');
  await dialog.getByLabel('Port', { exact: true }).fill(String(port));
  await dialog.getByLabel('Engine ID').fill(engine);
}

async function save(page: Page, dialog: Locator, status: number) {
  const [response] = await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).pathname.startsWith(readerPath)
      && ['POST', 'PATCH'].includes(response.request().method())),
    dialog.getByRole('button', { name: 'Save', exact: true }).click(),
  ]);
  expect(response.status()).toBe(status);
  if (response.ok()) await expect(dialog).toBeHidden();
  const raw = response.request().postData() ?? '';
  return { raw, body: JSON.parse(raw) as Schema['SourceUpdate'] };
}

async function createSwitch(page: Page, origin: string, asset: string, engine: string, credential?: SnmpV3Credential) {
  const session = await page.request.get('/auth/session');
  const { csrf_token } = await session.json() as Schema['SessionView'];
  const created = await page.request.post(readerPath, {
    headers: { Origin: origin, 'X-CSRF-Token': csrf_token },
    data: { adapter: 'snmp-switch-v3', name: asset, host: '127.0.0.1', port: 1161, options: { engine_id: engine }, credential },
  });
  expect(created.status()).toBe(201);
}

test.describe('live SNMPv3 switch configuration', () => {
  test.use({ live: true });

  test('commissions an SNMPv3 switch and recovers it after a key loss and a restore', async ({ page, fixtureServer }) => {
    test.setTimeout(75_000);
    const { accounts: { editor }, snmpv3 } = fixtureServer;
    if (!editor || !snmpv3) throw new Error('The SNMPv3 switch fixture did not start');
    const name = 'Synthetic SNMPv3 switch';
    const row = sourceRow(page, name);
    const alert = panel(page).getByRole('alert');
    const enable = row.getByRole('button', { name: 'Enable', exact: true });
    await signIn(page, '/sources', editor);

    const add = await openAdd(page, 'snmp-switch-v3');
    await expect(add.getByLabel('Reader type').locator('option:checked')).toHaveText('Dell OS9 switch over SNMPv3');
    await expect(add.getByLabel('Port', { exact: true })).toHaveValue('161');
    await expect(add.getByText(snmpWarning), 'The v2c warning must stay off the v3 Add dialog').toHaveCount(0);
    for (const field of credentialFields(add).slice(1)) await expect(field).toHaveAttribute('type', 'password');
    await fillSwitch(add, name, snmpv3.port, snmpv3.engineId);
    await fillCredential(add, { ...snmpv3.credential, privacy_passphrase: 'synth wrong phrase 56' });
    await add.getByLabel('Timeout (seconds)').fill('1');
    await save(page, add, 201);
    await expect(row).toContainText('Dell OS9 switch over SNMPv3');
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toContainText('Credentials set');
    await expect(row.getByText(snmpWarning), 'The v2c warning must stay off a v3 row').toHaveCount(0);
    await enable.click();
    await expect(alert).toHaveText(
      'No valid reply arrived in time. Check connectivity, the engine ID, the username and both passphrases.');

    const edit = await openEdit(page, name);
    await expect(edit.getByText(snmpWarning), 'The v2c warning must stay off the v3 Edit dialog').toHaveCount(0);
    await fillCredential(edit, snmpv3.credential);
    await edit.getByLabel('Timeout (seconds)').fill('10');
    await save(page, edit, 200);
    await enable.click();
    const confirmation = page.getByRole('dialog', { name: 'Confirm device identity' });
    await expect(confirmation).toContainText('with the bridge MAC address on the device.');
    await expect(confirmation.getByLabel('Device identity')).toHaveValue('02:15:00:00:00:01');
    await confirmation.getByRole('button', { name: 'Confirm', exact: true }).click();
    await expect(row.getByRole('cell', { name: /^Enabled\b/ })).toBeVisible();
    await expect(row).toContainText('2 added');
    const { sources: [source] } = await read<Schema['ReaderSources']>(page, readerPath);
    await expect.poll(async () => (await read<Schema['Networking']>(page, '/api/v1/networking'))
      .switches.find(({ asset }) => asset.id === source.asset_id)?.ports.map((port) => [port.label, port.speed.value]),
    ).toEqual([['Ethernet 1/1', 10000], ['Ethernet 1/2', 1000]]);
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(row).toContainText('Fresh');
    await expect(row).toContainText('Dell OS9 SNMP');

    await row.getByRole('button', { name: 'Disable', exact: true }).click();
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toBeVisible();
    await page.route('**' + readerPath + '/*/enable', (route) => route.fulfill({ status: 502, json: { detail: 'engine_time' } }),
      { times: 1 });
    await enable.click();
    await expect(alert).toHaveText('The switch reported an earlier boot count or time than before. '
      + 'Check that it is the expected switch, then restart the hub.');

    await fixtureServer.removeSnmpV3Key();
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect(row).toContainText('Credentials cannot be opened');
    await enable.click();
    await expect(alert).toHaveText('The hub cannot open the saved credentials. '
      + 'Check the SNMPv3 key file, or enter the credentials again.');
    const refused = await openEdit(page, name);
    await fillCredential(refused, snmpv3.credential);
    await save(page, refused, 409);
    await expect(refused.getByRole('alert')).toHaveText('The hub has no usable SNMPv3 key file, so nothing was saved. '
      + 'Check the key file, then restart the hub.');

    await fixtureServer.restoreBackup();
    await signIn(page, '/sources', editor);
    await expect(row).toContainText('Needs re-enable after restore');
    await expect(row.getByRole('cell', { name: /^Disabled\b/ })).toContainText('Credentials set');
    await enable.click();
    await expect(row.getByRole('cell', { name: /^Enabled\b/ })).toBeVisible();
    await expect(row.getByText('Needs re-enable after restore')).toHaveCount(0);
  });

  test('keeps an SNMPv3 credential inside its own dialog', async ({ page, fixtureServer }) => {
    test.setTimeout(45_000);
    const { accounts: { editor }, origin, snmpv3 } = fixtureServer;
    if (!editor || !snmpv3) throw new Error('The SNMPv3 switch fixture did not start');
    const { credential } = snmpv3;
    const secrets = Object.values(credential);
    const [name, other] = ['Synthetic SNMPv3 switch', 'Synthetic other switch'];
    await signIn(page, '/audit', editor);
    await createSwitch(page, origin, other, otherEngine);
    await page.getByRole('link', { name: 'Sources', exact: true }).click();
    await expect(sourceRow(page, other)).toContainText('Credentials needed');
    const carried: string[] = [];
    page.on('request', (request) => {
      const sent = request.url() + (request.postData() ?? '');
      if (secrets.some((secret) => sent.includes(secret))) carried.push(request.method());
    });

    async function expectNothingCarried(scenario: string) {
      const edit = await openEdit(page, other);
      await expectBlankCredential(edit, 'Another row after ' + scenario);
      const { raw, body } = await save(page, edit, 200);
      expect(Object.keys(body), 'The next request after ' + scenario).not.toContain('credential');
      expect(secrets.filter((secret) => raw.includes(secret)), 'The next request after ' + scenario).toEqual([]);
    }

    const canceled = await openAdd(page, 'snmp-switch-v3');
    await fillCredential(canceled, credential);
    await canceled.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expectNothingCarried('a cancel');

    const failed = await openAdd(page, 'snmp-switch-v3');
    await expectBlankCredential(failed, 'A new Add dialog after a cancel');
    await fillSwitch(failed, name, snmpv3.port, otherEngine);
    await fillCredential(failed, credential);
    await save(page, failed, 409);
    await expect(failed.getByRole('alert')).toHaveText('Another reader source already uses this engine ID.');
    await failed.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expectNothingCarried('a failed save');

    const changed = await openAdd(page, 'snmp-switch-v3');
    await fillCredential(changed, credential);
    const type = changed.getByLabel('Reader type');
    await type.selectOption('snmp-switch');
    await expect(changed.getByLabel('SNMP community')).toHaveValue('');
    await type.selectOption('snmp-switch-v3');
    await expectBlankCredential(changed, 'The same dialog after a change of source type');
    await fillCredential(changed, credential);
    await type.selectOption('nut');
    await changed.getByLabel('UPS display name').fill('Synthetic later UPS');
    await changed.getByLabel('IP address').fill('127.0.0.1');
    await changed.getByLabel('NUT UPS name').fill('ups');
    const { body: ups } = await save(page, changed, 201);
    expect(Object.keys(ups), 'A UPS saved after a change of source type').not.toContain('credential');
    await expectNothingCarried('a change of source type');
    expect(carried, 'Only the failed save may have sent the credential').toEqual(['POST']);

    const saved = await openAdd(page, 'snmp-switch-v3');
    await fillSwitch(saved, name, snmpv3.port, snmpv3.engineId);
    await fillCredential(saved, credential);
    expect((await save(page, saved, 201)).body.credential).toEqual(credential);
    await expectNothingCarried('a successful save');
    const reopened = await openEdit(page, name);
    await expectBlankCredential(reopened, 'The saved source reopened');
    await reopened.getByLabel('Timeout (seconds)').fill('12');
    const { body: settings } = await save(page, reopened, 200);
    expect(settings.timeout_seconds).toBe(12);
    expect(Object.keys(settings), 'A settings-only save').not.toContain('credential');
    await expect(sourceRow(page, name)).toContainText('Credentials set');

    expect(carried, 'Only the two saves may have sent the credential').toEqual(['POST', 'POST']);
    const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, history.state]));
    expect(secrets.filter((secret) => stored.includes(secret))).toEqual([]);
  });

  test('sends an SNMPv3 credential as omitted, null or a full replacement', async ({ page, fixtureServer }) => {
    const { accounts: { editor }, origin, snmpv3 } = fixtureServer;
    if (!editor || !snmpv3) throw new Error('The SNMPv3 switch fixture did not start');
    const { credential, engineId } = snmpv3;
    const name = 'Synthetic SNMPv3 switch';
    const row = sourceRow(page, name);
    await signIn(page, '/audit', editor);
    await createSwitch(page, origin, name, engineId, credential);
    await page.getByRole('link', { name: 'Sources', exact: true }).click();
    await expect(row).toContainText('Credentials set');
    const writes: string[] = [];
    page.on('request', (request) => {
      if (request.method() === 'PATCH') writes.push(request.url());
    });

    const edit = await openEdit(page, name);
    const engine = edit.getByLabel('Engine ID');
    await expect(engine).toHaveValue(engineId);
    const [username, authentication, privacy] = credentialFields(edit);
    const passphrases = { good: ['a b~5678', 'p'.repeat(64)], bad: ['p'.repeat(7), 'p'.repeat(65), 'passphrasé'] };
    for (const [field, label, { good, bad }] of [
      [engine, 'engine ID', { good: ['8000000001', '0X' + 'AB:'.repeat(31) + 'ab'], bad: ['80000000', 'ab'.repeat(33), '800000000', '80000000zz'] }],
      [username, 'username', { good: ['u', 'u'.repeat(32)], bad: ['u'.repeat(33), 'usér'] }],
      [authentication, 'authentication passphrase', passphrases],
      [privacy, 'privacy passphrase', passphrases],
    ] as const) {
      for (const [values, refused] of [[good, false], [bad, true]] as const) {
        for (const value of values) {
          await field.fill(value);
          expect(await field.evaluate((input: HTMLInputElement) => input.validity.patternMismatch),
            `The ${label} pattern for ${value}`).toBe(refused);
        }
      }
    }
    for (const field of [username, authentication, privacy]) await field.fill('');
    await engine.fill(otherEngine);
    await edit.getByRole('button', { name: 'Save', exact: true }).click();
    for (const field of credentialFields(edit)) {
      expect(await field.evaluate((input: HTMLInputElement) => input.validity.valueMissing),
        'A new engine ID needs every credential field').toBe(true);
    }
    await engine.fill(engineId);
    await edit.getByLabel('Username', { exact: true }).fill(credential.username);
    await edit.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(edit.getByRole('alert')).toHaveText('Enter the username and both passphrases.');
    expect(writes, 'An incomplete credential must not be sent').toEqual([]);

    await edit.getByLabel('Username', { exact: true }).fill('');
    await engine.fill('0x' + engineId.toUpperCase().replace(/(..)(?=.)/g, '$1:'));
    expect(await credentialFields(edit)[0].evaluate((input: HTMLInputElement) => input.validity.valueMissing),
      'The same engine ID in another form needs no credential').toBe(false);
    expect(Object.keys((await save(page, edit, 200)).body), 'The same engine ID in another form').not.toContain('credential');
    await expect(row).toContainText('Credentials set');

    const change = await openEdit(page, name);
    await change.getByLabel('Engine ID').fill(otherEngine);
    await change.getByLabel('Clear the stored SNMPv3 credentials').check();
    expect((await save(page, change, 422)).body).toMatchObject({ options: { engine_id: otherEngine }, credential: null });
    await expect(change.getByRole('alert')).toHaveText('Enter the username and both passphrases to change the engine ID.');
    const { sources: [unchanged] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(unchanged).toMatchObject({ options: { engine_id: engineId }, credential_available: true, revision: 2 });
    await change.getByLabel('Clear the stored SNMPv3 credentials').uncheck();
    await fillCredential(change, credential);
    expect((await save(page, change, 200)).body.credential).toEqual(credential);
    const { sources: [replaced] } = await read<Schema['ReaderSources']>(page, readerPath);
    expect(replaced).toMatchObject({ options: { engine_id: otherEngine }, credential_available: true, revision: 3 });

    const clear = await openEdit(page, name);
    await fillCredential(clear, credential);
    await clear.getByLabel('Clear the stored SNMPv3 credentials').check();
    const cleared = await save(page, clear, 200);
    expect(cleared.body.credential, 'Clearing sends null after passphrases were typed').toBeNull();
    expect(Object.values(credential).filter((secret) => cleared.raw.includes(secret)),
      'Clearing must not send what was typed').toEqual([]);
    await expect(row).toContainText('Credentials needed');
    await row.getByRole('button', { name: 'Enable', exact: true }).click();
    await expect(panel(page).getByRole('alert')).toHaveText('Set the SNMPv3 credentials before enabling this reader.');
  });
});
