import { expect, type Locator, type Page, type Response as PlaywrightResponse } from '@playwright/test';
import type { Inventory, InventoryAsset, InventoryLink } from '../src/inventory/api';
import { signIn, test } from './fixtures';

test.use({ seeded: false });

async function startDraft(page: Page, trigger: string, title = trigger) {
  return openDraft(page, page.getByRole('button', { name: trigger, exact: true }), title);
}

async function openDraft(page: Page, trigger: Locator, title: string) {
  await expect(trigger).toBeVisible();
  await trigger.click();
  return readyDraft(page, title);
}

async function readyDraft(page: Page, title: string) {
  const dialog = page.getByRole('dialog', { name: title, exact: true });
  await expect(dialog.getByText(/Inventory revision \d+/)).toBeVisible();
  return dialog;
}

const inventoryPath = '/api/v1/inventory';
const assetsPath = inventoryPath + '/assets';

function inventoryReply(page: Page, method: string, pathname: string) {
  const reply = page.waitForResponse((response) =>
    response.request().method() === method && new URL(response.url()).pathname === pathname);
  void reply.catch(() => undefined);
  return reply;
}

function inventoryStatus(page: Page) {
  return inventoryFeedback(page).getByRole('status');
}

function inventoryFeedback(page: Page) {
  return page.getByRole('group', { name: 'Inventory save feedback', includeHidden: true });
}

function editRow(page: Page, name: string, region?: string) {
  const area = region ? page.getByRole('region', { name: region, exact: true }) : page;
  return area.getByRole('button', { name: 'Edit ' + name, exact: true });
}

async function addAsset(page: Page, kind: string, name: string) {
  const dialog = await startDraft(page, 'Add ' + kind);
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).toBeHidden();
}

async function addComponent(page: Page, kind: string, label: string, bank?: string) {
  const dialog = await startDraft(page, 'Add ' + kind);
  await dialog.getByLabel('Label', { exact: true }).fill(label);
  if (bank) await dialog.getByLabel('Bank', { exact: true }).selectOption({ label: bank });
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).toBeHidden();
}

async function openDetails(page: Page, name: string) {
  await page.locator('summary').filter({ hasText: name }).click();
}

async function readInventory(page: Page): Promise<{ inventory: Inventory; etag: string }> {
  return page.evaluate(async () => {
    const response = await fetch('/api/v1/inventory', { cache: 'no-store' });
    if (!response.ok) throw new Error('Inventory read failed with status ' + response.status);
    const etag = response.headers.get('ETag');
    if (!etag) throw new Error('Inventory read did not return an ETag');
    return { inventory: await response.json() as Inventory, etag };
  });
}

function namedAsset(inventory: Inventory, name: string): InventoryAsset {
  const asset = inventory.assets.find((entry) => entry.name === name);
  if (!asset) throw new Error('Missing asset ' + name);
  return asset;
}

function activeLink(inventory: Inventory): InventoryLink {
  const active = inventory.links.filter(({ ended_at }) => !ended_at);
  expect(active).toHaveLength(1);
  return active[0];
}

async function observeRequiredConfirmation(confirmation: Locator) {
  const valueMissing = await confirmation.evaluate((element) => {
    if (!(element instanceof HTMLInputElement) || !element.form) {
      throw new Error('Confirmation must be a native input associated with a form');
    }
    const form = element.form;
    form.dataset.confirmationInvalid = '0';
    form.dataset.confirmationSubmits = '0';
    form.addEventListener('invalid', (event) => {
      if (event.target === element) {
        form.dataset.confirmationInvalid = String(Number(form.dataset.confirmationInvalid) + 1);
      }
    }, { capture: true });
    form.addEventListener('submit', () => {
      form.dataset.confirmationSubmits = String(Number(form.dataset.confirmationSubmits) + 1);
    });
    return element.validity.valueMissing;
  });
  expect(valueMissing).toBe(true);
}

async function expectInvalidConfirmation(confirmation: Locator) {
  const events = await confirmation.evaluate((element: HTMLInputElement) => {
    if (!element.form) throw new Error('Confirmation lost its form');
    return {
      invalid: Number(element.form.dataset.confirmationInvalid),
      submits: Number(element.form.dataset.confirmationSubmits),
    };
  });
  expect(events).toEqual({ invalid: 1, submits: 0 });
}

async function expectConfirmationValue(confirmation: Locator, name: string) {
  const value = await confirmation.evaluate((element: HTMLInputElement, field) => {
    if (!element.form) throw new Error('Confirmation lost its form');
    return new FormData(element.form).get(field);
  }, name);
  expect(value).toBe('on');
}

test('edits unseeded inventory, checks shared wiring and history, and enforces viewer access', async ({
  page, fixtureServer,
}) => {
  test.setTimeout(75_000);
  const { editor, viewer } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  const empty = await readInventory(page);
  expect(empty.inventory.assets).toEqual([]);
  expect(empty.inventory.links).toEqual([]);

  const created = inventoryReply(page, 'POST', assetsPath);
  await addAsset(page, 'switch', 'Workshop switch');
  expect((await created).status()).toBe(201);
  await expect(inventoryStatus(page)).toHaveText('Inventory saved.');
  await openDetails(page, 'Manage assets and components');
  await addComponent(page, 'port', 'Uplink');
  const switchPanel = page.getByRole('region', { name: 'Workshop switch', exact: true });
  await expect(switchPanel.getByRole('cell', { name: 'Uplink', exact: true })).toBeVisible();

  await page.goto('/power');
  await addAsset(page, 'PDU', 'Workshop PDU');
  await addAsset(page, 'UPS', 'Workshop UPS');
  await openDetails(page, 'Manage assets and components');
  await addComponent(page, 'bank', 'Bank one');
  await addComponent(page, 'outlet', 'Outlet one', 'Bank one');
  await addComponent(page, 'outlet', 'Outlet two', 'Bank one');

  await page.goto('/nodes');
  await addAsset(page, 'node', 'Workshop server');
  await openDetails(page, 'Manage assets and components');
  await addComponent(page, 'PSU inlet', 'Primary inlet');
  const added = await readInventory(page);
  const node = namedAsset(added.inventory, 'Workshop server');
  const pdu = namedAsset(added.inventory, 'Workshop PDU');
  expect(node.components.map(({ kind, label }) => [kind, label])).toEqual([['psu', 'Primary inlet']]);
  const uplink = namedAsset(added.inventory, 'Workshop switch').components;
  expect(uplink).toHaveLength(1);
  expect(uplink[0]).toMatchObject({ kind: 'port', label: 'Uplink' });
  expect(namedAsset(added.inventory, 'Workshop UPS').kind).toBe('ups');
  const bank = pdu.components.find(({ kind }) => kind === 'bank');
  const firstOutlet = pdu.components.find(({ label }) => label === 'Outlet one');
  const secondOutlet = pdu.components.find(({ label }) => label === 'Outlet two');
  if (!bank || !firstOutlet || !secondOutlet) throw new Error('PDU bank and outlets were not created');
  expect(firstOutlet.bank_id).toBe(bank.id);
  expect(secondOutlet.bank_id).toBe(bank.id);

  await page.goto('/power');
  await openDetails(page, 'Manage assets and components');
  const create = await startDraft(page, 'Add link from Workshop PDU / Outlet one', 'Add link');
  await expect(create.getByLabel('PDU outlet')).toHaveValue(pdu.id + '/' + firstOutlet.id);
  await create.getByLabel('Node PSU inlet').selectOption({ label: 'Workshop server / Primary inlet' });
  await create.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(create).toBeVisible();
  expect((await readInventory(page)).inventory.links).toEqual([]);
  await create.getByLabel('Evidence note').fill('Traced the primary power cable');
  const confirmation = create.getByLabel('I verified these endpoints');
  await observeRequiredConfirmation(confirmation);
  await create.getByRole('button', { name: 'Save', exact: true }).click();
  await expectInvalidConfirmation(confirmation);
  await expect(create).toBeVisible();
  expect((await readInventory(page)).inventory.links).toEqual([]);
  await create.getByLabel('I verified these endpoints').check();
  await expectConfirmationValue(confirmation, 'confirmed');
  await create.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(create).toBeHidden();

  const firstLink = activeLink((await readInventory(page)).inventory);
  expect(firstLink).toMatchObject({
    kind: 'power_feed', a: { asset_id: pdu.id, component_id: firstOutlet.id },
    b: { asset_id: node.id, component_id: node.components[0].id },
    evidence_note: 'Traced the primary power cable',
  });
  const proof = 'Verified by ' + editor.username;
  const pduPanel = page.getByRole('region', { name: 'Workshop PDU', exact: true });
  await expect(pduPanel.getByText(firstLink.id, { exact: true })).toBeVisible();
  await expect(pduPanel.getByText(proof)).toBeVisible();
  await page.getByRole('link', { name: 'Workshop server / Primary inlet' }).click();
  await expect(page).toHaveURL('/nodes/' + node.id);
  await expect(pduPanel.getByText(firstLink.id, { exact: true })).toBeVisible();
  await expect(pduPanel.getByText(proof)).toBeVisible();

  await openDetails(page, 'Manage active links');
  const replace = await startDraft(page, 'Replace link');
  await replace.getByLabel('PDU outlet').selectOption({ label: 'Workshop PDU / Outlet two' });
  await replace.getByLabel('Evidence note').fill('Moved the primary cable to outlet two');
  await replace.getByLabel('I verified these endpoints').check();
  await replace.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(replace).toBeHidden();
  await expect(inventoryStatus(page)).toHaveText('Inventory saved.');
  const replacement = activeLink((await readInventory(page)).inventory);
  expect(replacement.id).not.toBe(firstLink.id);
  expect(replacement.a).toEqual({ asset_id: pdu.id, component_id: secondOutlet.id });
  await expect(page.getByRole('link', { name: 'Workshop PDU / Outlet two' })).toBeVisible();
  await openDetails(page, 'Ended link history');
  await expect(page.getByText('Traced the primary power cable')).toBeVisible();

  await openDetails(page, 'Manage assets and components');
  const rename = await startDraft(page, 'Edit Workshop server', 'Edit asset');
  await rename.getByLabel('Name', { exact: true }).fill('Renamed server');
  await rename.getByLabel('Management address').fill('192.0.2.42');
  await rename.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(rename).toBeHidden();
  await expect(page.getByRole('heading', { name: 'Renamed server', level: 1 })).toBeVisible();

  const retire = await startDraft(page, 'Retire Renamed server', 'Retire asset');
  await retire.getByRole('button', { name: 'Retire asset', exact: true }).click();
  await expect(retire).toBeHidden();
  await expect(page.getByText('Node not found', { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Renamed server', level: 1 })).toHaveCount(0);
  await page.goto('/power');
  await openDetails(page, 'Ended link history');
  await expect(page.getByText('Moved the primary cable to outlet two')).toBeVisible();
  await expect(page.getByText('Traced the primary power cable')).toBeVisible();

  const beforeRestart = await readInventory(page);
  const retired = namedAsset(beforeRestart.inventory, 'Renamed server');
  expect(retired.id).toBe(node.id);
  expect(retired.management_address).toBe('192.0.2.42');
  expect(retired.retired_at).toBeTruthy();
  expect(beforeRestart.inventory.links).toHaveLength(2);
  expect(beforeRestart.inventory.links.every(({ ended_at }) => ended_at)).toBe(true);
  await fixtureServer.restart();
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Power', level: 1 })).toBeVisible();
  expect(await readInventory(page)).toEqual(beforeRestart);
  await openDetails(page, 'Ended link history');
  await expect(page.getByText(replacement.id, { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByLabel('Username')).toBeVisible();
  expect(await page.evaluate(async () => (await fetch('/api/v1/power')).status)).toBe(401);

  await signIn(page, '/power', viewer);
  for (const [path, heading] of [['/power', 'Power'], ['/networking', 'Networking'], ['/nodes', 'Nodes']]) {
    await page.goto(path);
    await expect(page.getByRole('heading', { name: heading, level: 1 })).toBeVisible();
    await expect(page.getByRole('button', { name: /^Add / })).toHaveCount(0);
    await expect(page.getByText('Manage assets and components')).toHaveCount(0);
  }
  const viewerWrite = await page.evaluate(async (etag) => {
    const session = await fetch('/auth/session');
    const { csrf_token } = await session.json() as { csrf_token: string };
    const response = await fetch('/api/v1/inventory/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf_token, 'If-Match': etag },
      body: JSON.stringify({ kind: 'ups', name: 'Viewer write check' }),
    });
    return { session: session.status, write: response.status };
  }, beforeRestart.etag);
  expect(viewerWrite).toEqual({ session: 200, write: 403 });
});

test('keeps a stale draft open until the editor reviews and resubmits', async ({ page, context, fixtureServer }) => {
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  const opened = await readInventory(page);
  const draft = await startDraft(page, 'Add switch');
  await draft.getByLabel('Name', { exact: true }).fill('Draft switch');
  await draft.getByLabel('Management address').fill('192.0.2.43');

  const other = await context.newPage();
  await other.goto('/networking');
  await addAsset(other, 'switch', 'Concurrent switch');
  const concurrent = await readInventory(other);
  expect(concurrent.etag).not.toBe(opened.etag);
  await other.close();

  const [stale] = await Promise.all([
    page.waitForResponse((response) =>
      response.url().endsWith('/api/v1/inventory/assets') && response.request().method() === 'POST'),
    draft.getByRole('button', { name: 'Save', exact: true }).click(),
  ]);
  expect(stale.status()).toBe(412);
  expect(stale.request().headers()['if-match']).toBe(opened.etag);
  await expect(draft.getByText(/Inventory changed while this draft was open/)).toBeVisible();
  await expect(draft.getByLabel('Name', { exact: true })).toHaveValue('Draft switch');
  await expect(draft.getByLabel('Management address')).toHaveValue('192.0.2.43');
  await expect(draft.getByRole('button', { name: 'Save', exact: true })).toBeDisabled();
  expect(await readInventory(page)).toEqual(concurrent);

  await draft.getByRole('button', { name: 'Refresh and review' }).click();
  await expect(draft.getByText(/Review the latest inventory before saving your draft/)).toBeVisible();
  await expect(draft.getByText('Existing assets of this type · Concurrent switch')).toBeVisible();
  await expect(draft.getByLabel('Name', { exact: true })).toHaveValue('Draft switch');
  await expect(draft.getByLabel('Management address')).toHaveValue('192.0.2.43');
  expect(await readInventory(page)).toEqual(concurrent);
  await draft.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(draft).toBeHidden();
  const final = await readInventory(page);
  expect(final.inventory.revision).toBe(concurrent.inventory.revision + 1);
  expect(final.inventory.assets.map(({ name }) => name).sort()).toEqual(['Concurrent switch', 'Draft switch']);
  expect(namedAsset(final.inventory, 'Draft switch').management_address).toBe('192.0.2.43');
});

async function saveEdit(dialog: Locator) {
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(dialog).toBeHidden();
}

async function reviewStaleEdit(page: Page, dialog: Locator, openedTag: string) {
  const [response] = await Promise.all([
    page.waitForResponse((reply) => reply.request().method() === 'PATCH'
      && reply.url().includes('/api/v1/inventory/assets/')),
    dialog.getByRole('button', { name: 'Save', exact: true }).click(),
  ]);
  expect(response.status()).toBe(412);
  expect(response.request().headers()['if-match']).toBe(openedTag);
  await expect(dialog.getByRole('button', { name: 'Save', exact: true })).toBeDisabled();
  await dialog.getByRole('button', { name: 'Refresh and review' }).click();
  await expect(dialog.getByText(/Review the latest inventory before saving your draft/)).toBeVisible();
}

test('keeps a stale draft open while preserving another editor’s changes', async ({
  page, browser, fixtureServer,
}) => {
  test.setTimeout(60_000);
  const { editor, otherEditor } = fixtureServer.accounts;
  if (!editor || !otherEditor) throw new Error('Two editor accounts are required');
  const otherContext = await browser.newContext({ baseURL: fixtureServer.origin });
  try {
    const other = await otherContext.newPage();
    await signIn(page, '/networking', editor);
    await addAsset(page, 'switch', 'Shared switch');
    await signIn(other, '/networking', otherEditor);
    await addAsset(other, 'switch', 'Other switch');
    const fresh = await readInventory(other);

    const rename = await openDraft(page, editRow(page, 'Shared switch', 'Shared switch'), 'Edit asset');
    await expect(rename.getByText('Inventory revision ' + fresh.inventory.revision, { exact: true })).toBeVisible();
    await rename.getByLabel('Name', { exact: true }).fill('Renamed switch');
    const address = await openDraft(other, editRow(other, 'Shared switch', 'Shared switch'), 'Edit asset');
    await address.getByLabel('Management address').fill('192.0.2.50');
    await saveEdit(address);

    await reviewStaleEdit(page, rename, fresh.etag);
    await expect(rename.getByLabel('Name', { exact: true })).toHaveValue('Renamed switch');
    await expect(rename.getByLabel('Overwrite these fields')).toHaveCount(0);
    await saveEdit(rename);
    const renamed = namedAsset((await readInventory(page)).inventory, 'Renamed switch');
    expect(renamed.management_address).toBe('192.0.2.50');

    await other.reload();
    const overlapping = await readInventory(page);
    const sameField = await openDraft(page, editRow(page, 'Renamed switch', 'Renamed switch'), 'Edit asset');
    await sameField.getByLabel('Name', { exact: true }).fill('Chosen name');
    const concurrent = await openDraft(other, editRow(other, 'Renamed switch', 'Renamed switch'), 'Edit asset');
    await concurrent.getByLabel('Name', { exact: true }).fill('Concurrent name');
    await saveEdit(concurrent);
    await reviewStaleEdit(page, sameField, overlapping.etag);
    await expect(sameField.getByText('Name changed to Concurrent name while this draft was open.')).toBeVisible();
    await expect(sameField.getByLabel('Name', { exact: true })).toHaveValue('Chosen name');
    await expect(sameField.getByLabel('Overwrite these fields')).not.toBeChecked();
    const overwrite = sameField.getByLabel('Overwrite these fields');
    await observeRequiredConfirmation(overwrite);
    await sameField.getByRole('button', { name: 'Save', exact: true }).click();
    await expectInvalidConfirmation(overwrite);
    await expect(sameField).toBeVisible();
    expect(namedAsset((await readInventory(page)).inventory, 'Concurrent name').id).toBe(renamed.id);
    await sameField.getByLabel('Overwrite these fields').check();
    await expectConfirmationValue(overwrite, 'overwrite');
    await saveEdit(sameField);
    expect(namedAsset((await readInventory(page)).inventory, 'Chosen name').id).toBe(renamed.id);

    await page.goto('/power');
    await addAsset(page, 'PDU', 'Shared PDU');
    await openDetails(page, 'Manage assets and components');
    await addComponent(page, 'bank', 'Original bank');
    await addComponent(page, 'bank', 'New bank');
    await addComponent(page, 'outlet', 'Shared outlet', 'Original bank');
    const original = await readInventory(page);
    await other.goto('/power');
    const relabel = await openDraft(page, editRow(page, 'Shared PDU / Shared outlet', 'Shared PDU'), 'Edit component');
    await relabel.getByLabel('Label', { exact: true }).fill('Named outlet');
    const move = await openDraft(other, editRow(other, 'Shared PDU / Shared outlet', 'Shared PDU'), 'Edit component');
    await move.getByLabel('Bank', { exact: true }).selectOption({ label: 'New bank' });
    await saveEdit(move);
    await reviewStaleEdit(page, relabel, original.etag);
    await expect(relabel.getByLabel('Label', { exact: true })).toHaveValue('Named outlet');
    await expect(relabel.getByLabel('Overwrite these fields')).toHaveCount(0);
    await saveEdit(relabel);
    const { components } = namedAsset((await readInventory(page)).inventory, 'Shared PDU');
    const bank = components.find(({ label }) => label === 'New bank');
    expect(bank).toBeDefined();
    expect(components.find(({ label }) => label === 'Named outlet')?.bank_id).toBe(bank?.id);
  } finally {
    await otherContext.close();
  }
});

test('restores focus and holds a busy dialog', async ({ page, fixtureServer }) => {
  const { editor } = fixtureServer.accounts;
  if (!editor) throw new Error('Editor account was not provisioned');
  await signIn(page, '/networking', editor);
  await addAsset(page, 'switch', 'Focus switch');
  const asset = namedAsset((await readInventory(page)).inventory, 'Focus switch');
  const triggerName = 'Edit Focus switch';
  const trigger = page.getByRole('button', { name: triggerName, exact: true });

  await page.locator('summary').filter({ hasText: 'Ended link history' }).focus();
  await page.keyboard.press('Tab');
  await expect(trigger).toBeFocused();
  await page.keyboard.press('Enter');
  const escaped = await readyDraft(page, 'Edit asset');
  await expect.poll(() => escaped.evaluate((dialog) => dialog.contains(document.activeElement))).toBe(true);
  await page.keyboard.press('Escape');
  await expect(escaped).toBeHidden();
  await expect(trigger).toBeFocused();

  const cancelled = await startDraft(page, triggerName, 'Edit asset');
  await cancelled.getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(cancelled).toBeHidden();
  await expect(trigger).toBeFocused();

  const dialog = await startDraft(page, triggerName, 'Edit asset');
  await dialog.getByLabel('Management address').fill('192.0.2.50');
  let acknowledgeHold!: () => void;
  const held = new Promise<void>((resolve) => { acknowledgeHold = resolve; });
  let release!: () => void;
  const released = new Promise<void>((resolve) => { release = resolve; });
  await page.route('**/api/v1/inventory/assets/' + asset.id, async (route) => {
    if (route.request().method() === 'PATCH') {
      acknowledgeHold();
      await released;
    }
    await route.continue();
  });

  const save = dialog.getByRole('button', { name: 'Save', exact: true });
  try {
    await save.click();
    await held;
    await expect(save).toBeDisabled();
    await expect(dialog.getByRole('button', { name: 'Cancel', exact: true })).toBeDisabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeVisible();
    await page.mouse.click(5, 5);
    await expect(dialog).toBeVisible();
  } finally {
    release();
  }
  await expect(dialog).toBeHidden();
  expect(namedAsset((await readInventory(page)).inventory, 'Focus switch').management_address).toBe('192.0.2.50');
  await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toBeEnabled();
  await expect(trigger).toBeFocused();
});

test.describe('populated inventory', () => {
  test.use({ webExport: true });

  test.beforeEach(async ({ browser, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    const file = fixtureServer.exportFile;
    if (!editor || !file) throw new Error('The fixture editor and inventory export are required');
    const setup = await browser.newPage({ baseURL: fixtureServer.origin });
    try {
      await signIn(setup, '/settings', editor);
      await setup.getByLabel('Inventory export').setInputFiles(file);
      await expect(setup.getByRole('group', { name: 'Import preview' })).toContainText('Export revision');
      await setup.getByRole('button', { name: /^Import into / }).click();
      await expect(setup.getByText('Inventory imported.', { exact: true })).toBeVisible();
    } finally {
      await setup.close();
    }
  });

  test('opens editor drafts from inventory rows', async ({ page, fixtureServer }) => {
    test.setTimeout(60_000);
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    await signIn(page, '/networking', editor);
    for (const [path, region, assetId, name, componentId] of [
      ['/networking', 'Demo switch', 'fabric', 'p3', 'p3'],
      ['/networking', 'Demo switch', 'fabric', 'Demo switch'],
      ['/power', 'Demo PDU A', 'strip-a', 'o1', 'o1'],
      ['/power', 'Demo PDU A', 'strip-a', 'Demo PDU A'],
      ['/power', 'Demo UPS', 'standby', 'Demo UPS'],
      ['/nodes', undefined, 'compute', 'Dual-fed node'],
    ] as const) {
      await page.goto(path);
      await expect(page.getByText('Manage assets and components', { exact: true })).toBeVisible();
      await expect(page.locator('details[open]')).toHaveCount(0);
      const area = region ? page.getByRole('region', { name: region, exact: true }) : page;
      const row = componentId ? area.getByRole('row').filter({
        has: page.getByRole('cell', { name, exact: true }),
      }) : area;
      const trigger = row.getByRole('button', { name: 'Edit ' + (componentId ? region + ' / ' + name : name), exact: true });
      if (path === '/nodes') {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.getByRole('link', { name, exact: true }).focus();
        await page.keyboard.press('Tab');
        await expect(trigger).toBeFocused();
        await expect(trigger).toBeInViewport();
      }
      const dialog = await openDraft(page, trigger, componentId ? 'Edit component' : 'Edit asset');
      const field = dialog.getByLabel(componentId ? 'Label' : 'Name', { exact: true });
      await expect(field).toHaveValue(name);
      await field.fill(name + ' updated');
      const target = assetsPath + '/' + assetId + (componentId ? '/components/' + componentId : '');
      const reply = inventoryReply(page, 'PATCH', target);
      await saveEdit(dialog);
      const response = await reply;
      expect(response.status()).toBe(200);
      expect(response.request().postDataJSON()).toEqual({ [componentId ? 'label' : 'name']: name + ' updated' });
      const asset = (await readInventory(page)).inventory.assets.find(({ id }) => id === assetId);
      if (componentId) expect(asset?.components.find(({ id }) => id === componentId)?.label).toBe(name + ' updated');
      else expect(asset?.name).toBe(name + ' updated');
    }
    await page.getByRole('link', { name: 'Dual-fed node updated', exact: true }).click();
    await expect(page).toHaveURL('/nodes/compute');
    await expect(page.getByRole('heading', { name: 'Dual-fed node updated', level: 1 })).toBeVisible();
  });

  test('keeps inventory row actions editor-only', async ({ page, fixtureServer }) => {
    const calls: string[] = [];
    page.on('request', (request) => {
      if (new URL(request.url()).pathname === inventoryPath) calls.push(request.method());
    });
    await signIn(page, '/networking', fixtureServer.accounts.viewer);
    await expect(page.getByRole('region', { name: 'Demo switch' }).getByRole('cell', { name: 'p3' })).toBeVisible();
    await expect(page.getByRole('button', { name: /^Edit / })).toHaveCount(0);
    await expect(page.getByRole('columnheader', { name: 'Actions', exact: true })).toHaveCount(0);
    await expect(page.getByRole('region', { name: 'Inventory editing' })).toHaveCount(0);
    await page.goto('/power');
    await expect(page.getByRole('region', { name: 'Demo PDU A' }).getByRole('cell', { name: 'o1' })).toBeVisible();
    await expect(page.getByRole('region', { name: 'Demo UPS' })).toBeVisible();
    await expect(page.getByRole('button', { name: /^Edit / })).toHaveCount(0);
    await expect(page.getByRole('columnheader', { name: 'Actions', exact: true })).toHaveCount(0);
    await expect(page.getByText('Manage assets and components')).toHaveCount(0);
    await page.goto('/nodes');
    const node = page.getByRole('link', { name: 'Dual-fed node', exact: true });
    await expect(node).toBeVisible();
    await expect(page.getByRole('button', { name: /^Edit / })).toHaveCount(0);
    await expect(page.getByRole('columnheader', { name: 'Actions', exact: true })).toHaveCount(0);
    await expect(page.getByRole('region', { name: 'Inventory editing' })).toHaveCount(0);
    await node.click();
    await expect(page).toHaveURL('/nodes/compute');
    await expect(page.getByRole('heading', { name: 'Dual-fed node', level: 1 })).toBeVisible();
    expect(calls).toEqual([]);
  });

  test('restores focus when the edited row moves', async ({ page, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    await signIn(page, '/power', editor);
    await openDetails(page, 'Manage assets and components');
    const pduTools = page.getByRole('listitem').filter({
      has: page.getByRole('button', { name: 'Retire Demo PDU A', exact: true }),
    });
    const bank = await openDraft(page, pduTools.getByRole('button', { name: 'Add bank', exact: true }), 'Add bank');
    await bank.getByLabel('Label').fill('Second bank');
    await saveEdit(bank);
    await openDetails(page, 'Manage assets and components');

    const move = await openDraft(page, editRow(page, 'Demo PDU A / o2', 'Demo PDU A'), 'Edit component');
    await move.getByLabel('Bank').selectOption({ label: 'Second bank' });
    await saveEdit(move);
    const bankTable = page.getByRole('table', { name: 'Bank Second bank', exact: true });
    await expect(bankTable.getByRole('cell', { name: 'o2', exact: true })).toBeVisible();
    await expect(inventoryFeedback(page)).toBeFocused();
    await expect(inventoryStatus(page)).toHaveText('Inventory saved.');

    await page.goto('/nodes/inventory-only');
    await openDetails(page, 'Manage assets and components');
    const retire = await startDraft(page, 'Retire Inventory-only node', 'Retire asset');
    await retire.getByRole('button', { name: 'Retire asset', exact: true }).click();
    await expect(page.getByText('Node not found', { exact: true })).toBeVisible();
    await expect(inventoryFeedback(page)).toBeFocused();
    await expect(inventoryStatus(page)).toHaveText('Inventory saved.');
  });

  test('keeps a stale draft open when another editor retires the target', async ({ page, browser, fixtureServer }) => {
    const { editor, otherEditor } = fixtureServer.accounts;
    if (!editor || !otherEditor) throw new Error('Two editor accounts are required');
    await signIn(page, '/nodes', editor);
    const previous = await readInventory(page);
    const dialog = await openDraft(page, editRow(page, 'Inventory-only node'), 'Edit asset');
    await dialog.getByLabel('Name', { exact: true }).fill('Draft for retired node');
    const other = await browser.newPage({ baseURL: fixtureServer.origin });
    try {
      await signIn(other, '/nodes/inventory-only', otherEditor);
      await openDetails(other, 'Manage assets and components');
      const retire = await startDraft(other, 'Retire Inventory-only node', 'Retire asset');
      await retire.getByRole('button', { name: 'Retire asset', exact: true }).click();
      await expect(other.getByText('Node not found', { exact: true })).toBeVisible();
    } finally {
      await other.close();
    }
    await reviewStaleEdit(page, dialog, previous.etag);
    await expect(dialog.getByLabel('Name', { exact: true })).toHaveValue('Draft for retired node');
    await expect(dialog.getByText('This item is no longer available for editing')).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Save', exact: true })).toBeDisabled();
    await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');
  });

  test('announces each committed inventory save', async ({ page, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    await signIn(page, '/networking', editor);
    const status = inventoryStatus(page);
    await expect(status).toHaveAttribute('aria-atomic', 'true');
    await expect(status).toHaveText('');
    const region = await status.elementHandle();
    const path = assetsPath + '/fabric';
    const before = await readInventory(page);
    const first = await openDraft(page, editRow(page, 'Demo switch', 'Demo switch'), 'Edit asset');
    await first.getByLabel('Name', { exact: true }).fill('First saved switch');

    let signalHeld!: () => void;
    const held = new Promise<void>((resolve) => { signalHeld = resolve; });
    let release!: () => void;
    const released = new Promise<void>((resolve) => { release = resolve; });
    await page.route(path, async (route) => {
      signalHeld();
      await released;
      await route.continue();
    }, { times: 1 });
    const committed = inventoryReply(page, 'PATCH', path);
    try {
      await first.getByRole('button', { name: 'Save', exact: true }).click();
      await held;
      await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');
    } finally {
      release();
    }
    expect((await committed).status()).toBe(200);
    await expect(first).toBeHidden();
    await expect(status).toHaveText('Inventory saved.');
    expect(await status.evaluate((node, original) => node === original, region)).toBe(true);
    const after = await readInventory(page);
    expect(after.etag).not.toBe(before.etag);
    expect(namedAsset(after.inventory, 'First saved switch').id).toBe('fabric');

    const second = await openDraft(page, editRow(page, 'First saved switch', 'First saved switch'), 'Edit asset');
    await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');
    await second.getByLabel('Name', { exact: true }).fill('Second saved switch');
    await saveEdit(second);
    await expect(status).toHaveText('Inventory saved.');
    await expect(page.getByRole('region', { name: 'Second saved switch' })).toBeVisible();
    const secondSave = await readInventory(page);
    expect(secondSave.etag).not.toBe(after.etag);
    expect(namedAsset(secondSave.inventory, 'Second saved switch').id).toBe('fabric');

    const denied = await openDraft(page, editRow(page, 'Second saved switch', 'Second saved switch'), 'Edit asset');
    await denied.getByLabel('Management address').fill('192.0.2.16');
    await page.route(path, async (route) => {
      const reply = await route.fetch({ headers: { ...await route.request().allHeaders(), 'x-csrf-token': 'invalid' } });
      await route.fulfill({ response: reply });
    }, { times: 1 });
    const forbidden = inventoryReply(page, 'PATCH', path);
    await denied.getByRole('button', { name: 'Save', exact: true }).click();
    expect((await forbidden).status()).toBe(403);
    await expect(denied.getByText('This session cannot edit inventory')).toBeVisible();
    await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');
    await page.route(path, (route) => route.abort(), { times: 1 });
    await denied.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(denied.getByText('Could not save inventory')).toBeVisible();
    await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');
    await denied.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
    expect(namedAsset((await readInventory(page)).inventory, 'Second saved switch').management_address).toBeNull();
  });

  test('shows only allowlisted field errors and keeps edits', async ({ page, fixtureServer }) => {
    test.setTimeout(60_000);
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    const marker = 'PRIVATE-VALIDATION-MARKER';
    const attempted = marker + 'x'.repeat(120);
    await signIn(page, '/networking', editor);
    const assetPath = assetsPath + '/fabric';
    const dialog = await openDraft(page, editRow(page, 'Demo switch', 'Demo switch'), 'Edit asset');
    const address = dialog.getByLabel('Management address');
    await address.fill(attempted);
    const save = dialog.getByRole('button', { name: 'Save', exact: true });
    const invalidAddress = inventoryReply(page, 'PATCH', assetPath);
    await save.click();
    const response = await invalidAddress;
    expect(response.status()).toBe(422);
    expect(response.request().postDataJSON()).toEqual({ management_address: attempted });
    const issue = { type: 'invalid_request', loc: ['body'], msg: 'Invalid request', field: 'management_address' };
    expect(await response.json()).toEqual({ detail: [issue] });
    expect(await response.text()).not.toContain(marker);
    await expect(address).toHaveValue(attempted);
    await expect(address).toHaveAttribute('aria-invalid', 'true');
    await expect(address).toHaveAccessibleDescription('Enter a management address of up to 120 characters.');
    await expect(dialog.getByLabel('Name', { exact: true })).not.toHaveAttribute('aria-invalid', 'true');
    await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');

    const original = await response.json() as { detail: typeof issue[] };
    for (const body of ['{', JSON.stringify({ detail: [{ ...original.detail[0], field: marker, msg: marker }] }),
      JSON.stringify({ detail: marker })]) {
      await address.fill(attempted + body.length);
      await expect(address).not.toHaveAttribute('aria-invalid', 'true');
      await page.route(assetPath, (route) => route.fulfill({ status: 422, contentType: 'application/json', body }), { times: 1 });
      const rejected = inventoryReply(page, 'PATCH', assetPath);
      await save.click();
      expect((await rejected).status()).toBe(422);
      await expect(dialog.getByText('Check the requested values and endpoint selections')).toBeVisible();
      await expect(dialog.getByText(marker)).toHaveCount(0);
      await expect(address).toHaveValue(attempted + body.length);
      await expect(dialog.locator('[aria-invalid="true"]')).toHaveCount(0);
    }
    await address.fill('192.0.2.42');
    const valid = inventoryReply(page, 'PATCH', assetPath);
    await saveEdit(dialog);
    expect((await valid).status()).toBe(200);
    expect(namedAsset((await readInventory(page)).inventory, 'Demo switch').management_address).toBe('192.0.2.42');

    async function receivedValidation(method: string, path: string, bodyOverride: Record<string, unknown>,
      saveButton: Locator): Promise<PlaywrightResponse> {
      await page.route(path, async (route) => {
        const body = route.request().postDataJSON() as Record<string, unknown>;
        const response = await route.fetch({ postData: { ...body, ...bodyOverride } });
        await route.fulfill({ response });
      }, { times: 1 });
      const pending = inventoryReply(page, method, path);
      await saveButton.click();
      const rejected = await pending;
      expect(rejected.status()).toBe(422);
      expect(await rejected.text()).not.toContain(marker);
      return rejected;
    }

    const link = await startDraft(page, 'Add link');
    await link.getByLabel('Switch port').selectOption('fabric/p3');
    await link.getByLabel('Node interface').selectOption('compute/eth0');
    await link.getByLabel('Evidence note').fill('Synthetic wiring validation');
    await link.getByLabel('I verified these endpoints').check();
    const endpointError = await receivedValidation('POST', inventoryPath + '/links',
      { a: { asset_id: marker, component_id: marker }, confirmed: false }, link.getByRole('button', { name: 'Save' }));
    expect(await endpointError.json()).toEqual({ detail: [{ ...issue, field: 'a' }, { ...issue, field: 'confirmed' }] });
    await expect(link.getByLabel('Switch port')).toHaveAccessibleDescription('Select the first endpoint again.');
    await expect(link.getByLabel('I verified these endpoints')).toHaveAccessibleDescription('Confirm that you verified the endpoints.');
    await link.getByLabel('Switch port').selectOption('fabric/p1');
    await expect(link.getByLabel('Switch port')).not.toHaveAttribute('aria-invalid', 'true');
    await expect(link.getByLabel('I verified these endpoints')).not.toHaveAttribute('aria-invalid', 'true');
    await link.getByRole('button', { name: 'Cancel' }).click();

    const port = await openDraft(page, editRow(page, 'Demo switch / p3', 'Demo switch'), 'Edit component');
    await port.getByLabel('Label').fill('Attempted port label');
    const hiddenBank = await receivedValidation('PATCH', assetPath + '/components/p3', { bank_id: marker },
      port.getByRole('button', { name: 'Save' }));
    expect(await hiddenBank.json()).toEqual({ detail: [{ ...issue, field: 'bank_id' }] });
    await expect(port.getByLabel('Bank')).toHaveCount(0);
    await expect(port.getByLabel('Label')).not.toHaveAttribute('aria-invalid', 'true');
    await expect(port.getByText('Check the requested values and endpoint selections')).toBeVisible();
    await port.getByRole('button', { name: 'Cancel' }).click();

    await page.goto('/power');
    const outlet = await openDraft(page, editRow(page, 'Demo PDU A / o2', 'Demo PDU A'), 'Edit component');
    await outlet.getByLabel('Label').fill('Attempted outlet label');
    const outletError = await receivedValidation('PATCH', assetsPath + '/strip-a/components/o2', { bank_id: marker },
      outlet.getByRole('button', { name: 'Save' }));
    expect(await outletError.json()).toEqual({ detail: [{ ...issue, field: 'bank_id' }] });
    await expect(outlet.getByLabel('Bank')).toHaveAttribute('aria-invalid', 'true');
    await expect(outlet.getByLabel('Bank')).toHaveAccessibleDescription('Select an available bank.');
    await expect(outlet.getByLabel('Label')).toHaveValue('Attempted outlet label');
    await expect(inventoryFeedback(page).locator('[role="status"]')).toHaveText('');
  });

  for (const stage of ['panel', 'open', 'review', 'create', 'update'] as const) {
    test('ends the session on a rejected inventory request · ' + stage, async ({ page, context, request, fixtureServer }) => {
      const { editor } = fixtureServer.accounts;
      if (!editor) throw new Error('Editor account was not provisioned');
      await signIn(page, stage === 'panel' ? '/audit' : '/networking', editor);
      const trigger = editRow(page, 'Demo switch', 'Demo switch');
      const panel = page.getByText('Manage assets and components', { exact: true });
      if (stage !== 'panel') await expect(panel).toBeVisible();

      if (stage === 'create' || stage === 'update') {
        const create = stage === 'create';
        const dialog = create
          ? await startDraft(page, 'Add switch') : await openDraft(page, trigger, 'Edit asset');
        await dialog.getByLabel('Name', { exact: true }).fill('Rejected synthetic save');
        await context.clearCookies();
        const refused = inventoryReply(page, create ? 'POST' : 'PATCH', create ? assetsPath : assetsPath + '/fabric');
        await dialog.getByRole('button', { name: 'Save', exact: true }).click();
        expect((await refused).status()).toBe(401);
      } else {
        let dialog: Locator | undefined;
        if (stage === 'review') {
          dialog = await openDraft(page, trigger, 'Edit asset');
          await dialog.getByLabel('Name', { exact: true }).fill('Draft name');
          const other = await context.newPage();
          try {
            await other.goto('/networking');
            await addAsset(other, 'switch', 'Concurrent fixture switch');
          } finally {
            await other.close();
          }
          const stale = inventoryReply(page, 'PATCH', assetsPath + '/fabric');
          await dialog.getByRole('button', { name: 'Save', exact: true }).click();
          expect((await stale).status()).toBe(412);
        }
        const unauthorized = await request.get(inventoryPath);
        expect(unauthorized.status()).toBe(401);
        await page.route(inventoryPath, (route) => route.fulfill({ response: unauthorized }), { times: 1 });
        const refused = inventoryReply(page, 'GET', inventoryPath);
        if (stage === 'panel') await page.getByRole('link', { name: 'Networking', exact: true }).click();
        else if (dialog) await dialog.getByRole('button', { name: 'Refresh and review' }).click();
        else await trigger.click();
        expect((await refused).status()).toBe(401);
      }
      await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
      await expect(panel).toHaveCount(0);
      await expect(page.getByText('Inventory saved.', { exact: true })).toHaveCount(0);
    });
  }

  test('ignores a late unauthorized reply to an abandoned draft read', async ({ page, request, fixtureServer }) => {
    const { editor } = fixtureServer.accounts;
    if (!editor) throw new Error('Editor account was not provisioned');
    await signIn(page, '/networking', editor);
    await expect(page.getByText('Manage assets and components', { exact: true })).toBeVisible();
    const unauthorized = await request.get(inventoryPath);
    expect(unauthorized.status()).toBe(401);
    await page.evaluate(({ path, body, status }) => {
      const fetchLive = window.fetch.bind(window);
      window.fetch = async (input, init) => {
        if (input !== path) return fetchLive(input, init);
        window.fetch = fetchLive;
        const root = document.documentElement;
        root.dataset.lateReply = 'pending';
        init?.signal?.addEventListener('abort', () => { root.dataset.lateReply = 'aborted'; }, { once: true });
        await new Promise<void>((release) => {
          window.addEventListener('release-late-reply', () => release(), { once: true });
        });
        root.dataset.lateReply = 'released';
        return new Response(body, { status });
      };
    }, { path: inventoryPath, body: await unauthorized.text(), status: unauthorized.status() });

    const trigger = editRow(page, 'Demo switch', 'Demo switch');
    await trigger.click();
    const dialog = page.getByRole('dialog', { name: 'Edit asset' });
    await expect(page.locator('html')).toHaveAttribute('data-late-reply', 'pending');
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();
    await expect(page.locator('html')).toHaveAttribute('data-late-reply', 'aborted');
    await page.evaluate(() => window.dispatchEvent(new Event('release-late-reply')));
    await expect(page.locator('html')).toHaveAttribute('data-late-reply', 'released');
    await expect(page.getByRole('button', { name: 'Sign out', exact: true })).toBeVisible();
    const fresh = inventoryReply(page, 'GET', inventoryPath);
    await openDraft(page, trigger, 'Edit asset');
    expect((await fresh).status()).toBe(200);
  });
});
