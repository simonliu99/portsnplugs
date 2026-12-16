import { expect, type Locator, type Page } from '@playwright/test';
import type { Schema } from '../src/api';
import { signIn, test } from './fixtures';

test.use({ seeded: false });

const accountsPath = '/api/v1/accounts';
const replacement = 'synthetic password replacement';
const accountTable = (page: Page) => page.getByRole('table', { name: 'Accounts', exact: true });
const row = (page: Page, username: string) => accountTable(page).getByRole('row').filter({
  has: page.getByRole('cell', { name: username, exact: true }),
});
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const signedOut = (page: Page) => expect(button(page, 'Sign in')).toBeVisible();

async function manage(page: Page, path: string, method = 'POST', data?: { role: 'viewer' | 'editor' }) {
  const session = await page.request.get('/auth/session');
  expect(session.status()).toBe(200);
  const { csrf_token } = await session.json() as Schema['SessionView'];
  return page.request.fetch(path, {
    method, data, headers: { Origin: new URL(page.url()).origin, 'X-CSRF-Token': csrf_token },
  });
}

async function listed(page: Page) {
  const response = await manage(page, accountsPath + '/list');
  expect(response.status()).toBe(200);
  return (await response.json() as Schema['AccountList']).accounts;
}

async function create(page: Page, username: string, role: 'viewer' | 'editor') {
  await button(page, 'Create account').click();
  const modal = dialog(page, 'Create account');
  await modal.getByLabel('Username').fill(username);
  await modal.getByLabel('Role').selectOption(role);
  await modal.getByLabel('Initial password').fill(replacement);
  await button(modal, 'Create account').click();
  await expect(modal).toBeHidden();
  await expect(row(page, username).getByRole('cell', { name: role, exact: true })).toBeVisible();
}

test('an editor manages accounts and sees the audit trail', async ({ page, browser, fixtureServer }) => {
  const { editor, otherEditor } = fixtureServer.accounts;
  if (!editor || !otherEditor) throw new Error('Both editors must be provisioned');
  await signIn(page, '/networking', editor);
  await page.getByRole('link', { name: 'Accounts', exact: true }).click();
  await expect(page).toHaveTitle('Accounts | Ports and Plugs');
  await expect(row(page, editor.username).getByRole('cell', { name: 'editor', exact: true })).toBeVisible();
  await expect(row(page, otherEditor.username).getByRole('cell', { name: 'editor', exact: true })).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/networking');
  await button(page, 'More').click();
  await dialog(page, 'More').getByRole('link', { name: 'Accounts', exact: true }).click();
  await expect(accountTable(page)).toBeVisible();
  await page.setViewportSize({ width: 1150, height: 800 });
  await create(page, 'browser-viewer', 'viewer');
  await create(page, 'browser-editor', 'editor');

  const other = await browser.newContext({ baseURL: fixtureServer.origin });
  try {
    const target = await other.newPage();
    await signIn(target, '/networking', otherEditor);
    await button(row(page, otherEditor.username), 'Change role').click();
    await button(dialog(page, `Change role for ${otherEditor.username}`), 'Change role').click();
    await expect(row(page, otherEditor.username).getByRole('cell', { name: 'viewer', exact: true })).toBeVisible();
    expect((await target.request.get('/auth/session')).status()).toBe(401);

    await signIn(target, '/networking', otherEditor);
    await button(row(page, otherEditor.username), 'Sign out everywhere').click();
    await button(dialog(page, `Sign out everywhere for ${otherEditor.username}`), 'Sign out everywhere').click();
    await expect(page.getByText('Sessions revoked.', { exact: true })).toBeVisible();
    expect((await target.request.get('/auth/session')).status()).toBe(401);

    await button(row(page, otherEditor.username), 'Reset password').click();
    const reset = dialog(page, `Reset password for ${otherEditor.username}`);
    await expect(page.getByLabel('Generated password')).toHaveCount(0);
    await button(reset, 'Reset password').click();
    const value = reset.getByLabel('Generated password');
    await expect(value).toBeVisible();
    const password = await value.innerText();
    await button(reset, 'Done').click();
    await expect(reset).toBeHidden();
    expect(await page.evaluate((secret) => document.body.textContent!.includes(secret), password)).toBe(false);
    await page.reload();
    await expect(accountTable(page)).toBeVisible();
    expect(await page.evaluate((secret) => document.body.textContent!.includes(secret), password)).toBe(false);
    await signIn(target, '/networking', { username: otherEditor.username, password });

    await button(row(page, otherEditor.username), 'Disable account').click();
    await button(dialog(page, `Disable account for ${otherEditor.username}`), 'Disable account').click();
    await expect(row(page, otherEditor.username).getByRole('cell', { name: 'Disabled', exact: true })).toBeVisible();
    expect((await target.request.get('/auth/session')).status()).toBe(401);
    expect((await page.request.get('/auth/session')).status()).toBe(200);
  } finally {
    await other.close();
  }

  await page.getByRole('link', { name: 'Audit', exact: true }).click();
  await expect(page).toHaveTitle('Audit | Ports and Plugs');
  for (const action of ['Account created', 'Account role changed', 'Account sessions revoked', 'Account password reset', 'Account disabled']) {
    const entries = page.getByRole('table', { name: 'Audit events', exact: true }).getByRole('row').filter({
      hasText: action,
    }).filter({ hasText: editor.username });
    await expect(entries.first()).toBeVisible();
  }
});

test('a delayed reset stays with its initiating dialog', async ({ page, fixtureServer }) => {
  const { editor, otherEditor, viewer } = fixtureServer.accounts;
  if (!editor || !otherEditor) throw new Error('Both editors must be provisioned');
  await signIn(page, '/accounts', editor);
  await expect(row(page, editor.username).getByRole('cell', { name: 'editor', exact: true })).toBeVisible();
  await expect(row(page, otherEditor.username).getByRole('cell', { name: 'editor', exact: true })).toBeVisible();
  await page.evaluate(() => {
    const root = document.documentElement;
    root.dataset.resetCompletions = '0';
    document.addEventListener('accounts:reset-settled', () => {
      root.dataset.resetCompletions = String(Number(root.dataset.resetCompletions) + 1);
    });
  });
  const html = page.locator('html');
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let committed!: (result: { status: number; password?: string }) => void;
  const committedReset = new Promise<{ status: number; password?: string }>((resolve) => { committed = resolve; });
  await page.route(/\/api\/v1\/accounts\/[0-9a-f]{32}\/reset$/, async (route) => {
    try {
      const response = await route.fetch();
      const data = await response.json() as Partial<Schema['PasswordReset']>;
      committed({ status: response.status(), password: data.password });
      await gate;
      await route.fulfill({ response });
    } catch {
      committed({ status: 0 });
      throw new Error('Could not hold and deliver the real reset response');
    }
  }, { times: 1 });
  try {
    await button(row(page, otherEditor.username), 'Reset password').click();
    const first = dialog(page, `Reset password for ${otherEditor.username}`);
    await button(first, 'Reset password').click();
    const held = await committedReset;
    expect(held.status).toBe(200);
    expect(Boolean(held.password)).toBe(true);
    await expect(button(first, 'Reset password')).toBeDisabled();
    await button(first, 'Cancel').click();
    await expect(first).toBeHidden();

    await button(row(page, viewer.username), 'Reset password').click();
    const second = dialog(page, `Reset password for ${viewer.username}`);
    await expect(second).toBeVisible();
    release();
    await expect(html).toHaveAttribute('data-reset-completions', '1');
    await expect(second.getByLabel('Generated password')).toHaveCount(0);
    const leaked = await page.evaluate((secret) => Boolean(secret && document.body.textContent!.includes(secret)), held.password);
    expect(leaked, 'The abandoned reset password appeared in the replacement dialog').toBe(false);

    const [response] = await Promise.all([
      page.waitForResponse((reply) => new URL(reply.url()).pathname.endsWith('/reset')),
      button(second, 'Reset password').click(),
    ]);
    expect(response.status()).toBe(200);
    await expect(html).toHaveAttribute('data-reset-completions', '2');
    const displayed = await second.getByLabel('Generated password').innerText();
    const { password } = await response.json() as Schema['PasswordReset'];
    expect(displayed === password, 'The open dialog must display its own reset password').toBe(true);
    await button(second, 'Done').click();
  } finally {
    release();
  }
});

test('a viewer is denied Accounts and can manage their own session', async ({ page, browser, fixtureServer }) => {
  const { viewer } = fixtureServer.accounts;
  let listCalls = 0;
  page.on('request', (request) => { if (new URL(request.url()).pathname === accountsPath + '/list') listCalls += 1; });
  await signIn(page, '/networking', viewer);
  await expect(page.getByRole('link', { name: 'Accounts', exact: true })).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(button(page, 'More')).toHaveCount(0);
  await page.goto('/accounts');
  await expect(page).toHaveTitle('Accounts | Ports and Plugs');
  await expect(page.getByText('Access denied. Account management requires editor access.')).toBeVisible();
  await expect(accountTable(page)).toHaveCount(0);
  expect(listCalls).toBe(0);
  await expect(button(page, 'Sign out')).toBeVisible();
  await expect(button(page, 'Sign out everywhere')).toBeVisible();

  const other = await browser.newContext({ baseURL: fixtureServer.origin });
  try {
    const second = await other.newPage();
    await signIn(second, '/networking', viewer);
    await button(page, 'Sign out').click();
    await signedOut(page);
    expect((await page.request.get('/auth/session')).status()).toBe(401);
    expect((await second.request.get('/auth/session')).status()).toBe(200);

    await signIn(page, '/accounts', viewer);
    await button(page, 'Sign out everywhere').click();
    await button(dialog(page, 'Sign out everywhere'), 'Sign out everywhere').click();
    await signedOut(page);
    expect((await page.request.get('/auth/session')).status()).toBe(401);
    expect((await second.request.get('/auth/session')).status()).toBe(401);

    await signIn(page, '/accounts', viewer);
    const change = button(page, 'Change password');
    await change.focus();
    await page.keyboard.press('Enter');
    const password = dialog(page, 'Change password');
    await expect(password.getByLabel('Current password', { exact: true })).toBeFocused();
    await password.getByLabel('Current password', { exact: true }).fill('unsubmitted secret');
    await page.keyboard.press('Escape');
    await expect(password).toBeHidden();
    await expect(change).toBeFocused();
    await change.click();
    const current = password.getByLabel('Current password', { exact: true });
    await expect(current).toHaveValue('');
    await current.fill(viewer.password);
    await password.getByLabel('New password', { exact: true }).fill(replacement);
    const confirmation = password.getByLabel('Confirm new password', { exact: true });
    await confirmation.fill('different password');
    await button(password, 'Change password').click();
    await expect(password.getByRole('alert')).toHaveText('The passwords do not match.');
    await confirmation.fill(replacement);
    await button(password, 'Change password').click();
    await signedOut(page);
    await expect(page.getByText('Password changed. Sign in again.', { exact: true })).toBeVisible();
    await signIn(page, '/accounts', { username: viewer.username, password: replacement });
    expect((await page.request.get('/auth/session')).status()).toBe(200);
    expect(listCalls).toBe(0);
  } finally {
    await other.close();
  }
});

test('the last editor sees the refusal and can sign in after an allowed self change', async ({ page, fixtureServer }) => {
  const { editor, otherEditor } = fixtureServer.accounts;
  if (!editor || !otherEditor) throw new Error('Both editors must be provisioned');
  await signIn(page, '/accounts', editor);
  const initial = (await listed(page)).filter((account) => account.enabled && account.role === 'editor');
  expect(initial.map((account) => account.username).sort()).toEqual([editor.username, otherEditor.username].sort());
  const spare = initial.find((account) => account.username === otherEditor.username)!;
  const demoted = await manage(page, `${accountsPath}/${spare.id}/role`, 'PATCH', { role: 'viewer' });
  expect(demoted.status()).toBe(204);
  const remaining = (await listed(page)).filter((account) => account.enabled && account.role === 'editor');
  expect(remaining.map((account) => account.username)).toEqual([editor.username]);
  await button(page, 'Refresh').click();
  await expect(row(page, otherEditor.username).getByRole('cell', { name: 'viewer', exact: true })).toBeVisible();

  for (const name of ['Disable account', 'Change role']) {
    await button(row(page, editor.username), name).click();
    const modal = dialog(page, `${name} for ${editor.username}`);
    await button(modal, name).click();
    await expect(modal.getByRole('alert')).toContainText('The site must keep an enabled editor.');
    const session = await page.request.get('/auth/session');
    expect(session.status()).toBe(200);
    expect((await session.json() as Schema['SessionView']).role).toBe('editor');
    await button(modal, 'Cancel').click();
    await expect(modal).toBeHidden();
  }

  await create(page, 'spare-editor', 'editor');
  await button(row(page, editor.username), 'Change role').click();
  await button(dialog(page, `Change role for ${editor.username}`), 'Change role').click();
  await signedOut(page);
  expect((await page.request.get('/auth/session')).status()).toBe(401);
  await signIn(page, '/accounts', editor);
  await expect(page.getByText('Access denied. Account management requires editor access.')).toBeVisible();
  await expect(accountTable(page)).toHaveCount(0);
});
