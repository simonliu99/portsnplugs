import { expect, type Locator, type Page } from '@playwright/test';
import type { Schema } from '../src/api';
import { signIn, test } from './fixtures';

const initial = '2026-12-05T12:00:01Z';
const later = '2026-12-05T12:02:01Z';
const fresh = 'Fresh at last successful load';
const states = [
  { quality: 'fresh', label: fresh, failure: null, reason: null, time: initial },
  { quality: 'stale', label: 'Stale', failure: null, reason: 'Observation has expired', time: initial },
  { quality: 'uncertain', label: 'Time uncertain', failure: 'clock_uncertain', reason: 'Observation time is uncertain', time: initial },
  { quality: 'mismatch', label: 'Identity mismatch', failure: 'identity_mismatch', reason: 'Source identity mismatch', time: initial },
  { quality: 'stale', label: 'Stale', failure: 'timeout', reason: 'Source read failed', time: initial },
  { quality: 'unknown', label: 'Unknown', failure: 'timeout', reason: 'Source read failed', time: null },
  { quality: 'fresh', label: fresh, failure: null, reason: null, time: later },
] as const;
type State = typeof states[number];
type Dashboard = Partial<Schema['Networking'] & Schema['Power'] & Schema['NodeDetail']>;

function applyState(data: Dashboard, state: State) {
  const observed = state.time !== null;
  const reversed = state.time === later;
  function observation(source: Schema['SourceState'] | null): Schema['SourceState'] {
    if (!source) throw new Error('The fixture response has no observation binding');
    return {
      ...source, capability: 'reader', mode: 'live', quality: state.quality, collected_at: state.time,
      sample_at: null, last_attempt_at: state.reason === null ? state.time : later,
      identity: state.quality === 'mismatch' || (state.failure === 'timeout' && observed)
        ? 'mismatch' : observed ? 'verified' : 'unknown',
      failure: state.failure, reason: state.reason,
    };
  }
  function switches(items: Schema['SwitchView'][]) {
    return items.map<Schema['SwitchView']>((item) => ({
      ...item, observation: observation(item.observation),
      ports: item.ports.map((port) => ({
        ...port, admin_state: {
          value: observed ? ((port.id === 'p3') !== reversed ? 'down' : 'up') : null,
          unit: null, reason: observed ? null : 'Not observed',
        },
      })),
    }));
  }
  function pdus(items: Schema['PduView'][]) {
    return items.map<Schema['PduView']>((item) => ({
      ...item, observation: observation(item.observation),
      banks: item.banks.map((bank) => ({
        ...bank, outlets: bank.outlets.map((outlet) => ({
          ...outlet, energized: {
            value: observed ? (item.asset.id === 'strip-a') === ((outlet.id === 'o1') === reversed) : null,
            unit: null, reason: observed ? null : 'Not observed',
          },
        })),
      })),
    }));
  }
  if (data.switches) data.switches = switches(data.switches);
  if (data.pdus) data.pdus = pdus(data.pdus);
  if (data.node) data.node = { ...data.node, switches: switches(data.node.switches), pdus: pdus(data.node.pdus) };
  return data;
}

type Row = { panel: string; part: string; before: string; after: string; link?: string };
const port = { panel: 'Demo switch', part: 'p3', before: 'Down', after: 'Up' };
const outlet = { panel: 'Demo PDU A', part: 'o1', before: 'De-energized', after: 'Energized' };
const views: { path: string; rows: Row[] }[] = [
  { path: '/networking', rows: [
    { panel: 'Demo switch', part: 'p2', before: 'Up', after: 'Down' },
    { ...port, link: '/nodes/compute' },
  ] },
  { path: '/power', rows: [
    { ...outlet, link: '/nodes/compute' },
    { panel: 'Demo PDU A', part: 'o2', before: 'Energized', after: 'De-energized' },
  ] },
  { path: '/nodes/compute', rows: [
    { ...port, link: '/networking#fabric/p3' },
    { ...outlet, link: '/power#strip-a/o1' },
    { panel: 'Demo PDU B', part: 'o1', before: 'Energized', after: 'De-energized', link: '/power#strip-b/o1' },
  ] },
];

function getRow(page: Page, { panel, part }: Row): Locator {
  return page.getByRole('region', { name: panel, exact: true }).getByRole('row').filter({
    has: page.getByRole('cell', { name: part, exact: true }),
  });
}

async function expectState(page: Page, rows: Row[], state: State, historical = false) {
  for (const config of rows) {
    const row = getRow(page, config);
    const cell = row.getByRole('cell').nth(1);
    const value = state.time === later ? config.after : config.before;
    await expect(cell.getByText(state.time ? value : 'Not observed', { exact: true })).toBeVisible();
    if (historical) await expect(cell.getByText('Historical', { exact: true })).toBeVisible();
    else await expect(cell.getByText(state.label, { exact: true })).toBeVisible();
    if (historical || state.label !== fresh) await expect(cell.getByText(fresh, { exact: true })).toHaveCount(0);
    if (state.time) {
      await expect(cell.locator('time')).toHaveAttribute('datetime', state.time);
      await expect(cell.locator('time')).toHaveText(state.time === initial
        ? 'Dec 5, 2026, 12:00:01 PM UTC' : 'Dec 5, 2026, 12:02:01 PM UTC');
    } else {
      await expect(cell.locator('time')).toHaveCount(0);
    }
    if (state.reason) await expect(cell.getByText(state.reason, { exact: true })).toBeVisible();
    if (state.failure === 'timeout' && state.time) {
      await expect(cell.getByText('Identity mismatch', { exact: true })).toBeVisible();
    }
    if (config.link) await expect(row.getByRole('link')).toHaveAttribute('href', config.link);
  }
}

for (const { path, rows } of views) {
  test(`dates port and outlet state across dashboard reloads on ${path}`, async ({ page, fixtureServer }) => {
    await page.clock.setFixedTime(new Date(initial));
    const endpoint = '/api/v1' + path;
    let state: State = states[0];
    await page.route(endpoint, async (route) => {
      const response = await route.fetch();
      expect(response.status(), 'Authenticated dashboard response').toBe(200);
      await route.fulfill({ response, json: applyState(await response.json() as Dashboard, state) });
    });
    await signIn(page, path, fixtureServer.accounts.viewer);
    await expectState(page, rows, state);
    if (path === '/networking') {
      await expect(getRow(page, rows[1]).getByRole('cell', { name: '1,000 Mbps', exact: true })).toBeVisible();
      await expect(getRow(page, rows[1]).getByRole('cell', { name: '20', exact: true })).toBeVisible();
      await expect(getRow(page, rows[1]).getByRole('cell', {
        name: '02:00:00:00:00:01, 02:00:00:00:00:02', exact: true,
      })).toBeVisible();
    }

    let release!: () => void;
    const held = new Promise<void>((resolve) => { release = resolve; });
    await page.route(endpoint, async (route) => {
      await held;
      await route.fulfill({ status: 503 });
    }, { times: 1 });
    await page.clock.setFixedTime(new Date(later));
    const refresh = page.getByRole('button', { name: 'Refresh', exact: true });
    try {
      await Promise.all([
        page.waitForRequest((pending) => new URL(pending.url()).pathname === endpoint),
        refresh.click(),
      ]);
      await expect(refresh).toBeDisabled();
      await expectState(page, rows, states[0], true);
    } finally {
      release();
    }
    await expect(page.getByText('Could not load data', { exact: true })).toBeVisible();
    await expectState(page, rows, states[0], true);

    for (const next of states.slice(1)) {
      state = next;
      await refresh.click();
      await expect(refresh).toBeEnabled();
      await expectState(page, rows, state);
      await expect(page.getByText('Could not load data', { exact: true })).toHaveCount(0);
    }
  });
}
