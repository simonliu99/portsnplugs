import { execFileSync } from 'node:child_process';
import { renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect } from '@playwright/test';
import { test } from './fixtures';

test('holds the synthetic browser after its fixture is ready', async ({ page, fixtureServer }, testInfo) => {
  const mode = process.env.PORTSNPLUGS_PROBE_MODE;
  const run = process.env.PORTSNPLUGS_BROWSER_RUN;
  if (!run || !mode) throw new Error('The isolated browser probe needs a mode and run directory');
  const response = await page.goto(fixtureServer.origin);
  expect(response?.ok()).toBe(true);
  const runnerGroup = Number(execFileSync('/bin/ps', ['-o', 'pgid=', '-p', String(process.pid)], {
    encoding: 'utf8',
  }).trim());
  const pending = join(run, 'probe-ready.pending');
  writeFileSync(pending, JSON.stringify({
    title: testInfo.title,
    file: testInfo.file,
    run,
    runnerGroup,
    job: process.env.RUN_QUEUE_JOB,
    attempt: process.env.RUN_QUEUE_ATTEMPT,
  }));
  renameSync(pending, join(run, 'probe-ready.json'));
  if (mode !== 'publication-error') await new Promise<void>(() => {});
});
