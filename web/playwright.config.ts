import { defineConfig } from '@playwright/test';

const baseURL = process.env.PORTSNPLUGS_BROWSER_URL;
const file = process.env.PORTSNPLUGS_BROWSER_PROGRESS;
if (!baseURL || !file) throw new Error('Run the browser suite through scripts/sequence');

export default defineConfig({
  testDir: './e2e',
  forbidOnly: true,
  reporter: [['list'], ['./e2e/progress-reporter.ts', { file }]],
  workers: 1,
  timeout: 20_000,
  use: { baseURL, browserName: 'chromium' },
});
