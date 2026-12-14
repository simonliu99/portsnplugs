import { defineConfig } from '@playwright/test';

const baseURL = process.env.PORTSNPLUGS_BROWSER_URL;
if (!baseURL) throw new Error('Run the browser suite through scripts/sequence');

export default defineConfig({
  testDir: './e2e',
  forbidOnly: true,
  reporter: 'list',
  workers: 1,
  timeout: 20_000,
  use: { baseURL, browserName: 'chromium' },
});
