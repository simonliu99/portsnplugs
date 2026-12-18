import { defineConfig } from '@playwright/test';
import stock from '../../playwright.config';

export default defineConfig({
  ...stock,
  testDir: '.',
  testMatch: 'controls.case.ts',
  use: { ...stock.use, ignoreHTTPSErrors: true },
});
