import { defineConfig } from '@playwright/test';
import stock from '../../playwright.config';

export default defineConfig({
  ...stock,
  testDir: '.',
  testMatch: 'controls.case.ts',
  outputDir: process.env.PORTSNPLUGS_CONTROLS_RUN + '/results',
  use: { ...stock.use, ignoreHTTPSErrors: true },
});
