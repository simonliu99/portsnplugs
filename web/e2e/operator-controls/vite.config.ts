import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import stock from '../../vite.config';

export default defineConfig({
  ...stock,
  root: fileURLToPath(new URL('.', import.meta.url)),
});
