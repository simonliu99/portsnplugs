import eslint from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['src/api.generated.ts', 'dist/**'] },
  eslint.configs.recommended,
  tseslint.configs.recommended,
  {
    files: ['src/**/*.{ts,tsx}', 'e2e/**/*.ts', 'playwright.config.ts'],
    ignores: ['src/components/ui/**'],
    rules: {
      'no-restricted-imports': ['error', {
        patterns: [{
          group: ['radix-ui', 'radix-ui/*', '@radix-ui/*', '@radix-ui/*/*'],
          message: 'Import UI primitives from @/components/ui',
        }],
      }],
    },
  },
);
