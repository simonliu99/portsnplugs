import eslint from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['src/api.generated.ts', 'dist/**'] },
  eslint.configs.recommended,
  tseslint.configs.recommended,
);
