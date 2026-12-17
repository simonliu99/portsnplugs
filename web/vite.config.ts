import tailwindcss from '@tailwindcss/vite';
import { relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

function dependencyContributors(): Plugin {
  const root = fileURLToPath(new URL('.', import.meta.url));
  return {
    name: 'portsnplugs:dependency-contributors',
    apply: 'build',
    transformIndexHtml() {
      if (process.env.PORTSNPLUGS_PACKAGED === '1') {
        return [{ tag: 'link', attrs: { rel: 'license', href: '/assets/THIRD-PARTY-WEB-NOTICES.txt' } }];
      }
    },
    generateBundle(_, bundle) {
      const files = { modules: new Set<string>(), styles: new Set<string>(), assets: new Set<string>() };
      const helpers = new Set<string>();

      function record(id: string, kind: keyof typeof files) {
        const filename = id.replace(/^\0/, '').split('?')[0];
        const location = filename.startsWith('/') ? relative(root, filename) : filename;
        if (/(^|\/)node_modules\//.test(location)) {
          files[kind].add(location);
        } else if (kind === 'modules' && (id.startsWith('\0') || id === 'vite/modulepreload-polyfill')) {
          helpers.add(location);
        }
      }

      for (const output of Object.values(bundle)) {
        if (output.type === 'chunk') {
          for (const id of output.moduleIds) record(id, 'modules');
        } else {
          for (const filename of output.originalFileNames) record(filename, 'assets');
        }
      }
      // Tailwind registers files read by its CSS resolver with Rollup's addWatchFile.
      for (const filename of this.getWatchFiles()) {
        if (filename.endsWith('.css')) record(filename, 'styles');
      }
      this.emitFile({
        type: 'asset',
        fileName: '.vite/dependency-contributors.json',
        source: JSON.stringify({
          modules: [...files.modules].sort(),
          styles: [...files.styles].sort(),
          assets: [...files.assets].sort(),
          helpers: [...helpers].sort(),
        }),
      });
    },
  };
}

export default defineConfig({
  plugins: [tailwindcss(), dependencyContributors()],
  build: {
    manifest: true,
    license: { fileName: '.vite/dependency-licenses.json' },
    rollupOptions: {
      output: {
        entryFileNames: 'assets/[name]-[hash:8].js',
        chunkFileNames: 'assets/[name]-[hash:8].js',
        assetFileNames: 'assets/[name]-[hash:8][extname]',
      },
    },
  },
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
});
