import tailwindcss from '@tailwindcss/vite';
import { relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

function buildInfo({ APP_VERSION = '', VCS_REF = '', SOURCE_URL = '' }: NodeJS.ProcessEnv) {
  const repository = 'https://github.com/simonliu99/portsnplugs';
  const release = /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(APP_VERSION) ? APP_VERSION : '';
  const revision = /^[a-f0-9]{40}$/i.test(VCS_REF) ? VCS_REF.toLowerCase() : '';
  let source = revision ? `${repository}/tree/${revision}` : repository;
  if (SOURCE_URL) {
    const url = URL.parse(SOURCE_URL);
    const authority = /^https:\/\/([^/?#]+)/i.exec(SOURCE_URL)?.[1];
    // Require a public DNS name shape. The operator verifies reachability and source completeness.
    const dnsName = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i;
    if (!url || !authority || authority.includes('@') || /[\s\\\x00-\x1f\x7f]/u.test(SOURCE_URL)
      || !dnsName.test(url.hostname) || /\.(?:local|localhost)$/i.test(url.hostname)) {
      throw new Error('SOURCE_URL must be a credential-free HTTPS URL with a public DNS name');
    }
    source = url.href;
  }
  const version = release || (revision ? `dev (${revision.slice(0, 12)})` : '');
  return {
    version: version ? `Version ${version}` : 'Development build',
    source,
    sourceLabel: revision || SOURCE_URL ? 'Source code' : 'Upstream source',
  };
}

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
  define: { __BUILD_INFO__: JSON.stringify(buildInfo(process.env)) },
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
