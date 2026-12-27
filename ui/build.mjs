// Malory UI build: bundles ui/src into dist/index.js for Decky Loader.
// Decky provides React (SP_REACT / SP_JSX) and its UI library (DFL) as globals,
// so the bundle only needs esbuild. No network or node_modules install required.
//
//   node ui/build.mjs            build dist/index.js
//   node ui/build.mjs --check    build to a temp file and fail if dist/index.js differs
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const require = createRequire(import.meta.url);

function loadEsbuild() {
  const candidates = [
    process.env.ESBUILD_PATH,
    'esbuild',
    '/opt/npm-tools/node_modules/esbuild',
  ].filter(Boolean);
  for (const c of candidates) {
    try { return require(c); } catch { /* try next */ }
  }
  throw new Error('esbuild not found. Install it (npm i -D esbuild) or set ESBUILD_PATH.');
}

const esbuild = loadEsbuild();
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const check = process.argv.includes('--check');
const outfile = check ? join(mkdtempSync(join(tmpdir(), 'rp-build-')), 'index.js') : join(root, 'dist/index.js');

// Map bare React imports to the globals Decky injects.
const deckyGlobals = {
  name: 'decky-globals',
  setup(build) {
    build.onResolve({ filter: /^(react|react\/jsx-runtime|@decky\/ui)$/ }, args => ({ path: args.path, namespace: 'decky-global' }));
    build.onLoad({ filter: /.*/, namespace: 'decky-global' }, args => ({
      contents: args.path === '@decky/ui' ? 'module.exports = DFL;'
        : args.path === 'react/jsx-runtime' ? 'module.exports = SP_JSX;' : 'module.exports = SP_REACT;',
      loader: 'js',
    }));
  },
};

await esbuild.build({
  absWorkingDir: root,
  entryPoints: [join(here, 'src/index.tsx')],
  bundle: true,
  format: 'esm',
  target: 'es2020',
  outfile,
  jsx: 'transform',
  jsxFactory: 'SP_REACT.createElement',
  jsxFragment: 'SP_REACT.Fragment',
  define: { __RP_VERSION__: JSON.stringify(pkg.version), 'import.meta.env': '{"MODE":"production"}' },
  legalComments: 'inline',
  charset: 'utf8',
  logLevel: 'warning',
  plugins: [deckyGlobals],
});

// Same output whichever esbuild is installed: newer esbuild (0.28) marks `Symbol()` calls as pure where the pinned
// 0.25.12 does not. The comment changes nothing at run time; dropping it here keeps dist/index.js byte-identical,
// so `--check` works everywhere and the bundle is never edited by hand after a build.
writeFileSync(outfile, readFileSync(outfile, 'utf8').split('/* @__PURE__ */ Symbol()').join('Symbol()'));

if (check) {
  const fresh = readFileSync(outfile, 'utf8');
  const shipped = readFileSync(join(root, 'dist/index.js'), 'utf8');
  if (fresh !== shipped) {
    console.error('dist/index.js is out of date with ui/src. Run: node ui/build.mjs');
    process.exit(1);
  }
  console.log('dist/index.js matches ui/src');
} else {
  console.log('built', outfile, (readFileSync(outfile).length / 1024).toFixed(1) + ' KiB');
}
