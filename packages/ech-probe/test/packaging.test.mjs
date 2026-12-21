import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(testDir, '..');
const repoRoot = path.resolve(pkgRoot, '../..');

const require = createRequire(path.join(repoRoot, 'package.json'));
const esbuild = require('esbuild');
const { Miniflare } = require('miniflare');

const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));

function runNpmPackDryRun() {
  const raw =
    process.platform === 'win32'
      ? execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm pack --dry-run --json'], {
          cwd: pkgRoot,
          encoding: 'utf8',
          timeout: 30000,
        })
      : execFileSync('npm', ['pack', '--dry-run', '--json'], {
          cwd: pkgRoot,
          encoding: 'utf8',
          timeout: 30000,
        });
  const parsed = JSON.parse(raw);
  assert.ok(Array.isArray(parsed) && parsed.length === 1);
  return parsed[0];
}

function collectExportPaths(node, acc = []) {
  if (typeof node === 'string') {
    acc.push(node.replace(/^\.\//, ''));
  } else if (node && typeof node === 'object') {
    for (const v of Object.values(node)) collectExportPaths(v, acc);
  }
  return acc;
}

function hasPkiLeak(code) {
  return (
    code.includes('DEFAULT_CA_INDEX') ||
    code.includes('RSASSAPSSParams') ||
    code.includes('RelativeDistinguishedNames') ||
    code.includes('DigiCert') ||
    code.includes('ISRG Root')
  );
}

describe('npm pack tarball integrity (@superdoh/ech-probe)', () => {
  it('includes all package.json export targets and licenses with zero src/test/scripts leakage', () => {
    assert.equal(pkgJson.license, 'SEE LICENSE IN LICENSE');
    const pack = runNpmPackDryRun();
    const files = new Set(pack.files.map((f) => f.path));

    assert.ok(files.has('package.json'));
    assert.ok(files.has('README.md'));
    assert.ok(files.has('LICENSE'));
    assert.ok(files.has('vendor/manifest.json'));
    assert.ok([...files].some((f) => f.startsWith('vendor/licenses/')), 'vendor/licenses missing');

    for (const target of collectExportPaths(pkgJson.exports)) {
      assert.ok(files.has(target), `package.json export target missing from tarball: ${target}`);
    }

    for (const file of files) {
      const allowed =
        file === 'package.json' ||
        file === 'README.md' ||
        file === 'LICENSE' ||
        file === 'vendor/manifest.json' ||
        file.startsWith('vendor/licenses/') ||
        file.startsWith('dist/');
      assert.ok(allowed, `unexpected file leaked into tarball: ${file}`);
      assert.ok(!file.startsWith('src/'), `ts source leaked: ${file}`);
      assert.ok(!file.startsWith('test/'), `test file leaked: ${file}`);
      assert.ok(!file.startsWith('scripts/'), `script leaked: ${file}`);
    }
  });
});

describe('esbuild bundle size (<25 KB zero-PKI main) & 3-condition bundling', () => {
  it('main @superdoh/ech-probe bundles < 25 KB with zero PKI/CA store across workerd, browser, and node', async () => {
    const workerdMain = await esbuild.build({
      stdin: {
        contents: `
          import { probeEch, probeWithConnect, parseEchConfigList, EchProbeError } from '@superdoh/ech-probe';
          export { probeEch, probeWithConnect, parseEchConfigList, EchProbeError };
          export default {
            async fetch() {
              const ac = new AbortController();
              ac.abort();
              let code = '';
              try { await probeEch({ hostname: 'example.test', signal: ac.signal }); } catch (e) { code = e.code; }
              return Response.json({ code });
            }
          };
        `,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      minify: true,
      format: 'esm',
      platform: 'neutral',
      mainFields: ['module', 'main'],
      conditions: ['workerd'],
      external: ['cloudflare:sockets'],
      write: false,
    });
    const workerdCode = workerdMain.outputFiles[0].text;
    const workerdBytes = Buffer.byteLength(workerdCode, 'utf8');
    assert.ok(workerdBytes < 25 * 1024, `workerd main bundle ${workerdBytes} bytes exceeds 25 KB limit`);
    assert.equal(hasPkiLeak(workerdCode), false, 'PKI/CA store leaked into main workerd bundle');
    assert.ok(!workerdCode.includes('node:net'), 'node:net leaked into workerd bundle');

    // Execute the actual esbuild-bundled main worker inside Miniflare workerd!
    const mf = new Miniflare({
      modules: true,
      modulesRoot: pkgRoot,
      scriptPath: path.join(pkgRoot, 'bundled-main-workerd.js'),
      script: workerdCode,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
    });
    try {
      const res = await mf.dispatchFetch('https://bundle.test/');
      const body = await res.json();
      assert.equal(res.status, 200);
      assert.equal(body.code, 'ABORTED');
    } finally {
      await mf.dispose();
    }

    const browserMain = await esbuild.build({
      stdin: {
        contents: `
          import { probeWithConnect, parseEchConfigList, EchProbeError } from '@superdoh/ech-probe';
          export { probeWithConnect, parseEchConfigList, EchProbeError };
        `,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      minify: true,
      format: 'esm',
      platform: 'browser',
      conditions: ['browser'],
      write: false,
    });
    const browserCode = browserMain.outputFiles[0].text;
    const browserBytes = Buffer.byteLength(browserCode, 'utf8');
    assert.ok(browserBytes < 25 * 1024, `browser main bundle ${browserBytes} bytes exceeds 25 KB limit`);
    assert.equal(hasPkiLeak(browserCode), false, 'PKI/CA store leaked into browser main bundle');
    assert.ok(!browserCode.includes('node:net'), 'node:net leaked into browser bundle');
    assert.ok(!browserCode.includes('cloudflare:sockets'), 'cloudflare:sockets leaked into browser bundle');

    const nodeMain = await esbuild.build({
      stdin: {
        contents: `
          import { probeEch, probeWithConnect, parseEchConfigList, EchProbeError } from '@superdoh/ech-probe';
          export { probeEch, probeWithConnect, parseEchConfigList, EchProbeError };
        `,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      minify: true,
      format: 'esm',
      platform: 'node',
      conditions: ['node'],
      write: false,
    });
    const nodeCode = nodeMain.outputFiles[0].text;
    const nodeBytes = Buffer.byteLength(nodeCode, 'utf8');
    assert.ok(nodeBytes < 25 * 1024, `node main bundle ${nodeBytes} bytes exceeds 25 KB limit`);
    assert.equal(hasPkiLeak(nodeCode), false, 'PKI/CA store leaked into node main bundle');
    assert.ok(!nodeCode.includes('cloudflare:sockets'), 'cloudflare:sockets leaked into node bundle');

    // ./config pure subpath
    const configBundle = await esbuild.build({
      stdin: {
        contents: `import { parseEchConfigList, EchProbeError } from '@superdoh/ech-probe/config'; export { parseEchConfigList, EchProbeError };`,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      minify: true,
      format: 'esm',
      platform: 'browser',
      conditions: ['browser'],
      write: false,
    });
    const configCode = configBundle.outputFiles[0].text;
    assert.ok(Buffer.byteLength(configCode, 'utf8') < 10 * 1024, 'config bundle too large');
    assert.equal(hasPkiLeak(configCode), false);
    assert.ok(!configCode.includes('node:') && !configCode.includes('cloudflare:sockets'));
  });

  it('./verified bundles cleanly across workerd, browser, and node with proper runtime isolation', async () => {
    for (const [label, opts, code, forbidden] of [
      [
        'workerd',
        { platform: 'neutral', mainFields: ['module', 'main'], conditions: ['workerd'], external: ['cloudflare:sockets'] },
        `import { probeEchVerified, probeEch, parseTrustAnchors } from '@superdoh/ech-probe/verified'; export { probeEchVerified, probeEch, parseTrustAnchors };`,
        ['node:net'],
      ],
      [
        'browser',
        { platform: 'browser', conditions: ['browser'] },
        `import { probeWithConnectVerified, probeWithConnect, parseTrustAnchors } from '@superdoh/ech-probe/verified'; export { probeWithConnectVerified, probeWithConnect, parseTrustAnchors };`,
        ['node:net', 'cloudflare:sockets'],
      ],
      [
        'node',
        { platform: 'node', conditions: ['node'] },
        `import { probeEchVerified, probeEch, parseTrustAnchors } from '@superdoh/ech-probe/verified'; export { probeEchVerified, probeEch, parseTrustAnchors };`,
        ['cloudflare:sockets'],
      ],
    ]) {
      const res = await esbuild.build({
        stdin: { contents: code, resolveDir: pkgRoot, loader: 'js' },
        bundle: true,
        minify: true,
        format: 'esm',
        write: false,
        ...opts,
      });
      assert.equal(res.errors.length, 0, `${label} verified bundle had errors`);
      const text = res.outputFiles[0].text;
      assert.equal(hasPkiLeak(text), true, `${label} verified bundle should include PKI/trust store`);
      for (const bad of forbidden) {
        assert.ok(!text.includes(bad), `${bad} leaked into ${label} verified bundle`);
      }
    }
  });
});

describe('README.md TypeScript snippets match built dist/ types', () => {
  it('all ts code blocks in README.md typecheck cleanly under strict + noUncheckedIndexedAccess + exactOptionalPropertyTypes', () => {
    const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8');
    const blocks = [...readme.matchAll(/```ts\r?\n([\s\S]*?)```/g)].map((m) => m[1]);
    assert.ok(blocks.length >= 4, `expected >=4 ts blocks in README.md, found ${blocks.length}`);

    const tmpDir = fs.mkdtempSync(path.join(pkgRoot, '.readme-typecheck-'));
    try {
      const files = blocks.map((block, i) => {
        const filePath = path.join(tmpDir, `snippet-${i}.ts`);
        fs.writeFileSync(filePath, block, 'utf8');
        return filePath;
      });
      const tscPath = path.join(repoRoot, 'node_modules/typescript/bin/tsc');
      execFileSync(
        process.execPath,
        [
          tscPath,
          '--noEmit',
          '--target', 'ES2022',
          '--module', 'NodeNext',
          '--moduleResolution', 'NodeNext',
          '--lib', 'ES2022,DOM,DOM.Iterable',
          '--strict',
          '--noUncheckedIndexedAccess',
          '--exactOptionalPropertyTypes',
          '--skipLibCheck',
          ...files,
        ],
        { cwd: pkgRoot, encoding: 'utf8', timeout: 30000 },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
