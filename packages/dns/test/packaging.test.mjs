import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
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

const CONSUMER_APP_SOURCE = `
import { TYPES, FLAGS, query, inspect, reply, edit, parse, rr, ip, toDnsJson, sanitizeDohResponseWire } from '@superdoh/dns';
import { createDohRequest, parseDohRequest, createDohResponse, finalizeResponse, serveDoh } from '@superdoh/dns/doh';
import { frameTcpMessage, unframeTcpMessage, createTcpFramer } from '@superdoh/dns/tcp';
import { parseEchConfigList, filterEchConfigList, applyHttpsEch, getHttpsEch, inspectHttps, rewriteHttpsEch } from '@superdoh/dns/ech';
import init, { isInitialized } from '@superdoh/dns/init';

export { init, isInitialized };

export async function runSmoke() {
  const q = query('bundle.example', TYPES.HTTPS, { id: 0x1234, flags: FLAGS.RD });
  const framed = frameTcpMessage(q);
  const framer = createTcpFramer();
  const [unframed] = framer.push(framed);
  const req = createDohRequest('https://bundle.test/dns-query', unframed, { method: 'POST' });
  const parsedReq = await parseDohRequest(req);
  const resp = {
    id: parsedReq.query.id,
    flags: FLAGS.QR | FLAGS.RD | FLAGS.RA,
    questions: parsedReq.query.questions,
    answers: [rr.a('bundle.example', '203.0.113.7', 60)],
    authority: [],
    additional: [],
  };
  const edited = edit(resp).ttl(120).pad(468);
  const paddedWire = edited.toResponseWire(parsedReq.wire, 4096);
  if (!paddedWire) throw new Error('padded response exceeded cap');
  const finalWire = finalizeResponse(edited.message, parsedReq.query, parsedReq.wire, {
    invalidateRrsets: edited.invalidatedRrsets,
  });
  const sanitized = sanitizeDohResponseWire(finalWire, parsedReq.wire, { padBlockSize: 468 });
  void sanitized;
  const dohRes = createDohResponse(finalWire, { format: 'json' });
  const json = await dohRes.json();
  const ips = ip.extract(finalWire);
  const pkt = inspect(finalWire, parsedReq.wire);
  void pkt.ok;
  void reply.nxdomain(parsedReq.wire);
  void serveDoh;
  void toDnsJson(finalWire);
  void parse(paddedWire);
  void unframeTcpMessage(framed);
  void parseEchConfigList;
  void filterEchConfigList;
  void applyHttpsEch;
  void getHttpsEch;
  void inspectHttps;
  void rewriteHttpsEch;
  return { status: json.Status, ip: ips[0]?.address, paddedLen: paddedWire.byteLength };
}
`;

describe('npm pack tarball integrity', () => {
  it('includes every package.json export target and license files, and leaks no rust/src/test/scripts files', () => {
    assert.equal(pkgJson.license, 'SEE LICENSE IN LICENSE');
    const pack = runNpmPackDryRun();
    const files = new Set(pack.files.map((f) => f.path));

    const allowedRootFiles = new Set([
      'package.json',
      'README.md',
      'LICENSE',
      'LICENSE.domain',
      'THIRD_PARTY_LICENSES.txt',
    ]);
    for (const required of allowedRootFiles) {
      assert.ok(files.has(required), `required package file missing from tarball: ${required}`);
    }
    assert.ok(files.has('dist/wasm/dns_bindgen_bg.wasm'));

    const exportTargets = collectExportPaths(pkgJson.exports);
    for (const target of exportTargets) {
      assert.ok(files.has(target), `package.json export target missing from tarball: ${target}`);
    }

    for (const file of files) {
      assert.ok(
        allowedRootFiles.has(file) || file.startsWith('dist/'),
        `unexpected file leaked into tarball: ${file}`,
      );
      assert.ok(!file.includes('target/'), `rust target leaked: ${file}`);
      assert.ok(!file.startsWith('rust/'), `rust source leaked: ${file}`);
      assert.ok(!file.startsWith('src/'), `ts source leaked: ${file}`);
      assert.ok(!file.startsWith('test/'), `test file leaked: ${file}`);
      assert.ok(!file.startsWith('scripts/'), `script leaked: ${file}`);
    }
  });
});

describe('esbuild multi-condition bundling (workerd / browser / node)', () => {
  it('bundles under --conditions=workerd with zero node:* imports and executes in Miniflare workerd', async () => {
    const result = await esbuild.build({
      stdin: {
        contents: `${CONSUMER_APP_SOURCE}\nexport default { async fetch() { return Response.json(await runSmoke()); } };`,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      format: 'esm',
      platform: 'neutral',
      mainFields: ['module', 'main'],
      conditions: ['workerd'],
      write: false,
      plugins: [
        {
          name: 'external-wasm',
          setup(build) {
            build.onResolve({ filter: /\.wasm$/ }, (args) => {
              const abs = path.resolve(args.resolveDir, args.path);
              const rel = './' + path.relative(pkgRoot, abs).split(path.sep).join('/');
              return { path: rel, external: true };
            });
          },
        },
      ],
    });

    const code = result.outputFiles[0].text;
    assert.ok(!code.includes('node:fs'), 'workerd bundle must not import node:fs');
    assert.ok(!/from\s+["']node:/.test(code), 'workerd bundle must have zero node:* imports');
    assert.match(code, /dns_bindgen_bg\.wasm/, 'workerd bundle should statically import CompiledWasm');

    // Execute the actual esbuild-bundled worker in Miniflare workerd with no_nodejs_compat!
    const mf = new Miniflare({
      modules: true,
      modulesRoot: pkgRoot,
      scriptPath: path.join(pkgRoot, 'bundled-workerd-test.js'),
      script: code,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: [
        { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
        { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
      ],
    });
    try {
      const res = await mf.dispatchFetch('https://bundle.test/');
      const body = await res.json();
      assert.equal(res.status, 200, JSON.stringify(body));
      assert.equal(body.status, 0);
      assert.equal(body.ip, '203.0.113.7');
      assert.equal(body.paddedLen % 468, 0);
    } finally {
      await mf.dispose();
    }
  });

  it('bundles under --conditions=browser with zero node:* and zero static .wasm imports, and runs with init()', async () => {
    const result = await esbuild.build({
      stdin: {
        contents: CONSUMER_APP_SOURCE,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      format: 'esm',
      platform: 'browser',
      conditions: ['browser'],
      write: false,
    });

    const code = result.outputFiles[0].text;
    assert.ok(!/from\s+["']node:/.test(code), 'browser bundle must have zero node:* imports');
    assert.ok(!/import\s+[^;]*\.wasm["']/.test(code), 'browser bundle must not statically import .wasm');

    // Execute bundled browser ESM in an isolated Node process using explicit init(wasmBytes)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-dns-browser-'));
    try {
      const bundlePath = path.join(tmpDir, 'browser-bundle.mjs');
      fs.writeFileSync(bundlePath, code, 'utf8');
      const wasmPath = path.join(pkgRoot, 'dist/wasm/dns_bindgen_bg.wasm');
      const out = execFileSync(
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `
            import fs from 'node:fs';
            import { pathToFileURL } from 'node:url';
            const mod = await import(pathToFileURL(${JSON.stringify(bundlePath)}).href);
            const before = mod.isInitialized();
            await mod.init(fs.readFileSync(${JSON.stringify(wasmPath)}));
            const res = await mod.runSmoke();
            console.log(JSON.stringify({ before, after: mod.isInitialized(), ...res }));
          `,
        ],
        { encoding: 'utf8', timeout: 15000 },
      );
      const parsed = JSON.parse(out.trim());
      assert.equal(parsed.before, false);
      assert.equal(parsed.after, true);
      assert.equal(parsed.status, 0);
      assert.equal(parsed.ip, '203.0.113.7');
      assert.equal(parsed.paddedLen % 468, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('bundles cleanly under --platform=node', async () => {
    const result = await esbuild.build({
      stdin: {
        contents: CONSUMER_APP_SOURCE,
        resolveDir: pkgRoot,
        loader: 'js',
      },
      bundle: true,
      format: 'esm',
      platform: 'node',
      conditions: ['node'],
      write: false,
    });

    const code = result.outputFiles[0].text;
    assert.match(code, /node:fs/, 'node bundle should resolve node runtime loader');
    assert.ok(result.errors.length === 0);
    assert.ok(result.warnings.length === 0);
  });
});

describe('README.md TypeScript snippets match built dist/ types', () => {
  it('all ts code blocks in README.md typecheck cleanly under strict + noUncheckedIndexedAccess + exactOptionalPropertyTypes', () => {
    const readme = fs.readFileSync(path.join(pkgRoot, 'README.md'), 'utf8');
    assert.ok(
      !readme.includes("new URL('@superdoh/dns/wasm'"),
      'README.md must not use broken relative URL package specifier',
    );
    const blocks = [...readme.matchAll(/```ts\r?\n([\s\S]*?)```/g)].map((m) => m[1]);
    assert.ok(blocks.length >= 3, `expected >=3 ts blocks in README.md, found ${blocks.length}`);

    const tmpDir = fs.mkdtempSync(path.join(pkgRoot, '.readme-typecheck-'));
    try {
      const files = [];
      blocks.forEach((block, i) => {
        const filePath = path.join(tmpDir, `snippet-${i}.ts`);
        fs.writeFileSync(filePath, block, 'utf8');
        files.push(filePath);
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
