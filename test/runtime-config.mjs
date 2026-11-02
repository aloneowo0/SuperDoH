import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { runtimeInfo } from '../lib/ech-probe/test/runtime.mjs';
import { buildWorkerArtifacts } from '../scripts/build-worker.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const config = JSON.parse(fs.readFileSync(path.join(root, 'wrangler.jsonc'), 'utf8').replace(/^\s*\/\/.*$/gm, ''));
const runtime = runtimeInfo(createRequire(import.meta.url));

test('deployment and application tests use the supported workerd compatibility date without Node APIs', () => {
  assert.equal(config.compatibility_date, runtime.compatibilityDate);
  const require = createRequire(import.meta.url);
  const wranglerRequire = createRequire(require.resolve('wrangler/package.json'));
  assert.equal(runtime.workerd, wranglerRequire('workerd/package.json').version);
  const libraryRequire = createRequire(path.join(root, 'lib/ech-probe/package.json'));
  assert.equal(runtime.workerd, runtimeInfo(libraryRequire).workerd);
  for (const flag of ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2']) {
    assert.ok(config.compatibility_flags.includes(flag), `missing ${flag}`);
  }
  assert.equal(config.upload_source_maps, true);
  assert.equal(config.build.command, 'npm run build');
  const packageConfig = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(packageConfig.scripts.build, 'node scripts/build-worker.mjs');
  for (const name of fs.readdirSync(path.join(root, 'test')).filter(name => name.endsWith('.mjs'))) {
    const source = fs.readFileSync(path.join(root, 'test', name), 'utf8');
    const dates = [...source.matchAll(/compatibilityDate:\s*['"]([\d-]+)['"]/g)];
    for (const [, date] of dates) assert.equal(date, config.compatibility_date, name);
    if (dates.length) {
      assert.ok(source.includes('no_nodejs_compat'), name);
      assert.ok(source.includes('no_nodejs_compat_v2'), name);
    }
  }
});

test('configured runtime can execute a request without Node globals', async () => {
  const mf = new Miniflare({
    modules: true, compatibilityDate: config.compatibility_date, compatibilityFlags: config.compatibility_flags,
    script: 'export default { fetch() { return Response.json({ process: typeof process, buffer: typeof Buffer }); } };',
    log: new Log(LogLevel.NONE),
  });
  try {
    const response = await mf.dispatchFetch('https://runtime.test/');
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { process: 'undefined', buffer: 'undefined' });
  } finally { await mf.dispose(); }
});

function buildFixture(projectRoot, dependencies = {}) {
  const libraryRoot = path.join(projectRoot, 'fixture-libraries');
  const directory = path.join(libraryRoot, 'fixture');
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, 'manifest.json'), JSON.stringify({
    id: 'fixture', version: '1.0.0', apiVersion: '1', dependencies,
    operations: ['answer'], services: [], resources: [],
  }));
  fs.writeFileSync(path.join(directory, 'index.js'), `export const library = Object.freeze({
    id: 'fixture', version: '1.0.0', apiVersion: '1', dependencies: Object.freeze(${JSON.stringify(dependencies)}),
    resources: Object.freeze([]), services: Object.freeze({}),
    operations: Object.freeze({ answer: Object.freeze({ validate() { return {}; }, execute() { return {}; } }) }),
  });\n`);
  return libraryRoot;
}

function seedBuildArtifacts(projectRoot) {
  const generated = path.join(projectRoot, 'src', 'generated');
  fs.mkdirSync(generated, { recursive: true });
  for (const name of ['libraries.js', 'ip-lists.js', 'ip-lists.manifest.json']) fs.writeFileSync(path.join(generated, name), 'stale artifact');
  return generated;
}

test('unified Worker build validates libraries and writes only fixture-backed IP snapshots', async () => {
  const projectRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-build-success-'));
  try {
    const libraryRoot = buildFixture(projectRoot);
    const fetchCalls = [];
    const sources = JSON.stringify({ fixture: { url: 'https://fixture.invalid/ip-list', format: 'text' } });
    await buildWorkerArtifacts({
      projectRoot, libraryRoots: [libraryRoot], ipSources: sources,
      fetcher: async (url, options) => {
        fetchCalls.push(url);
        assert.equal(options.redirect, 'manual');
        assert.ok(options.signal instanceof AbortSignal);
        return new Response('192.0.2.0/24\n2001:db8::/32\n', { headers: { 'content-type': 'text/plain' } });
      },
    });
    const generated = path.join(projectRoot, 'src', 'generated');
    assert.deepEqual(fetchCalls, ['https://fixture.invalid/ip-list']);
    assert.match(fs.readFileSync(path.join(generated, 'libraries.js'), 'utf8'), /fixture/);
    const data = fs.readFileSync(path.join(generated, 'ip-lists.js'), 'utf8').replace(/^\/\/ Generated at deployment; do not edit\.\nexport default /, '').replace(/;\s*$/, '');
    assert.equal(JSON.parse(data).fixture.snapshot.entries, 2);
    assert.equal(JSON.parse(fs.readFileSync(path.join(generated, 'ip-lists.manifest.json'), 'utf8')).fixture.entries, 2);
  } finally { fs.rmSync(projectRoot, { recursive: true, force: true }); }
});

test('missing or invalid IP build sources remove stale artifacts and never use real fetch', async () => {
  for (const ipSources of [null, 'not-json']) {
    const projectRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-build-source-failure-'));
    try {
      const libraryRoot = buildFixture(projectRoot);
      const generated = seedBuildArtifacts(projectRoot);
      let fetchCalls = 0;
      await assert.rejects(buildWorkerArtifacts({
        projectRoot, libraryRoots: [libraryRoot], ipSources,
        fetcher: async () => { fetchCalls++; throw new Error('fixture source must not be fetched'); },
      }));
      assert.equal(fetchCalls, 0);
      for (const name of ['libraries.js', 'ip-lists.js', 'ip-lists.manifest.json']) assert.equal(fs.existsSync(path.join(generated, name)), false, name);
    } finally { fs.rmSync(projectRoot, { recursive: true, force: true }); }
  }
});

test('a missing library reference prevents registry and snapshot publication', async () => {
  const projectRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-build-registry-failure-'));
  try {
    const libraryRoot = buildFixture(projectRoot, { missing: '1.0.0' });
    const generated = seedBuildArtifacts(projectRoot);
    let fetchCalls = 0;
    await assert.rejects(buildWorkerArtifacts({
      projectRoot, libraryRoots: [libraryRoot], ipSources: JSON.stringify({ fixture: { url: 'https://fixture.invalid/ip-list', format: 'text' } }),
      fetcher: async () => { fetchCalls++; throw new Error('IP fetch must not follow failed registry validation'); },
    }));
    assert.equal(fetchCalls, 0);
    for (const name of ['libraries.js', 'ip-lists.js', 'ip-lists.manifest.json']) assert.equal(fs.existsSync(path.join(generated, name)), false, name);
  } finally { fs.rmSync(projectRoot, { recursive: true, force: true }); }
});
