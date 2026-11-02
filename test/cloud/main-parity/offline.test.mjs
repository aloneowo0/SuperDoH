import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { build } from 'esbuild';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { cp, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const execFile = promisify(execFileCallback);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'superdoh-main-parity-'));
const scriptDir = path.join(tempRoot, 'scripts');
const exampleDir = path.join(tempRoot, 'examples/meta-cf-ech-env-only');
const fixtureMetaDir = path.join(tempRoot, 'lib/ech-probe/test/fixtures');
await Promise.all([
  mkdir(scriptDir, { recursive: true }),
  mkdir(path.join(tempRoot, 'examples'), { recursive: true }),
  mkdir(fixtureMetaDir, { recursive: true }),
]);
await Promise.all([
  cp(path.join(root, 'scripts/generate-ip-list-ech.mjs'), path.join(scriptDir, 'generate-ip-list-ech.mjs')),
  cp(path.join(root, 'scripts/generate-main-parity.mjs'), path.join(scriptDir, 'generate-main-parity.mjs')),
  cp(path.join(root, 'examples/meta-cf-ech-env-only'), exampleDir, { recursive: true }),
  cp(path.join(root, 'lib/ech-probe/test/fixtures/meta.json'), path.join(fixtureMetaDir, 'meta.json')),
]);
await execFile(process.execPath, [path.join(scriptDir, 'generate-ip-list-ech.mjs')]);
await execFile(process.execPath, [path.join(scriptDir, 'generate-main-parity.mjs')]);
const nativeConfiguration = JSON.parse(await readFile(path.join(exampleDir, 'bindings.json'), 'utf8'));
const compatibilityDate = '2026-10-19';
const compatibilityFlags = ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'];
async function bundle(entry, injectConfiguration = false) {
  return build({
    entryPoints: [path.join(root, 'test/cloud/main-parity', entry)],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    external: ['cloudflare:sockets'],
    plugins: [{ name: 'embedded-native-config-and-dns-wasm', setup(api) {
      if (injectConfiguration) {
        api.onLoad({ filter: /meta-cf-ech-env-only[\\/]bindings\.json$/ }, () => ({
          contents: JSON.stringify(nativeConfiguration), loader: 'json',
        }));
      }
      api.onLoad({ filter: /dns_bindgen_bg\.wasm$/ }, async args => ({
        contents: `export default new WebAssembly.Module(Uint8Array.from(${JSON.stringify([...await readFile(args.path)])}));`,
        loader: 'js',
      }));
    } }],
  });
}
const fixtureBundle = await bundle('fixture.js');
const mainBundle = await bundle('main.js', true);
const expires = String(Date.now() + 60 * 60 * 1000);
const fixture = new Miniflare({
  modules: true,
  modulesRoot: root,
  scriptPath: path.join(root, 'test/cloud/main-parity/fixture.js'),
  script: fixtureBundle.outputFiles[0].text,
  compatibilityDate,
  compatibilityFlags,
  log: new Log(LogLevel.NONE),
  bindings: { KEY: 'offline-fixture-key', EXPIRES: expires },
});
const main = new Miniflare({
  modules: true,
  modulesRoot: root,
  scriptPath: path.join(root, 'test/cloud/main-parity/main.js'),
  script: mainBundle.outputFiles[0].text,
  compatibilityDate,
  compatibilityFlags,
  log: new Log(LogLevel.NONE),
  bindings: {
    KEY: 'offline-main-key',
    EXPIRES: expires,
    FIXTURE: 'https://resolver.test/offline-fixture-key',
  },
  outboundService: async request => {
    const outgoing = new URL(request.url);
    if (outgoing.hostname !== 'resolver.test') return new Response('unexpected fixture target', { status: 502 });
    const body = request.method === 'GET' || request.method === 'HEAD' ? undefined : await request.arrayBuffer();
    return fixture.dispatchFetch(request.url, {
      method: request.method,
      headers: request.headers,
      ...(body === undefined ? {} : { body }),
    });
  },
});
after(async () => {
  await main.dispose();
  await fixture.dispose();
  await rm(tempRoot, { recursive: true, force: true });
});

const suites = ['core', ...Array.from({ length: 6 }, (_, i) => `map${i}`), 'ipv6', 'https0', 'https1', 'https2', 'https3', 'fallback', 'addresses', 'controls'];
const counts = { core: 9, map0: 5, map1: 5, map2: 5, map3: 5, map4: 5, map5: 4, ipv6: 5, https0: 3, https1: 3, https2: 3, https3: 3, fallback: 6, addresses: 6, controls: 5 };
for (const suite of suites) {
  test(`Native main-parity ${suite} suite passes through isolated fixture ports`, async () => {
    const response = await main.dispatchFetch(`https://main.test/offline-main-key/${suite}`, {
      method: 'POST', headers: { authorization: 'Bearer offline-main-key' },
    });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.passed, true, JSON.stringify({ suite, body }));
    if (suite === 'core') {
      assert.equal(body.results.length, counts.core);
      assert.ok(body.results.every(result => result.passed), JSON.stringify(body));
    } else {
      assert.equal(body.suite, suite);
      assert.equal(body.results.length, counts[suite]);
      assert.ok(body.results.every(result => result.passed), JSON.stringify({ suite, results: body.results }));
    }
  });
}
