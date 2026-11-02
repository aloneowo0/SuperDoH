import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const bundle = await build({ entryPoints: [path.join(root, 'test/native/ecs-worker.js')], bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', external: ['cloudflare:sockets'], plugins: [{ name: 'external-wasm', setup(build) {
  build.onResolve({ filter: /[.]wasm$/ }, args => ({ path: '../../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
} }] });
const worker = new Miniflare({ modules: true, modulesRoot: root, scriptPath: path.join(root, 'test/native/ecs-worker.js'), script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'], modulesRules: [{ type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('Native ECS unit tests must not access the network.'); },
});
after(() => worker.dispose());
async function run(action) {
  const response = await worker.dispatchFetch('https://native-ecs.test/', { method: 'POST', body: JSON.stringify({ action }) });
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

test('absent and false Native ECS policies disable ECS while validating explicit upstream references', async () => {
  const disabled = await run('absent');
  assert.deepEqual(disabled, { absent: null, disabled: null, legacyTextFalse: null });
  const validation = await run('invalid');
  assert.equal(validation.unknownUpstream, true);
});

test('client policy masks IPv4/IPv6, preserves other EDNS options, and does not mutate its query', async () => {
  const result = await run('mask');
  assert.deepEqual(result.preservedEdns, { udp_payload_size: 4096, extended_rcode: 0, version: 0, flags: 0x8000, options: [{ code: 65001, data: [7] }, { code: 8, data: [0, 1, 24, 0, 198, 51, 100] }] });
  assert.deepEqual(result.ipv4, { address: '198.51.100.0', source_prefix: 24, scope_prefix: 0 });
  assert.deepEqual(result.ipv6, { address: '2001:db8:abcd:1200::', source_prefix: 56, scope_prefix: 0 });
  assert.equal(result.unchanged, true);
});

test('fixed subnets normalize host bits and incoming ECS /0 is never replaced', async () => {
  const result = await run('fixed-and-zero');
  assert.deepEqual(result.fixed, { address: '203.0.113.0', source_prefix: 24, scope_prefix: 0 });
  assert.equal(result.incomingPrefix, 0);
  assert.deepEqual(result.preservedZero, { address: '0.0.0.0', source_prefix: 0, scope_prefix: 0 });
  assert.equal(result.clientZero, null);
});

test('fixed policy caps incoming host identities from the caller rather than substituting its fixed subnet', async () => {
  const result = await run('fixed-cap');
  assert.deepEqual(result.ipv4, { address: '198.51.100.0', source_prefix: 24, scope_prefix: 0 });
  assert.deepEqual(result.ipv6, { address: '2001:db8:abcd:1200::', source_prefix: 56, scope_prefix: 0 });
});

test('the complete Native DNS application caps caller ECS upstream and restores caller identity with upstream scope', async () => {
  const result = await run('native-application');
  assert.deepEqual(result.sent, { address: '198.51.100.0', source_prefix: 24, scope_prefix: 0 });
  assert.deepEqual(result.client, { address: '198.51.100.129', source_prefix: 32, scope_prefix: 16 });
  assert.deepEqual(result.sentEdns.options.find(option => option.code === 65001), { code: 65001, data: [7] });
  assert.deepEqual(result.answer, [[1, 45, '192.0.2.45']]);
});

test('a client prefix caps a more-specific incoming identity and explicitly supports /0', async () => {
  const result = await run('cap');
  assert.deepEqual(result.capped, { address: '198.51.0.0', source_prefix: 16, scope_prefix: 0 });
  assert.deepEqual(result.anonymized, { address: '0.0.0.0', source_prefix: 0, scope_prefix: 0 });
});

test('incoming ECS rejects duplicate options, nonzero scope, malformed family lengths, and non-byte padding', async () => {
  const result = await run('invalid');
  assert.equal(result.duplicate, true);
  assert.equal(result.scoped, true);
  assert.deepEqual(result.malformed, [true, true, true]);
  assert.equal(result.v4Prefix, true);
  assert.equal(result.v6Prefix, true);
  assert.equal(result.fixedPrefix, true);
});

test('upstream ECS identity and scope are validated and only caller identity is restored', async () => {
  const result = await run('response');
  assert.equal(result.validResponseAccepted, true);
  assert.deepEqual(result.restored, { address: '198.51.100.129', source_prefix: 32, scope_prefix: 16 });
  assert.equal(result.wrongIdentityRejected, true);
  assert.equal(result.excessiveScopeRejected, true);
});
