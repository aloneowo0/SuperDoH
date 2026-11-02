import { readFileSync } from 'node:fs';
import net from 'node:net';
import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode } from './helpers/dns-wire.mjs';
import { embeddedIpListsTestPlugin } from './helpers/embedded-ip-lists-plugin.mjs';
const root = fileURLToPath(new URL('../', import.meta.url));
const bundleWorker = entry => build({ entryPoints: [path.join(root, entry)], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/doh-bundle.js'),
  plugins: [embeddedIpListsTestPlugin(), { name: 'wasm-external', setup(build) {
    build.onResolve({ filter: /\.wasm$/ }, args => ({ path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
  } }],
});
const bundle = await bundleWorker('src/worker.js');
const trustedBundle = await bundleWorker('test/doh-options-worker.js');
let activeBundle = bundle;
const logs = [];
class TestLog extends Log { constructor() { super(LogLevel.ERROR); } log(message) { logs.push(message); } }
const options = bindings => ({ modules: true, modulesRoot: root, scriptPath: `${root}/test/doh-bundle.js`, script: activeBundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], bindings, log: new TestLog(),
  handleRuntimeStdio(stdout, stderr) { for (const stream of [stdout, stderr]) stream.setEncoding('utf8').on('data', text => logs.push(text)); },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
});
const mf = new Miniflare(options({})); after(() => mf.dispose());
const fixed = { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } }] } };
const probe = options => ({ library: 'ech', operation: 'probeEch', input: { options } });
const ttl = value => ({ library: 'dns', operation: 'setTtl', input: { ttl: value } });
const config = steps => ({ version: 1, resources: { dns: { upstreams: {} } }, steps: [...steps, { end: 'return' }] });
async function setup(nativeConfig, trusted = false, limits = {}) {
  activeBundle = trusted ? trustedBundle : bundle; logs.length = 0;
  const bindings = { DNS_CONFIG: JSON.stringify(nativeConfig) };
  if (Object.keys(limits).length) bindings.DNS_LIMITS = JSON.stringify(limits);
  await mf.setOptions(options(bindings));
}
async function post(headers = {}) {
  const response = await mf.dispatchFetch('https://doh.test/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message', ...headers }, body: query() });
  assert.equal(response.status, 200); assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store'); return decode(new Uint8Array(await response.arrayBuffer()));
}
function serve(handler) {
  const sockets = new Set(); let connections = 0;
  const server = net.createServer(socket => { connections++; sockets.add(socket); socket.on('error', () => {}); socket.on('close', () => sockets.delete(socket)); handler(socket); });
  return { server, sockets, get connections() { return connections; }, reset() { connections = 0; } };
}
async function listening(server) { await new Promise(resolve => server.listen(0, '127.0.0.1', resolve)); return server.address().port; }
async function close(server, sockets) { for (const socket of sockets) socket.destroy(); await new Promise(resolve => server.close(resolve)); }

test('real TCP probe timeout is observable and optional failure preserves the prior DNS answer', { timeout: 5000 }, async () => {
  const testServer = serve(socket => socket.on('data', () => {})); const port = await listening(testServer.server);
  try {
    await setup(config([fixed, { ...probe({ hostname: '127.0.0.1', port, serverName: 'example.test', timeoutMs: 50 }), onError: 'continue' },
      { if: 'input.lastAction.code == "ECH_PROBE_TIMEOUT"', then: [ttl(12)] },
    ]));
    const result = await post(); assert.equal(result.flags & 15, 0); assert.equal(result.records[0].ttl, 12, 'the ECH_PROBE_TIMEOUT CEL branch ran');
    assert.equal(testServer.connections, 1); await new Promise(resolve => setTimeout(resolve, 30)); assert.equal(testServer.sockets.size, 0);
  } finally { await close(testServer.server, testServer.sockets); }
});

test('TLS byte-limit failures preserve RESOURCE_LIMIT and roll back the probe action', { timeout: 5000 }, async () => {
  const testServer = serve(socket => socket.once('data', () => socket.write(Buffer.concat([Buffer.from([22, 3, 3, 4, 1]), Buffer.alloc(1025)])))); const port = await listening(testServer.server);
  try {
    await setup(config([fixed, probe({ hostname: '127.0.0.1', port, serverName: 'example.test', maxBytes: 1024 })]));
    const result = await post(); assert.equal(result.flags & 15, 2, 'resource exhaustion is fatal and cannot continue as an optional action');
    assert.ok(logs.join('').includes('RESOURCE_LIMIT'));
  } finally { await close(testServer.server, testServer.sockets); }
});

test('probe attempts share the network quota and trusted cancellation cannot restart a later probe', { timeout: 10000 }, async () => {
  const testServer = serve(socket => socket.on('data', () => {})); const port = await listening(testServer.server);
  try {
    const action = probe({ hostname: '127.0.0.1', port, serverName: 'example.test', timeoutMs: 30 });
    await setup(config([fixed, action, action]), false, { maxNetworkRequests: 1 });
    const throttled = await post(); assert.equal(throttled.flags & 15, 2, 'network budget exhaustion is fatal');
    assert.equal(testServer.connections, 1, 'second probe was blocked by the shared request quota');
    testServer.reset();
    await setup(config([fixed, { ...action, input: { options: { ...action.input.options, timeoutMs: 5000 } } }]), true);
    const cancelled = await post({ 'x-test-cancel': '1' }); assert.equal(cancelled.flags & 15, 2);
    assert.equal(testServer.connections, 1); assert.ok(logs.join('').includes('REQUEST_CANCELLED')); assert.ok(!logs.join('').includes('private-cancel-reason'));
  } finally { await close(testServer.server, testServer.sockets); }
});

test('probe options are strict and invalid static values fail full preflight before dialing', async () => {
  const testServer = serve(() => {}); const port = await listening(testServer.server);
  try {
    for (const options of [
      { hostname: '127.0.0.1' }, { hostname: 'example.com', port: 0 }, { hostname: 'example.com', alpn: ['h2', 'h2'] },
      { hostname: 'example.com', maxBytes: 10 }, { hostname: 'example.com', verifyCertificate: false, caCertificates: ['invalid'] },
      { hostname: 'example.com', caCertificates: ['invalid'] }, { hostname: 'example.com', caCertificates: [[1, 2, 3]] },
      { hostname: 'example.com', signal: 'not-a-runtime-signal' },
    ]) {
      await setup(config([fixed, { end: 'return' }, probe(options)])); const result = await post();
      assert.equal(result.flags & 15, 2); assert.ok(logs.join('').includes('ECH_INVALID')); assert.equal(testServer.connections, 0);
    }
    const fixture = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/certificates.json'), 'utf8'));
    await setup(config([fixed, { end: 'return' }, probe({ hostname: 'example.com', caCertificates: [fixture.rootPem] })]));
    assert.equal((await post()).flags & 15, 2); assert.ok(logs.join('').includes('ECH_INVALID')); assert.equal(testServer.connections, 0);
  } finally { await close(testServer.server, testServer.sockets); }
});
