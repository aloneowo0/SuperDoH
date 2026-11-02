import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import net from 'node:net';
import { once } from 'node:events';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode, responseWire } from './helpers/dns-wire.mjs';
import { embeddedIpListsTestPlugin } from './helpers/embedded-ip-lists-plugin.mjs';
const root = fileURLToPath(new URL('../', import.meta.url));
const bundle = await build({ entryPoints: [path.join(root, 'src/worker.js')], bundle: true, write: false,
  format: 'esm', platform: 'browser', external: ['cloudflare:sockets'], outfile: path.join(root, 'test/tls-bundle.js'),
  plugins: [embeddedIpListsTestPlugin(), { name: 'wasm', setup(build) {
    build.onResolve({ filter: /\.wasm$/ }, args => ({ path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
  } }],
});
const logs = [];
class TestLog extends Log { constructor() { super(LogLevel.ERROR); } log(text) { logs.push(text); } }
const options = bindings => ({ modules: true, modulesRoot: root, scriptPath: path.join(root, 'test/tls-bundle.js'), script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], bindings, log: new TestLog(),
  handleRuntimeStdio(stdout, stderr) { for (const stream of [stdout, stderr]) stream.setEncoding('utf8').on('data', text => logs.push(text)); },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
});
const mf = new Miniflare(options({})); after(() => mf.dispose());
const fixed = { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } }] } };
const request = { library: 'dns', operation: 'query', input: { upstream: 'primary' } };
const config = (steps, upstreams, resources = {}) => ({ version: 1, resources: { dns: { upstreams, ...resources } }, steps: [...steps, { end: 'return' }] });
const tcpUpstream = port => ({ primary: { transport: 'tcp', address: '127.0.0.1', port } });
async function serverTest(handler, run) {
  const sockets = new Set(), requests = [], connections = [];
  const server = net.createServer(socket => {
    connections.push(socket); sockets.add(socket); socket.on('error', () => {}); socket.on('close', () => sockets.delete(socket));
    let input = Buffer.alloc(0), handled = false;
    socket.on('data', chunk => {
      input = Buffer.concat([input, chunk]);
      if (!handled && input.length >= 2 && input.length >= 2 + input.readUInt16BE(0)) {
        handled = true; const wire = input.subarray(2, 2 + input.readUInt16BE(0)); requests.push(wire);
        Promise.resolve(handler(socket, wire)).catch(() => socket.destroy());
      }
    });
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  try { await run({ port: server.address().port, requests, connections }); }
  finally { for (const socket of sockets) socket.destroy(); server.close(); await once(server, 'close'); }
}
async function setup(port, steps = [request], upstreams = tcpUpstream(port), resources = {}) {
  logs.length = 0;
  await mf.setOptions(options({ DNS_CONFIG: JSON.stringify(config(steps, upstreams, resources)) }));
}
async function post(wire = query()) {
  const response = await mf.dispatchFetch('https://doh.test/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: wire });
  assert.equal(response.status, 200); return decode(new Uint8Array(await response.arrayBuffer()));
}

test('unsupported DoT resources fail Native preflight before any answer candidate or TCP work', async () => {
  await serverTest((socket, wire) => socket.end(Buffer.concat([Buffer.from([0, responseWire(wire).length]), Buffer.from(responseWire(wire))])), async ({ port, connections, requests }) => {
    const upstreams = { ...tcpUpstream(port), unused: { transport: 'dot', address: '127.0.0.1', port: 853 } };
    await setup(port, [fixed, { end: 'return' }], upstreams);
    const result = await post(); assert.equal(result.flags & 15, 2); assert.equal(result.id, 0x4242);
    assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]); assert.equal(result.records.length, 0);
    assert.equal(connections.length, 0); assert.equal(requests.length, 0); assert.ok(logs.join('').includes('INVALID_CONFIG'));
  });
});

test('referenced DoT cannot be downgraded or hidden by an optional Native query step', async () => {
  await serverTest((socket, wire) => socket.end(Buffer.concat([Buffer.from([0, responseWire(wire).length]), Buffer.from(responseWire(wire))])), async ({ port, connections, requests }) => {
    for (const optional of [false, true]) {
      const upstreams = { primary: { transport: 'dot', address: '127.0.0.1', port, serverName: 'private.example' } };
      await setup(port, [fixed, { ...request, ...(optional ? { onError: 'continue' } : {}) }], upstreams);
      const result = await post(); assert.equal(result.flags & 15, 2); assert.equal(result.records.length, 0);
      assert.equal(connections.length, 0); assert.equal(requests.length, 0); assert.ok(logs.join('').includes('INVALID_CONFIG'));
      assert.ok(!logs.join('').includes('private.example'));
    }
  });
});

test('a DoT definition in an unreachable Native branch still invalidates configuration', async () => {
  await serverTest((socket, wire) => socket.end(Buffer.concat([Buffer.from([0, responseWire(wire).length]), Buffer.from(responseWire(wire))])), async ({ port, connections }) => {
    const upstreams = { primary: { transport: 'dot', address: 'resolver.example', port } };
    const steps = [{ if: 'input.query.type == 28', then: [request] }, fixed];
    await setup(port, steps, upstreams); assert.equal((await post()).flags & 15, 2);
    assert.equal(connections.length, 0); assert.ok(logs.join('').includes('INVALID_CONFIG'));
  });
});

test('a cached TCP answer cannot bypass an unused unsupported DoT resource', async () => {
  await serverTest((socket, wire) => socket.write(Buffer.concat([Buffer.from([0, responseWire(wire).length]), Buffer.from(responseWire(wire))])), async ({ port, connections, requests }) => {
    const cache = { cache: { read: true, write: true, maxTtl: 300 } };
    await setup(port, [request], tcpUpstream(port), cache);
    for (let index = 0; index < 2; index++) assert.equal((await post()).flags & 15, 0);
    assert.equal(requests.length, 1); assert.equal(connections.length, 1);
    const invalid = { ...tcpUpstream(port), unused: { transport: 'dot', address: 'resolver.example' } };
    await setup(port, [request], invalid, cache);
    const result = await post(); assert.equal(result.flags & 15, 2); assert.equal(result.records.length, 0);
    assert.equal(requests.length, 1); assert.equal(connections.length, 1); assert.ok(logs.join('').includes('INVALID_CONFIG'));
  });
});

test('removing unsupported DoT restores the explicitly configured ordinary TCP transport', async () => {
  await serverTest((socket, wire) => socket.end(Buffer.concat([Buffer.from([0, responseWire(wire).length]), Buffer.from(responseWire(wire))])), async ({ port, connections, requests }) => {
    await setup(port, [request], { primary: { transport: 'dot', address: '127.0.0.1', port, serverName: 'example.test' } });
    assert.equal((await post()).flags & 15, 2); assert.equal(connections.length, 0);
    await setup(port); const result = await post(); assert.equal(result.flags & 15, 0);
    assert.deepEqual(result.records[0].data, [192, 0, 2, 9]); assert.equal(connections.length, 1); assert.equal(requests.length, 1);
  });
});
