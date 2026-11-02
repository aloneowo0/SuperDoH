import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { query, decode, responseWire, nameWire } from './helpers/dns-wire.mjs';
import { embeddedIpListsTestPlugin } from './helpers/embedded-ip-lists-plugin.mjs';
const root = fileURLToPath(new URL('../', import.meta.url));
const bundle = await build({ entryPoints: [path.join(root, 'src/worker.js')], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/doh-bundle.js'),
  plugins: [embeddedIpListsTestPlugin(), { name: 'wasm-external', setup(build) {
    build.onResolve({ filter: /\.wasm$/ }, args => ({ path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
  } }],
});
const logs = [];
class TestLog extends Log { constructor() { super(LogLevel.ERROR); } log(message) { logs.push(message); } }
const calls = [];
let upstream = async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
const options = bindings => ({ modules: true, modulesRoot: root, scriptPath: `${root}/test/doh-bundle.js`, script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], bindings, log: new TestLog(),
  handleRuntimeStdio(stdout, stderr) { for (const stream of [stdout, stderr]) stream.setEncoding('utf8').on('data', text => logs.push(text)); },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: async request => { calls.push({ url: request.url, method: request.method }); return upstream(request); },
});
const mf = new Miniflare(options({})); after(() => mf.dispose());
const base64 = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/meta.json'), 'utf8')).base64;
const httpsRecords = [{ name: 'example.com', type: 'HTTPS', ttl: 60, rdata: { Https: { priority: 1, target: '.', params: [{ key: 1, data: [2, 104, 50] }, { key: 3, data: [1, 187] }] } } }];
const answer = records => ({ library: 'dns', operation: 'answer', input: { records } });
const upstreams = url => ({ primary: { transport: 'https', url } });
const config = (steps, dnsUpstreams = {}, dnsResources = {}) => ({ version: 1, resources: { dns: { upstreams: dnsUpstreams, ...dnsResources } }, steps: [...steps, { end: 'return' }] });
const load = { library: 'ech', operation: 'loadEch', input: { config: base64 }, as: 'direct' };
const apply = ref => ({ library: 'ech', operation: 'applyEch', input: { config: { ref } } });
const sourceName = 'source.example';
const u16 = value => [value >>> 8 & 255, value & 255];
const sourceData = (value = base64) => { const bytes = [...Buffer.from(value, 'base64')]; return [0, 1, 0, 0, 5, ...u16(bytes.length), ...bytes]; };
const sourceResponse = (wire, values = [base64]) => responseWire(wire, { records: values.map(value => ({ name: sourceName, type: 65, ttl: 30, data: sourceData(value) })) });
async function setup(nativeConfig, handler) {
  calls.length = 0; logs.length = 0;
  upstream = handler ?? (async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } }));
  await mf.setOptions(options({ DNS_CONFIG: JSON.stringify(nativeConfig) }));
}
const post = (wire = query('example.com', 65)) => mf.dispatchFetch('https://doh.test/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: wire });
async function dns(response) {
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  return decode(new Uint8Array(await response.arrayBuffer()));
}
function params(record) {
  assert.equal(record.type, 65); const entries = new Map();
  for (let index = 3; index < record.data.length;) { const key = record.data[index] * 256 + record.data[index + 1], length = record.data[index + 2] * 256 + record.data[index + 3]; entries.set(key, record.data.slice(index + 4, index + 4 + length)); index += 4 + length; }
  return entries;
}

test('Native direct ECH acquisition applies to HTTPS answer without network work', async () => {
  await setup(config([answer(httpsRecords), load, apply('results.direct')]));
  const packet = await dns(await post()); const options = params(packet.records[0]);
  assert.deepEqual(options.get(1), [2, 104, 50]); assert.deepEqual(options.get(3), [1, 187]);
  assert.deepEqual(options.get(5), [...Buffer.from(base64, 'base64')]); assert.equal(calls.length, 0);
});

test('Native ECH query service uses named HTTPS DNS upstream and applies the result transactionally', async () => {
  const plan = config([answer(httpsRecords),
    { library: 'ech', operation: 'queryEch', input: { name: sourceName, upstream: 'primary' }, as: 'fetched' },
    apply('results.fetched'),
  ], upstreams('https://ech.test/source'));
  await setup(plan, async request => {
    const wire = new Uint8Array(await request.arrayBuffer());
    assert.deepEqual(decode(wire).questions, [{ name: sourceName, type: 65, class: 1 }]);
    return new Response(sourceResponse(wire), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  const result = await dns(await post()); assert.equal(result.flags & 15, 0); assert.equal(result.questions[0].name, 'example.com');
  assert.deepEqual(params(result.records[0]).get(5), [...Buffer.from(base64, 'base64')]); assert.equal(calls.length, 1);
});

test('Native queryEch aliases reuse its named-upstream cache while later operations still run', async () => {
  const fetch = { library: 'ech', operation: 'queryEch', input: { name: sourceName, upstream: 'primary', cache: { read: true, write: true, maxTtl: 60 } } };
  const plan = config([answer(httpsRecords), { ...fetch, as: 'first' }, { ...fetch, as: 'second' }, apply('results.second')], upstreams('https://ech.test/cached'));
  await setup(plan, async request => { const wire = new Uint8Array(await request.arrayBuffer()); return new Response(sourceResponse(wire), { headers: { 'Content-Type': 'application/dns-message' } }); });
  for (let index = 0; index < 2; index++) assert.equal((await dns(await post())).flags & 15, 0);
  assert.equal(calls.length, 1); assert.ok(!logs.join('\n').includes(base64));
});

test('ECH source failure preserves the prior HTTPS answer and exposes only stable error codes', async () => {
  await setup(config([answer(httpsRecords),
    { library: 'ech', operation: 'queryEch', input: { name: sourceName, upstream: 'primary' }, onError: 'continue' },
    { if: 'input.lastAction.code == "NO_ECH_CONFIG"', then: [{ library: 'dns', operation: 'setTtl', input: { ttl: 11 } }, load, apply('results.direct')] },
  ], upstreams('https://ech.test/no-ech')), async request => {
    const wire = new Uint8Array(await request.arrayBuffer()); return new Response(responseWire(wire), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  const result = await dns(await post()); assert.equal(result.flags & 15, 0); assert.equal(result.records[0].ttl, 11);
  assert.deepEqual(params(result.records[0]).get(5), [...Buffer.from(base64, 'base64')]);
  assert.ok(logs.join('\n').includes('rolled_back_continue')); assert.ok(logs.join('\n').includes('NO_ECH_CONFIG'));
});

test('ECH apply invalidates only its HTTPS RRset signatures', async () => {
  const signature = covered => [0, covered, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...nameWire('example.com'), 1];
  const records = [...httpsRecords,
    { name: 'example.com', type: 'RRSIG', ttl: 60, rdata: { Raw: signature(65) } },
    { name: 'example.com', type: 'A', ttl: 45, rdata: { A: { addr: '192.0.2.9' } } },
    { name: 'example.com', type: 'RRSIG', ttl: 45, rdata: { Raw: signature(1) } },
  ];
  const nativeConfig = config([{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }, load, apply('results.direct')], upstreams('https://ech.test/signed'));
  await setup(nativeConfig, async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: records.map(record => ({ name: record.name, type: record.type === 'HTTPS' ? 65 : record.type === 'RRSIG' ? 46 : 1, ttl: record.ttl, data: record.type === 'HTTPS' ? [0, 1, 0, 0, 1, 0, 3, 2, 104, 50, 0, 3, 0, 2, 1, 187] : record.type === 'RRSIG' ? record.rdata.Raw : [192, 0, 2, 9] })) }), { headers: { 'Content-Type': 'application/dns-message' } }));
  const result = await dns(await post()); assert.equal(result.flags & 0x20, 0);
  assert.deepEqual(result.records.map(record => record.type), [65, 1, 46], logs.join('\n')); assert.deepEqual(result.records[2].data, signature(1));
});

test('invalid ECH configuration in an unreachable Native branch fails before network work', async () => {
  const plan = config([{ library: 'dns', operation: 'query', input: { upstream: 'primary' } },
    { if: 'false', then: [{ library: 'ech', operation: 'loadEch', input: { config: 'not-base64' } }] },
  ], upstreams('https://ech.test/unreachable'));
  await setup(plan); const result = await dns(await post());
  assert.equal(result.flags & 15, 2); assert.equal(calls.length, 0); assert.ok(!logs.join('\n').includes(base64));
});
