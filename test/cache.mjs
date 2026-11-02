import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode, responseWire, nameWire } from './helpers/dns-wire.mjs';
import { readFileSync } from 'node:fs';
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
  outboundService: async request => {
    calls.push({ url: request.url, method: request.method });
    const response = await upstream(request);
    if (!response.headers.has('date')) response.headers.set('date', new Date(Date.now() + 60_000).toUTCString());
    return response;
  },
});
const mf = new Miniflare(options({}));
after(() => mf.dispose());
const primary = url => ({ primary: { transport: 'https', url } });
const queryStep = (upstreamName = 'primary') => ({ library: 'dns', operation: 'query', input: { upstream: upstreamName } });
const ttlStep = ttl => ({ library: 'dns', operation: 'setTtl', input: { ttl } });
const answerStep = records => ({ library: 'dns', operation: 'answer', input: { records } });
const addRecordsStep = records => ({ library: 'dns', operation: 'addRecords', input: { records } });
const config = (upstreams, steps, resources = {}) => ({ version: 1, resources: { dns: { upstreams, ...resources } }, steps: [...steps, { end: 'return' }] });
async function setup(nativeConfig, handler, extraBindings = {}) {
  calls.length = 0; logs.length = 0;
  upstream = handler ?? (async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } }));
  await mf.setOptions(options({ DNS_CONFIG: typeof nativeConfig === 'string' ? nativeConfig : JSON.stringify(nativeConfig), ...extraBindings }));
}
const post = (wire = query()) => mf.dispatchFetch('https://doh.test/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' }, body: wire });
async function dns(response) {
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  return decode(new Uint8Array(await response.arrayBuffer()));
}
function ednsQuery({ flags = 0, options = [{ code: 8, data: [0, 1, 24, 0, 192, 0, 2] }] } = {}) {
  const wire = query(); wire[11] = 1;
  const encoded = options.flatMap(option => [option.code >>> 8, option.code & 255, option.data.length >>> 8, option.data.length & 255, ...option.data]);
  return Uint8Array.from([...wire, 0, 0, 41, 4, 208, 0, 0, flags >>> 8, flags & 255, encoded.length >>> 8, encoded.length & 255, ...encoded]);
}
function ecsData(wire) {
  const rr = decode(wire).records.find(record => record.type === 41);
  if (!rr) return undefined;
  for (let index = 0; index + 4 <= rr.data.length;) {
    const code = rr.data[index] * 256 + rr.data[index + 1], length = rr.data[index + 2] * 256 + rr.data[index + 3];
    if (code === 8) return rr.data.slice(index + 4, index + 4 + length);
    index += 4 + length;
  }
  return undefined;
}
const rr = (type = 1, ttl = 60, data = [192, 0, 2, 9], section = 0) => ({ name: 'example.com', type, ttl, data, section });

test('complete Native execution resolves dynamic TXT, HINFO and NAPTR RDATA leaves', async () => {
  const echConfig = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/meta.json'), 'utf8')).base64;
  await setup(config({}, [
    { library: 'ech', operation: 'loadEch', input: { config: echConfig }, as: 'seed' },
    answerStep([
      { name: 'example.com', type: 'TXT', ttl: 30, rdata: { Txt: [{ ref: 'results.seed.source' }] } },
      { name: 'example.com', type: 'HINFO', ttl: 30, rdata: { Hinfo: { cpu: { ref: 'results.seed.source' }, os: 'Unix' } } },
      { name: 'example.com', type: 'NAPTR', ttl: 30, rdata: { Naptr: { flags: { ref: 'results.seed.source' }, order: 1, preference: 1, regexp: '', replacement: 'replacement.example', services: 'S' } } },
    ]),
    addRecordsStep([
      { name: 'example.com', type: 'TXT', ttl: 30, rdata: { Txt: [{ ref: 'results.seed.source' }] } },
      { name: 'example.com', type: 'HINFO', ttl: 30, rdata: { Hinfo: { cpu: { ref: 'results.seed.source' }, os: 'Unix' } } },
      { name: 'example.com', type: 'NAPTR', ttl: 30, rdata: { Naptr: { flags: { ref: 'results.seed.source' }, order: 1, preference: 1, regexp: '', replacement: 'replacement.example', services: 'S' } } },
    ]),
  ]));
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, logs.join('\\n'));
  assert.deepEqual(result.records.map(record => record.type), [16, 13, 35, 16, 13, 35]);
  assert.deepEqual(result.records[0].data, [6, ...Buffer.from('direct', 'utf8')]);
  assert.deepEqual(result.records[1].data, [6, ...Buffer.from('direct', 'utf8'), 4, ...Buffer.from('Unix', 'utf8')]);
  assert.deepEqual(result.records[2].data.slice(0, 11), [0, 1, 0, 1, 6, ...Buffer.from('direct', 'utf8')]);
  assert.deepEqual(result.records[3].data, [6, ...Buffer.from('direct', 'utf8')]);
  assert.deepEqual(result.records[4].data, [6, ...Buffer.from('direct', 'utf8'), 4, ...Buffer.from('Unix', 'utf8')]);
  assert.deepEqual(result.records[5].data.slice(0, 11), [0, 1, 0, 1, 6, ...Buffer.from('direct', 'utf8')]);
  assert.equal(calls.length, 0);
});

test('complete Native execution caps fixed-policy incoming IPv4 and IPv6 ECS before upstream query', async () => {
  const cases = [
    { name: 'fixed-in-v4', option: [0, 1, 32, 0, 198, 51, 100, 129], sent: [0, 1, 24, 0, 198, 51, 100], restored: [0, 1, 32, 0, 198, 51, 100, 129] },
    { name: 'fixed-in-v6', option: [0, 2, 64, 0, 32, 1, 13, 184, 171, 205, 18, 52], sent: [0, 2, 56, 0, 32, 1, 13, 184, 171, 205, 18], restored: [0, 2, 64, 0, 32, 1, 13, 184, 171, 205, 18, 52] },
  ];
  for (const item of cases) {
    const upstreams = primary(`https://cache.test/${item.name}`), sent = [];
    await setup(config(upstreams, [queryStep()], { ecs: { mode: 'fixed', upstreams: ['primary'], subnet: '203.0.113.129/24' } }), async request => {
      const wire = new Uint8Array(await request.arrayBuffer()); sent.push(ecsData(wire));
      const outgoingEcs = ecsData(wire);
      return new Response(responseWire(wire, { records: [rr(), { name: '.', type: 41, class: 1232, ttl: 0, data: [0, 8, 0, outgoingEcs.length, ...outgoingEcs], section: 2 }] }), { headers: { 'Content-Type': 'application/dns-message' } });
    });
    const httpResponse = await post(ednsQuery({ options: [{ code: 8, data: item.option }] }));
    assert.equal(httpResponse.status, 200); assert.equal(httpResponse.headers.get('Content-Type'), 'application/dns-message');
    assert.equal(httpResponse.headers.get('Cache-Control'), 'no-store');
    const responseWireBytes = new Uint8Array(await httpResponse.arrayBuffer()), response = decode(responseWireBytes);
    assert.deepEqual(sent, [item.sent], `${item.name}: outgoing identity is capped, not replaced by fixed subnet`);
    assert.deepEqual(ecsData(responseWireBytes), item.restored, `${item.name}: client ECS identity is restored in the final response`);
    assert.equal(response.flags & 15, 0); assert.equal(calls.length, 1);
  }
});
test('complete Native result references resolve Raw byte elements and preflight their static siblings', async () => {
  const ipLists = { rawBytes: { kind: 'inline', entries: ['192.0.2.1'] } };
  const plan = config({}, [
    { data: 'loadList', input: { type: 'ip', name: 'rawBytes' }, as: 'loaded' },
    answerStep([{ name: 'example.com', type: 65000, ttl: 30, rdata: { Raw: [{ ref: 'results.loaded.entries' }] } }]),
  ]);
  plan.resources.native = { domainLists: {}, ipLists, addressSources: {} };
  await setup(plan);
  const response = await dns(await post());
  assert.equal(response.flags & 15, 0); assert.equal(response.records[0].type, 65000); assert.deepEqual(response.records[0].data, [1]);

  const invalid = config(primary('https://cache.test/raw-bad-sibling'), [
    { ...queryStep(), as: 'queried' },
    { data: 'loadList', input: { type: 'ip', name: 'rawBytes' }, as: 'loaded' },
    { if: 'false', then: [answerStep([{ name: 'example.com', type: 65000, ttl: 30,
      rdata: { Raw: [{ ref: 'results.loaded.entries' }, 256] } }])] },
  ]);
  invalid.resources.native = { domainLists: {}, ipLists, addressSources: {} };
  await setup(invalid); const failed = await dns(await post());
  assert.equal(failed.flags & 15, 2); assert.equal(calls.length, 0, 'static Raw byte errors fail preflight before the upstream query');
});
test('dynamic DNS record types still preflight static RDATA for answer, addRecords, and replaceRecords', async () => {
  const ipLists = { rawBytes: { kind: 'inline', entries: ['192.0.2.1'] } };
  const invalidRows = [
    { name: 'answer-bad-a', step: answerStep([{ name: 'example.com', type: { ref: 'results.loaded.entries' }, ttl: 30, rdata: { A: { addr: 'not-an-ip', unexpected: true } } }]) },
    { name: 'answer-bad-raw', step: answerStep([{ name: 'example.com', type: { ref: 'results.loaded.entries' }, ttl: 30, rdata: { Raw: [256] } }]) },
    { name: 'add-bad-a', step: addRecordsStep([{ name: 'example.com', type: { ref: 'results.loaded.entries' }, ttl: 30, rdata: { A: { addr: 'not-an-ip', unexpected: true } } }]) },
    { name: 'replace-bad-raw', step: { library: 'dns', operation: 'replaceRecords', input: { where: 'true', records: [{ name: 'example.com', type: { ref: 'results.loaded.entries' }, ttl: 30, rdata: { Raw: [256] } }] } } },
  ];
  for (const item of invalidRows) {
    const plan = config(primary(`https://cache.test/${item.name}`), [
      { data: 'loadList', input: { type: 'ip', name: 'rawBytes' }, as: 'loaded' },
      queryStep(),
      { if: 'false', then: [item.step] },
    ]);
    plan.resources.native = { domainLists: {}, ipLists, addressSources: {} };
    await setup(plan);
    const response = await dns(await post());
    assert.equal(response.flags & 15, 2, item.name);
    assert.equal(calls.length, 0, `${item.name}: static malformed RDATA must fail before the query step`);
  }
});

test('Native answer rejects protected OPT, SIG, RRSIG and TSIG record types before commit', async () => {
  for (const type of [41, 24, 46, 250]) {
    await setup(config({}, [answerStep([{ name: '.', type, ttl: 0, rdata: { Raw: [] } }])]));
    const response = await dns(await post()); assert.equal(response.flags & 15, 2, String(type)); assert.equal(calls.length, 0);
  }
  const ipLists = { protectedType: { kind: 'inline', entries: Array.from({ length: 41 }, (_, index) => `192.0.2.${index + 1}`) } };
  const plan = config({}, [
    { data: 'loadList', input: { type: 'ip', name: 'protectedType' }, as: 'loaded' },
    answerStep([{ name: '.', type: { ref: 'results.loaded.entries' }, ttl: 0, rdata: { Raw: [] } }]),
  ]);
  plan.resources.native = { domainLists: {}, ipLists, addressSources: {} };
  await setup(plan); assert.equal((await dns(await post())).flags & 15, 2); assert.equal(calls.length, 0);
});

test('complete Native validation rejects unknown static RDATA fields and dynamic bad siblings', async () => {
  await setup(config({}, [answerStep([{ name: 'example.com', type: 'A', ttl: 30, rdata: { A: { addr: '192.0.2.1', unexpected: true } } }])]));
  const staticResult = await dns(await post()); assert.equal(staticResult.flags & 15, 2); assert.equal(calls.length, 0);
  await setup(config(primary('https://cache.test/static-sibling'), [
    { ...queryStep(), as: 'seed' },
    { if: 'false', then: [answerStep([{ name: 'example.com', type: 'A', ttl: 30,
      rdata: { A: { addr: { ref: 'results.seed.questions.name' }, unexpected: true } } }])] },
  ]));
  const response = await dns(await post());
  assert.equal(response.flags & 15, 2);
  assert.equal(calls.length, 0, 'static bad sibling is rejected before the unreachable prefix query');
  assert.ok(logs.join('\\n').includes('INVALID_CONFIG'));
  await setup(config(primary('https://cache.test/records-static-sibling'), [
    { ...queryStep(), as: 'seed' },
    { if: 'false', then: [addRecordsStep([{ name: 'example.com', type: 'TXT', ttl: 30,
      rdata: { Txt: [{ ref: 'results.seed.questions.name' }, { ref: 'results.seed.questions.name' }], unexpected: true } }])] },
  ]));
  const recordsResponse = await dns(await post()); assert.equal(recordsResponse.flags & 15, 2); assert.equal(calls.length, 0);
});
test('cached original response is reused while each Native plan still edits its own candidate', async () => {
  const upstreams = primary('https://cache.test/original');
  await setup(config(upstreams, [queryStep(), ttlStep(9)]));
  assert.equal((await dns(await post())).records[0].ttl, 9);
  const changedId = query(); changedId[0] = 0x12; changedId[1] = 0x34;
  const hit = await dns(await post(changedId));
  assert.equal(hit.id, 0x1234); assert.equal(hit.records[0].ttl, 9); assert.equal(calls.length, 1);
  await setup(config(upstreams, [queryStep()]));
  assert.equal((await dns(await post())).records[0].ttl, 60, 'rules do not mutate the cached source response');
  assert.equal(calls.length, 0);
});

test('request-local resource cache policies stay isolated between queries', async () => {
  const upstreams = primary('https://cache.test/policy');
  await setup(config(upstreams, [queryStep()], { cache: { read: true, write: true, maxTtl: 120 } }));
  await dns(await post()); assert.equal(calls.length, 1);
  await setup(config(upstreams, [queryStep()], { cache: { read: false, write: false, maxTtl: 120 } }));
  await dns(await post()); await dns(await post()); assert.equal(calls.length, 2);
});

test('negative responses use SOA minimum and cache age does not extend the original lifetime', async () => {
  const soa = [...nameWire('ns.example.com'), ...nameWire('hostmaster.example.com'), ...[1, 60, 60, 60, 2].flatMap(n => [0, 0, 0, n])];
  await setup(config(primary('https://cache.test/negative'), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { rcode: 3, records: [{ ...rr(6, 60, soa, 1) }] }), { headers: { 'Content-Type': 'application/dns-message' } }));
  const first = await dns(await post()); assert.equal(first.flags & 15, 3); assert.equal(first.records[0].ttl, 2);
  await new Promise(resolve => setTimeout(resolve, 1100));
  assert.equal((await dns(await post())).records[0].ttl, 1); assert.equal(calls.length, 1);
  await new Promise(resolve => setTimeout(resolve, 1100));
  await dns(await post()); assert.equal(calls.length, 2);
});

test('unknown or connection-specific EDNS options bypass cache; malformed ECS is rejected before I/O', async () => {
  for (const option of [{ code: 10, data: [1,2,3,4,5,6,7,8] }, { code: 65001, data: [1] }]) {
    await setup(config(primary(`https://cache.test/unsafe-${option.code}`), [queryStep()]));
    const wire = ednsQuery({ options: [option] }); await dns(await post(wire)); await dns(await post(wire)); assert.equal(calls.length, 2);
  }
  await setup(config(primary('https://cache.test/bad-ecs'), [queryStep()]));
  const invalid = ednsQuery({ options: [{ code: 8, data: [0, 1, 33, 0, 192, 0, 2] }] });
  assert.notEqual((await post(invalid)).status, 200); assert.equal(calls.length, 0);
});

test('Padding and exact ECS bytes remain part of the upstream cache identity', async () => {
  await setup(config(primary('https://cache.test/edns'), [queryStep()]));
  const padding = { code: 12, data: Array(40).fill(0) };
  for (const subnet of [100, 101]) for (const order of [[{ code: 8, data: [0, 1, 24, 0, 198, 51, subnet] }, padding], [padding, { code: 8, data: [0, 1, 24, 0, 198, 51, subnet] }]]) {
    const wire = ednsQuery({ options: order }); await dns(await post(wire)); await dns(await post(wire));
  }
  assert.equal(calls.length, 4);
});

test('HTTP Age reduces answer TTL and freshness directives only shorten cache lifetime', async () => {
  await setup(config(primary('https://cache.test/age'), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message', Age: '7', 'Cache-Control': 'public, max-age=60' } }));
  assert.equal((await dns(await post())).records[0].ttl, 53); assert.equal((await dns(await post())).records[0].ttl, 53); assert.equal(calls.length, 1);
  for (const directive of ['no-store', 'private', 'no-cache', 'max-age=0', 'max-age=4']) {
    await setup(config(primary(`https://cache.test/fresh-${encodeURIComponent(directive)}`), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message', Age: '7', 'Cache-Control': directive } }));
    await dns(await post()); await dns(await post()); assert.equal(calls.length, 2, directive);
  }
});

test('cache keys separate named upstreams and changed endpoint URLs', async () => {
  const upstreams = { a: { transport: 'https', url: 'https://cache.test/same' }, b: { transport: 'https', url: 'https://cache.test/same' } };
  await setup(config(upstreams, [queryStep('a'), queryStep('b'), queryStep('a')]));
  await dns(await post()); assert.equal(calls.length, 2);
  const first = config(primary('https://cache.test/secret?token=one'), [queryStep()]);
  await setup(first); await dns(await post()); await dns(await post()); assert.equal(calls.length, 1);
  await setup(config(primary('https://cache.test/secret?token=two'), [queryStep()])); await dns(await post()); assert.equal(calls.length, 1);
  assert.ok(!logs.join('\n').includes('token='));
});

test('query type, class, CD, DO, EDNS payload and ECS have independent identities', async () => {
  await setup(config(primary('https://cache.test/query-id'), [queryStep()]));
  const differentClass = query(); differentClass[differentClass.length - 1] = 3;
  const wires = [query(), query('example.com', 28), differentClass, query('example.com', 1, 0x0120), ednsQuery(), ednsQuery({ flags: 0x8000 }), ednsQuery({ options: [{ code: 8, data: [0,1,24,0,198,51,100] }] })];
  const udp = ednsQuery(); udp[query().length + 3] = 2; udp[query().length + 4] = 0; wires.push(udp);
  for (const wire of wires) { await dns(await post(wire)); await dns(await post(wire)); }
  assert.equal(calls.length, wires.length);
});

test('zero-TTL, failure, truncation and unproven negative answers are never reused', async () => {
  for (const [name, reply] of [
    ['servfail', { rcode: 2 }], ['refused', { rcode: 5 }], ['nx-without-soa', { rcode: 3, records: [] }],
    ['nodata-without-soa', { records: [] }], ['truncated', { flags: 0x83b0 }], ['zero', { records: [rr(1, 0)] }],
  ]) {
    await setup(config(primary(`https://cache.test/no-reuse-${name}`), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), reply), { headers: { 'Content-Type': 'application/dns-message' } }));
    await dns(await post()); await dns(await post()); assert.equal(calls.length, 2, name);
  }
});

test('invalid cache resource policies fail before network work', async () => {
  for (const bad of [null, true, { read: 1 }, { write: 'yes' }, { maxTtl: -1 }, { maxTtl: 86401 }, { maxTtl: 1.1 }, { key: 'unsafe' }]) {
    await setup(config(primary('https://cache.test/bad-policy'), [queryStep()], { cache: bad }));
    const response = await post();
    assert.equal(response.status, 200);
    assert.equal((decode(new Uint8Array(await response.arrayBuffer())).flags & 15), 2, 'configuration failure returns DNS SERVFAIL after query parsing');
    assert.equal(calls.length, 0);
    assert.ok(logs.join('\\n').includes('"event":"execution_failed"'));
  }
});

test('negative SOA must cover the question and high-bit TTLs are not cacheable', async () => {
  const u32 = n => [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255];
  const soa = [...nameWire('ns.unrelated.test'), ...nameWire('hostmaster.unrelated.test'), ...[1,60,60,60,30].flatMap(u32)];
  for (const [name, reply] of [['unrelated-soa', { rcode: 3, records: [{ ...rr(6, 60, soa, 1), name: 'unrelated.test' }] }], ['high-ttl', { records: [rr(1, 0x80000000)] }]]) {
    await setup(config(primary(`https://cache.test/${name}`), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), reply), { headers: { 'Content-Type': 'application/dns-message', ...(name === 'high-ttl' ? { Age: '10' } : {}) } }));
    const first = await dns(await post()), second = await dns(await post());
    if (name === 'high-ttl') assert.deepEqual(first.records.map(record => record.ttl), [0], 'HTTP Age cannot revive a high-bit DNS TTL');
    assert.equal(calls.length, 2, name);
  }
});

test('read, write and zero-TTL policy bounds prevent reuse without fallback', async () => {
  for (const [name, policy] of [
    ['read-disabled', { read: false, write: true, maxTtl: 60 }],
    ['write-disabled', { read: true, write: false, maxTtl: 60 }],
    ['zero-cap', { read: true, write: true, maxTtl: 0 }],
    ['both-disabled', { read: false, write: false, maxTtl: 60 }],
  ]) {
    await setup(config(primary(`https://cache.test/${name}`), [queryStep()], { cache: policy }));
    await dns(await post()); await dns(await post());
    assert.equal(calls.length, 2, name);
  }
  await setup(config(primary('https://cache.test/full-cache'), [queryStep()], { cache: { read: true, write: true, maxTtl: 60 } }));
  await dns(await post()); await dns(await post()); assert.equal(calls.length, 1, 'enabled read and write reuse the original response');
});

test('RRSIG inception, expiry and original TTL bound cache lifetime', async () => {
  const now = Math.floor(Date.now() / 1000), u32 = n => [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255];
  const signature = ({ inception, expiration, originalTtl }) => [0, 1, 8, 2, ...u32(originalTtl), ...u32(expiration), ...u32(inception), 0, 1, ...nameWire('example.com'), 1, 2];
  for (const [name, fields] of [
    ['expired', { inception: now - 60, expiration: now - 1, originalTtl: 60 }],
    ['not-yet-valid', { inception: now + 60, expiration: now + 120, originalTtl: 60 }],
  ]) {
    const rows = [rr(1, 60), rr(46, 60, signature(fields))];
    await setup(config(primary(`https://cache.test/rrsig-${name}`), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: rows }), { headers: { 'Content-Type': 'application/dns-message' } }));
    await dns(await post()); await dns(await post()); assert.equal(calls.length, 2, name);
  }
  const rows = [rr(1, 60), rr(46, 60, signature({ inception: now - 60, expiration: now + 120, originalTtl: 1 }))];
  await setup(config(primary('https://cache.test/rrsig-original-ttl'), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: rows }), { headers: { 'Content-Type': 'application/dns-message' } }));
  await dns(await post()); await new Promise(resolve => setTimeout(resolve, 1100)); await dns(await post());
  assert.equal(calls.length, 2, 'RRSIG original TTL caps the cache lifetime');
});

test('NODATA caches only with a covering SOA and uses its negative TTL', async () => {
  const soa = [...nameWire('example.com'), ...nameWire('hostmaster.example.com'), ...[1, 60, 60, 60, 2].flatMap(n => [0, 0, 0, n])];
  await setup(config(primary('https://cache.test/nodata-soa'), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: [{ ...rr(6, 60, soa, 1) }] }), { headers: { 'Content-Type': 'application/dns-message' } }));
  const first = await dns(await post()); assert.equal(first.flags & 15, 0); assert.equal(first.records[0].ttl, 2);
  const second = await dns(await post()); assert.equal(second.records[0].ttl, 2); assert.equal(calls.length, 1);
});

test('duplicate Padding options bypass cache without changing valid query handling', async () => {
  await setup(config(primary('https://cache.test/duplicate-padding'), [queryStep()]));
  const wire = ednsQuery({ options: [{ code: 12, data: [0, 0] }, { code: 12, data: [0, 0] }] });
  await dns(await post(wire)); await dns(await post(wire)); assert.equal(calls.length, 2);
});

test('a lower maxTtl cache hit does not extend the stored deadline', async () => {
  const upstreams = primary('https://cache.test/smaller-cap');
  await setup(config(upstreams, [queryStep()], { cache: { read: true, write: true, maxTtl: 60 } }));
  await dns(await post()); assert.equal(calls.length, 1);
  const small = config(upstreams, [queryStep()], { cache: { read: true, write: true, maxTtl: 1 } });
  await setup(small); await dns(await post()); assert.equal(calls.length, 0, 'fresh entry is served within the smaller cap');
  await new Promise(resolve => setTimeout(resolve, 1100));
  await dns(await post()); assert.equal(calls.length, 1, 'read hit did not refresh the one-second deadline');
});


test('query response size limits and optional rollback stay within the HTTP transaction', async () => {
  const records = Array.from({ length: 10 }, (_, index) => ({ name: 'example.com', type: 1, ttl: 60, rdata: { A: { addr: `192.0.2.${index}` } } }));
  await setup(config(primary('https://cache.test/bounded'), [queryStep()]), async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: records.map(record => ({ ...record, data: [192,0,2,1] })) }), { headers: { 'Content-Type': 'application/dns-message' } }));
  assert.equal((await dns(await post())).records.length, 10);
  await setup(config(primary('https://cache.test/bounded'), [answerStep([records[0]]), { ...queryStep(), onError: 'continue' }, { if: 'input.lastAction.success == false', then: [ttlStep(7)] }]), undefined, { DNS_LIMITS: JSON.stringify({ maxResponseBytes: 128 }) });
  const response = await dns(await post()); assert.equal(response.records.length, 1); assert.equal(response.records[0].ttl, 7); assert.equal(calls.length, 0);
});
