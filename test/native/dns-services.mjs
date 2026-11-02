import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { query, decode, responseWire, nameWire } from '../helpers/dns-wire.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const bundle = await build({ entryPoints: [path.join(root, 'test/native/dns-services-worker.js')], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/native/dns-services-bundle.js'),
  plugins: [{ name: 'wasm-external', setup(build) { build.onResolve({ filter: /.wasm$/ }, args => ({ path: '../../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true })); } }],
});
const mf = new Miniflare({ modules: true, modulesRoot: root, scriptPath: `${root}/test/native/dns-services-bundle.js`, script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('DNS service tests use controlled ports'); },
});
after(() => mf.dispose());
const resources = { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns-query' } } };
async function run(body) {
  const res = await mf.dispatchFetch('https://dns.test/', { method: 'POST', body: JSON.stringify({ queryWire: [...query()], resources, ...body }) });
  return { httpStatus: res.status, ...await res.json() };
}
const Aresponse = (wire = query(), ttl = 50, data = [192, 0, 2, 10]) => responseWire(wire, { records: [{ name: 'example.com', type: 1, ttl, data }] });
const ecsOption = (source, scope, octets) => [0, 8, 0, 4 + octets.length, 0, 1, source, scope, ...octets];
const ecsOptionFamily = (family, source, scope, octets) => [0, 8, 0, 4 + octets.length, 0, family, source, scope, ...octets];
const queryWithOpt = (optionBytes, addCount = 1) => {
  const base = query(); base[11] = addCount;
  return Uint8Array.from([...base, 0, 0, 41, 4, 208, 0, 0, 0, 0, optionBytes.length >>> 8, optionBytes.length & 255, ...optionBytes]);
};
const addOptToResponse = (wire, optionBytes) => {
  const b = [...wire]; b[11] = 1;
  return Uint8Array.from([...b, 0, 0, 41, 4, 208, 0, 0, 0, 0, optionBytes.length >>> 8, optionBytes.length & 255, ...optionBytes]);
};

test('dns.query calls explicit HTTPS and commits only through the session candidate', async () => {
  const wire = query(), result = await run({ queryWire: [...wire], upstreamResponseWire: [...Aresponse(wire)], input: { upstream: 'primary' } });
  assert.equal(result.status, 200, result.error);
  assert.equal(result.fetchCalls, 1); assert.equal(result.tcpCalls, 0);
  assert.deepEqual(decode(Uint8Array.from(result.response)).records.map(r => [r.name, r.type, r.ttl]), [['example.com', 1, 50]]);
});

test('DNS query cache reuses only safe originals, retains TTL bounds, and excludes padding policy mismatches', async () => {
  const wire = query(), upstream = [...Aresponse(wire, 60)];
  const first = await run({ setClockMs: 1793337600000, resources: { upstreams: { primary: { transport: 'https', url: 'https://cache-resolver.test/dns-query' } } }, upstreamResponseWire: upstream, headers: { 'cache-control': 'max-age=45', age: '5' }, input: { upstream: 'primary' } });
  assert.equal(first.status, 200, first.error); assert.equal(first.fetchCalls, 1); assert.equal(first.cacheWrites, 1);
  const second = await run({ resources: { upstreams: { primary: { transport: 'https', url: 'https://cache-resolver.test/dns-query' } } }, advanceTimeMs: 5000, upstreamResponseWire: upstream, input: { upstream: 'primary' } });
  assert.equal(second.status, 200, second.error); assert.equal(second.fetchCalls, 0); assert.equal(second.cacheReads, 1);
  assert.equal(decode(Uint8Array.from(second.response)).records[0].ttl, 50);
  const expired = await run({ resources: { upstreams: { primary: { transport: 'https', url: 'https://cache-resolver.test/dns-query' } } }, advanceTimeMs: 40000, upstreamResponseWire: upstream, input: { upstream: 'primary' } });
  assert.equal(expired.status, 200, expired.error); assert.equal(expired.fetchCalls, 1, 'expired cache entries trigger one explicit upstream request');
});

test('DNS cache identity retains padding and ECS bytes; upstream ECS is further truncated and response privacy restored', async () => {
  const incoming = queryWithOpt(ecsOption(24, 0, [203, 0, 113]));
  const outQ = queryWithOpt(ecsOption(16, 0, [203, 0]));
  const upstream = addOptToResponse(Aresponse(outQ), ecsOption(16, 16, [203, 0]));
  const result = await run({ queryWire: [...incoming], resources: { ...resources, ecs: { mode: 'client', upstreams: ['primary'], ipv4Prefix: 16, ipv6Prefix: 48 } }, upstreamResponseWire: [...upstream], input: { upstream: 'primary' } });
  assert.equal(result.status, 200, result.error);
  const sent = decode(Uint8Array.from(result.sentQueries[0]));
  assert.deepEqual(sent.records.find(r => r.type === 41)?.data, ecsOption(16, 0, [203, 0]));
  const response = decode(Uint8Array.from(result.response));
  assert.deepEqual(response.records.find(r => r.type === 41)?.data, ecsOption(24, 16, [203, 0, 113]));
  const padded = queryWithOpt([0, 12, 0, 2, 0, 0]);
  const independent = await run({ queryWire: [...padded], upstreamResponseWire: [...Aresponse(padded)], input: { upstream: 'primary' } });
  assert.equal(independent.fetchCalls, 1, 'query identity includes EDNS Padding and cache eligibility is re-evaluated');
});

test('DNS cache failures are fatal and never trigger a network fallback', async () => {
  const response = [...Aresponse()];
  const readFailure = await run({ failCacheRead: true, resources: { upstreams: { primary: { transport: 'https', url: 'https://cache-read-failure.test/dns' } } }, upstreamResponseWire: response, input: { upstream: 'primary' } });
  assert.equal(readFailure.status, 400); assert.equal(readFailure.fetchCalls, 0); assert.match(readFailure.error, /cache operation failed/i); assert.equal(readFailure.errorCode, 'CACHE_FAILED');
  const writeFailure = await run({ failCacheWrite: true, resources: { upstreams: { primary: { transport: 'https', url: 'https://cache-write-failure.test/dns' } } }, upstreamResponseWire: response, input: { upstream: 'primary' } });
  assert.equal(writeFailure.status, 400); assert.equal(writeFailure.fetchCalls, 1); assert.match(writeFailure.error, /cache operation failed/i); assert.equal(writeFailure.errorCode, 'CACHE_FAILED');
});
test('upstream network and protocol failures retain stable DNS-owned error codes', async () => {
  const network = await run({ failFetch: true, upstreamResponseWire: [...Aresponse()], input: { upstream: 'primary' } });
  assert.equal(network.errorCode, 'UPSTREAM_FAILED'); assert.equal(network.fetchCalls, 1);
  const invalidWire = await run({ upstreamResponseWire: [...query()], input: { upstream: 'primary' } });
  assert.equal(invalidWire.errorCode, 'UPSTREAM_INVALID'); assert.equal(invalidWire.fetchCalls, 1);
});
test('unknown EDNS options are never cached while Padding remains part of safe cache identity', async () => {
  const unknown = queryWithOpt([0xfd, 0xe9, 0, 0]);
  const unknownResources = { upstreams: { primary: { transport: 'https', url: 'https://unknown-edns.test/dns' } } };
  for (let i = 0; i < 2; i++) {
    const result = await run({ resources: unknownResources, queryWire: [...unknown], upstreamResponseWire: [...Aresponse(unknown)], input: { upstream: 'primary' } });
    assert.equal(result.status, 200, result.error); assert.equal(result.fetchCalls, 1); assert.equal(result.cacheWrites, 0);
  }
});
test('incoming ECS validation rejects duplicates, malformed lengths, and nonzero request scope before upstream work', async () => {
  for (const options of [
    [...ecsOption(24, 0, [203, 0, 113]), ...ecsOption(24, 0, [203, 0, 113])],
    ecsOption(24, 8, [203, 0, 113]),
    [0, 8, 0, 2, 0, 1],
  ]) {
    const invalid = await run({ action: 'queryService', queryWire: [...queryWithOpt(options)], input: { upstream: 'primary' }, upstreamResponseWire: [...Aresponse()] });
    assert.equal(invalid.status, 400);
  }
});

test('fixed ECS is normalized to its privacy prefix and stripped from clients without ECS', async () => {
  const outgoing = queryWithOpt(ecsOption(24, 0, [203, 0, 113]));
  const upstream = addOptToResponse(Aresponse(outgoing), ecsOption(24, 24, [203, 0, 113]));
  const result = await run({ resources: { ...resources, ecs: { mode: 'fixed', upstreams: ['primary'], subnet: '203.0.113.129/24' } }, upstreamResponseWire: [...upstream], input: { upstream: 'primary' } });
  assert.equal(result.status, 200, result.error);
  assert.deepEqual(decode(Uint8Array.from(result.sentQueries[0])).records.find(r => r.type === 41)?.data, ecsOption(24, 0, [203, 0, 113]));
  assert.deepEqual(decode(Uint8Array.from(result.response)).records.find(r => r.type === 41)?.data ?? [], []);
});

test('fixed ECS caps rather than replaces incoming IPv4 and IPv6 identities', async () => {
  const fixed = { ...resources, ecs: { mode: 'fixed', upstreams: ['primary'], subnet: '203.0.113.129/24' } };
  const cases = [
    { family: 1, source: 32, incoming: [198, 51, 100, 123], sentSource: 24, sent: [198, 51, 100] },
    { family: 2, source: 64, incoming: [0x20, 1, 0x0d, 0xb8, 0, 1, 2, 3], sentSource: 56, sent: [0x20, 1, 0x0d, 0xb8, 0, 1, 2] },
  ];
  for (const item of cases) {
    const incomingOption = ecsOptionFamily(item.family, item.source, 0, item.incoming);
    const sentOption = ecsOptionFamily(item.family, item.sentSource, 0, item.sent);
    const responseOption = ecsOptionFamily(item.family, item.sentSource, item.sentSource, item.sent);
    const queryWire = queryWithOpt(incomingOption), outQuery = queryWithOpt(sentOption);
    const upstreamWire = addOptToResponse(Aresponse(outQuery), responseOption);
    const result = await run({ queryWire: [...queryWire], resources: fixed, upstreamResponseWire: [...upstreamWire], input: { upstream: 'primary' } });
    assert.equal(result.status, 200, result.error);
    assert.deepEqual(decode(Uint8Array.from(result.sentQueries[0])).records.find(record => record.type === 41)?.data, sentOption);
    const returned = ecsOptionFamily(item.family, item.source, item.sentSource, item.incoming);
    assert.deepEqual(decode(Uint8Array.from(result.response)).records.find(record => record.type === 41)?.data, returned, `family ${item.family}`);
  }
});
test('unused DoT definitions and malformed dynamic service inputs fail before network', async () => {
  const dot = await run({ resources: { upstreams: { unused: { transport: 'dot', host: 'dns.example', port: 853 } } }, input: { upstream: 'primary' }, upstreamResponseWire: [...Aresponse()] });
  assert.equal(dot.status, 400); assert.equal(dot.fetchCalls, 0);
  const unknownField = await run({ input: { upstream: 'primary', bogus: true }, upstreamResponseWire: [...Aresponse()] });
  assert.equal(unknownField.status, 400); assert.equal(unknownField.fetchCalls, 0);
});

test('DNS applyEch edits HTTPS candidates while leaving transaction ownership to session', async () => {
  const ech = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/meta.json'), 'utf8')).base64;
  const serviceData = [0, 1, 0, 0, 3, 0, 2, 1, 187];
  const seed = responseWire(query('example.com', 65), { flags: 0x81b0, records: [
    { name: 'example.com', type: 65, ttl: 60, data: serviceData },
    { name: 'example.com', type: 46, ttl: 60, data: [0, 65, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...nameWire('example.com'), 1] },
    { name: 'example.com', type: 65, ttl: 30, section: 2, data: serviceData },
  ] });
  const result = await run({ queryWire: [...query('example.com', 65)], seedResponseWire: [...seed], action: 'applyEch', input: { config: { base64: ech, source: 'direct' }, selector: 'input.item.type == 65' } });
  assert.equal(result.status, 200, result.error);
  const packet = decode(Uint8Array.from(result.response));
  assert.equal(packet.flags & 0x20, 0); assert.deepEqual(packet.records.map(r => [r.type, r.section]), [[65, 0], [65, 2]]);
  const echBytes = [...Buffer.from(ech, 'base64')];
  assert.ok(packet.records[0].data.slice(-echBytes.length).every((byte, index) => byte === echBytes[index]));
  assert.deepEqual(packet.records[1].data, serviceData, 'additional HTTPS remains unchanged');
  const additionalOnly = responseWire(query('example.com', 65), { records: [{ name: 'example.com', type: 65, ttl: 30, section: 2, data: serviceData }] });
  const rejected = await run({ queryWire: [...query('example.com', 65)], seedResponseWire: [...additionalOnly], action: 'applyEch', input: { config: { base64: ech, source: 'direct' } } });
  assert.equal(rejected.status, 400); assert.match(rejected.error, /No HTTPS ServiceMode records/);
});

test('upstream cache identity separates named origins even when their target URLs match', async () => {
  const target = 'https://same-target.test/dns';
  const resources = { upstreams: { primary: { transport: 'https', url: target }, alias: { transport: 'https', url: target } } };
  const first = await run({ resources, upstreamResponseWire: [...Aresponse(query(), 60)], input: { upstream: 'primary' } });
  assert.equal(first.status, 200, first.error);
  const second = await run({ resources, upstreamResponseWire: [...Aresponse(query(), 9)], input: { upstream: 'alias' } });
  assert.equal(second.status, 200, second.error); assert.equal(second.fetchCalls, 1);
  assert.equal(decode(Uint8Array.from(second.response)).records[0].ttl, 9);
});

test('ECH DNS acquisition uses the real DNS query service and returns an uncommitted result value', async () => {
  const config = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/meta.json'), 'utf8')).base64;
  const echBytes = [...Buffer.from(config, 'base64')];
  const params = [0, 5, echBytes.length >>> 8, echBytes.length & 255, ...echBytes];
  const data = [0, 1, 0, ...params];
  const sourceWire = responseWire(query('ech.example', 65), { records: [{ name: 'ech.example', type: 65, ttl: 45, data }] });
  const result = await run({ action: 'queryEch', input: { name: 'ech.example', upstream: 'primary', cache: false }, upstreamResponseWire: [...sourceWire] });
  assert.equal(result.status, 200, result.error); assert.equal(result.fetchCalls, 1);
  assert.deepEqual(result.candidate, { base64: config, source: 'https' });
  assert.deepEqual(decode(Uint8Array.from(result.sentQueries[0])).questions, [{ name: 'ech.example', type: 65, class: 1 }]);
  assert.equal(result.response, null, 'queryEch returns a value without committing a DNS candidate');
});

test('negative responses cap SOA TTL and high-bit TTLs cannot become cacheable', async () => {
  const soa = [...nameWire('example.com'), ...nameWire('hostmaster.example.com'), 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5];
  const q = query(), response = responseWire(q, { rcode: 3, records: [{ name: 'example.com', type: 6, ttl: 0x80000000, section: 1, data: soa }] });
  const result = await run({ resources: { upstreams: { primary: { transport: 'https', url: 'https://negative-ttl.test/dns' } } }, upstreamResponseWire: [...response], input: { upstream: 'primary' } });
  assert.equal(result.status, 200, result.error); assert.equal(result.cacheWrites, 0);
  assert.equal(decode(Uint8Array.from(result.response)).records.find(row => row.type === 6).ttl, 0);
});
test('library preflight accepts only strict result-reference subtrees and still rejects mixed static errors', async () => {
  const ref = { ref: 'results.source.name' };
  for (const [library, operation, input, expected] of [
    ['dns', 'answer', { records: [{ name: ref, type: 'A', ttl: 4294967296, rdata: { A: { addr: '192.0.2.1' } } }] }, 400],
    ['dns', 'answer', { records: [{ name: ref, type: 'A', ttl: 3, rdata: { A: { addr: '192.0.2.1', unexpected: true } } }] }, 400],
    ['dns', 'answer', { records: [{ name: ref, type: 'TXT', ttl: 3, rdata: { Txt: [ref] } }] }, 200],
    ['dns', 'answer', { records: [{ name: ref, type: 'HINFO', ttl: 3, rdata: { Hinfo: { cpu: ref, os: 'Unix' } } }] }, 200],
    ['dns', 'answer', { records: [{ name: 'example.com', type: 'A', ttl: 3, rdata: { A: { addr: ref, unexpected: true } } }] }, 400],
    ['dns', 'answer', { records: [{ name: ref, type: 'A', ttl: 3, rdata: { A: { addr: '192.0.2.1' } } }] }, 200],
    ['dns', 'answer', { records: ref, rcode: ref }, 200],
    ['dns', 'query', { upstream: ref }, 200],
    ['dns', 'query', { upstream: ref, typo: true }, 400],
    ['dns', 'addRecords', { records: [{ name: ref, type: 'A', ttl: 4294967296, rdata: { A: { addr: '192.0.2.1' } } }] }, 400],
    ['dns', 'addRecords', { records: [{ name: ref, type: 'A', ttl: 3, rdata: { A: { addr: '192.0.2.1' } } }] }, 200],
    ['dns', 'setTtl', { ttl: ref, where: ref }, 200],
    ['dns', 'replaceRecords', { records: ref, where: ref, section: ref }, 200],
    ['ech', 'loadEch', { config: ref }, 200],
    ['ech', 'queryEch', { name: ref, upstream: 'primary', cache: { read: ref, write: true, maxTtl: 50 } }, 200],
    ['ech', 'queryEch', { name: ref, upstream: 'missing', cache: { read: 1 } }, 400],
    ['ech', 'probeEch', { options: { hostname: 'probe.example', timeoutMs: ref, alpn: ['h2', ref], cacheTtl: 0 } }, 200],
    ['ech', 'applyEch', { config: { base64: ref, source: 'direct' }, selector: ref }, 200],
  ]) {
    const result = await run({ action: 'preflight', library, operation, input });
    assert.equal(result.status, expected, `${library}.${operation}: ${result.error ?? ''}`);
    assert.equal(result.fetchCalls, 0);
  }
});
test('all configured upstreams reject URL credentials, fragments, and unsupported transport eagerly', async () => {
  for (const upstream of [
    { transport: 'https', url: 'https://user:secret@resolver.test/dns' },
    { transport: 'https', url: 'https://resolver.test/dns#fragment' },
    { transport: 'dot', address: 'resolver.test', port: 853 },
  ]) {
    const result = await run({ resources: { upstreams: { unused: upstream } }, input: { upstream: 'primary' }, upstreamResponseWire: [...Aresponse()] });
    assert.equal(result.status, 400); assert.equal(result.fetchCalls, 0);
  }
});
