import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test, after } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode, responseWire, nameWire } from '../helpers/dns-wire.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const bundle = await build({ entryPoints: [path.join(root, 'test/native/ech-worker.js')], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/native/ech-bundle.js'),
  plugins: [{ name: 'wasm-external', setup(build) { build.onResolve({ filter: /.wasm$/ }, args => ({ path: '../../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true })); } }],
});
const mf = new Miniflare({ modules: true, modulesRoot: root, scriptPath: `${root}/test/native/ech-bundle.js`, script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('ECH tests must use injected DNS/cache/network ports'); },
});
after(() => mf.dispose());
const fixture = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/meta.json'), 'utf8'));
const config = fixture.base64;
const sourceName = 'source.example';
const queryWire = query('example.com', 65);
const serviceData = (value = undefined) => {
  const params = [[0, 1, 0, 3, 2, 104, 50], [0, 3, 0, 2, 1, 187]];
  if (value !== undefined && value !== null) { const bytes = [...Buffer.from(value, 'base64')]; params.push([0, 5, bytes.length >>> 8, bytes.length & 255, ...bytes]); }
  return [0, 1, 0, ...params.flat()];
};
const httpsAnswer = (name = 'example.com', value = undefined, ttl = 60) => ({ name, type: 65, ttl, data: serviceData(value) });
const currentResponse = (records = [httpsAnswer(), { name: 'example.com', type: 1, ttl: 45, data: [192, 0, 2, 9] }], flags = 0x81b0) => responseWire(queryWire, { flags, records });
const sourceResponse = (values = [config]) => responseWire(query(sourceName, 65), { records: values.map(value => httpsAnswer(sourceName, value, 30)) });
const signature = covered => [0, covered, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...nameWire('example.com'), 1];
async function execute(body) {
  const response = await mf.dispatchFetch('https://ech.test/', { method: 'POST', body: JSON.stringify({ queryWire: [...queryWire], responseWire: [...currentResponse()], ...body }) });
  return { httpStatus: response.status, ...await response.json() };
}
function getParams(record) {
  assert.equal(record.type, 65);
  const data = record.data, params = new Map();
  for (let index = 3; index < data.length;) { const key = data[index] * 256 + data[index + 1], length = data[index + 2] * 256 + data[index + 3]; params.set(key, data.slice(index + 4, index + 4 + length)); index += 4 + length; }
  return params;
}

test('direct ECH result references apply and preserve HTTPS params and unrelated RRsets', async () => {
  const response = currentResponse([httpsAnswer(), { name: 'example.com', type: 46, ttl: 60, data: signature(65) },
    { name: 'example.com', type: 1, ttl: 45, data: [192, 0, 2, 9] }, { name: 'example.com', type: 46, ttl: 45, data: signature(1) }]);
  const result = await execute({ responseWire: [...response], steps: [
    { operation: 'loadEch', input: { config }, as: 'ech' },
    { operation: 'applyEch', input: { config: { ref: 'results.ech' }, selector: 'input.item.type == 65' } },
  ] });
  assert.equal(result.status, 200, result.error);
  const packet = decode(Uint8Array.from(result.response));
  assert.deepEqual(packet.questions, [{ name: 'example.com', type: 65, class: 1 }]);
  assert.equal(packet.flags & 0x20, 0);
  assert.deepEqual(packet.records.map(record => record.type), [65, 1, 46]);
  const params = getParams(packet.records[0]);
  assert.deepEqual(params.get(1), [2, 104, 50]);
  assert.deepEqual(params.get(3), [1, 187]);
  assert.deepEqual(params.get(5), [...Buffer.from(config, 'base64')]);
  assert.deepEqual(packet.records[2].data, signature(1));
  assert.deepEqual(result.resultNames, ['ech']);
  assert.equal(result.networkCalls, 0);
});

test('explicit HTTPS source uses the named upstream and forwards cache controls', async () => {
  const result = await execute({ expectedSourceName: sourceName, sourceResponseWire: [...sourceResponse()], steps: [
    { operation: 'queryEch', input: { name: sourceName, upstream: 'default', cache: { read: false, write: true, maxTtl: 41 } }, as: 'fromDns' },
    { operation: 'applyEch', input: { config: { ref: 'results.fromDns' } } },
  ] });
  assert.equal(result.status, 200, result.error);
  assert.equal(result.queryCalls, 1);
  assert.equal(result.applyCalls, 1);
  assert.deepEqual(getParams(decode(Uint8Array.from(result.response)).records[0]).get(5), [...Buffer.from(config, 'base64')]);
});

test('queryEch cache boolean shorthand and independent policy overrides pass through unchanged', async () => {
  for (const policy of [false, true, { read: false }, { write: false }, { read: false, write: true, maxTtl: 41 }]) {
    const result = await execute({ expectedSourceName: sourceName, sourceResponseWire: [...sourceResponse()], operation: 'queryEch', input: { name: sourceName, upstream: 'default', cache: policy } });
    assert.equal(result.status, 200, result.error);
    assert.deepEqual(result.queryCachePolicies, [policy]);
  }
});


test('HTTPS source rejects ambiguity and invalid response semantics', async () => {
  const alternate = Buffer.from(config, 'base64'); alternate[14] ^= 1;
  const ambiguous = await execute({ expectedSourceName: sourceName, sourceResponseWire: [...sourceResponse([config, alternate.toString('base64')])],
    operation: 'queryEch', input: { name: sourceName, upstream: 'default' }, responseWire: undefined });
  assert.equal(ambiguous.status, 400);
  assert.match(ambiguous.error, /distinct ECH configurations/);
  const invalidRcode = responseWire(query(sourceName, 65), { rcode: 5, records: [] });
  const failed = await execute({ expectedSourceName: sourceName, sourceResponseWire: [...invalidRcode], operation: 'queryEch', input: { name: sourceName, upstream: 'default' } });
  assert.equal(failed.status, 400);
  assert.equal(failed.queryCalls, 1);
});

test('selector no-match fails without committing a DNS response candidate', async () => {
  const result = await execute({ steps: [
    { operation: 'loadEch', input: { config }, as: 'ech' },
    { operation: 'applyEch', input: { config: { ref: 'results.ech' }, selector: 'input.item.type == 1' } },
  ] });
  assert.equal(result.status, 400);
  assert.match(result.error, /NO_ECH_RECORD/);
  assert.equal(result.applyCalls, 1);
});

test('upstream references are preflighted before any probe connection', async () => {
  const result = await execute({ resources: { upstreams: {} }, steps: [
    { operation: 'probeEch', input: { options: { hostname: 'probe.example', serverName: 'probe.example', cacheTtl: 0 } }, as: 'ech' },
    { operation: 'queryEch', input: { name: sourceName, upstream: 'missing' }, as: 'fromDns' },
  ] });
  assert.equal(result.status, 400);
  assert.equal(result.networkCalls, 0);
  assert.equal(result.queryCalls, 0);
});

test('probe defaults to unauthenticated and cache keys isolate trust policy', async () => {
  const base = { hostname: 'probe.example', serverName: 'probe.example', cacheTtl: 0 };
  const rootPem = JSON.parse(readFileSync(path.join(root, 'lib/ech-probe/test/fixtures/certificates.json'), 'utf8')).rootPem;
  const result = await execute({ operation: 'probeEch', input: { options: base }, probeOptions: base, probeIdentityOptions: [base, { ...base, verifyCertificate: true, caCertificates: [rootPem] }, { ...base, alpn: ['h2'] }] });
  assert.equal(result.status, 400);
  assert.equal(result.code, 'ECH_PROBE_FAILED');
  assert.equal(result.probeDefaults.verifyCertificate, false);
  assert.equal(result.probeDefaults.cacheTtl, 0);
  assert.equal(result.probeKeyComparisons.unique, 3);
  assert.equal(result.networkCalls, 1);
  assert.deepEqual(result.connectArguments, [{ target: { hostname: 'probe.example', port: 443 }, options: { secureTransport: 'off', allowHalfOpen: false } }]);
});

test('probe cache hit returns a value without opening a socket', async () => {
  const options = { hostname: 'probe.example', serverName: 'probe.example', timeoutMs: 2000, cacheTtl: 60 };
  const result = await execute({ seedProbe: { options, bytes: [...Buffer.from(config, 'base64')] }, steps: [
    { operation: 'probeEch', input: { options }, as: 'fromProbe' },
    { operation: 'applyEch', input: { config: { ref: 'results.fromProbe' } } },
  ] });
  assert.equal(result.status, 200, result.error);
  assert.equal(result.networkCalls, 0);
  assert.equal(result.applyCalls, 1);
  assert.deepEqual(getParams(decode(Uint8Array.from(result.response)).records[0]).get(5), [...Buffer.from(config, 'base64')]);
});

test('probe cache failures and request cancellation never retry as network work', async () => {
  const options = { hostname: 'probe.example', serverName: 'probe.example' };
  const cacheFailure = await execute({ failCache: true, operation: 'probeEch', input: { options: { ...options, cacheTtl: 60 } } });
  assert.equal(cacheFailure.status, 400);
  assert.equal(cacheFailure.code, 'CACHE_FAILED');
  assert.equal(cacheFailure.networkCalls, 0);
  const cancelled = await execute({ cancel: true, operation: 'probeEch', input: { options: { ...options, cacheTtl: 0 } } });
  assert.equal(cancelled.status, 400);
  assert.equal(cancelled.code, 'REQUEST_CANCELLED');
  assert.equal(cancelled.networkCalls, 0);
});

test('strict direct, probe, cache and DNS query configuration fails before network access', async () => {
  for (const action of [
    { operation: 'loadEch', input: { config: 'not-base64' } },
    { operation: 'loadEch', input: { config, extra: true } },
    { operation: 'probeEch', input: { options: { hostname: 'probe.example', serverName: 'probe.example', verifyCertificate: false, caCertificates: ['bad'] } } },
    { operation: 'probeEch', input: { options: { hostname: 'probe.example', serverName: 'probe.example', extra: true } } },
    { operation: 'probeEch', input: { options: { hostname: 'probe.example', serverName: 'probe.example', cacheTtl: 86401 } } },
    { operation: 'queryEch', input: { name: sourceName, upstream: 'default', cache: { write: 'yes' } } },
  ]) {
    const result = await execute(action);
    assert.equal(result.status, 400);
    assert.equal(result.networkCalls, 0);
    assert.equal(result.queryCalls, 0);
  }
});
