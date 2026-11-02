import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode, responseWire } from './helpers/dns-wire.mjs';
import { embeddedIpListsTestPlugin } from './helpers/embedded-ip-lists-plugin.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const bundleWorker = entry => build({
  entryPoints: [path.join(root, entry)], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/doh-bundle.js'),
  plugins: [embeddedIpListsTestPlugin(), { name: 'wasm-external', setup(build) {
    build.onResolve({ filter: /.wasm$/ }, args => ({ path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
  } }],
});
const bundle = await bundleWorker('test/metadata-request-worker.js');
const logs = [];
class TestLog extends Log { constructor() { super(LogLevel.ERROR); } log(message) { logs.push(message); } }
const calls = [];
let upstream = async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
const options = bindings => ({
  modules: true, modulesRoot: root, scriptPath: `${root}/test/doh-bundle.js`, script: bundle.outputFiles[0].text,
  cf: false, compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], bindings, log: new TestLog(),
  handleRuntimeStdio(stdout, stderr) { for (const stream of [stdout, stderr]) stream.setEncoding('utf8').on('data', text => logs.push(text)); },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: async request => { calls.push({ url: request.url, method: request.method, headers: Object.fromEntries(request.headers) }); return upstream(request); },
});
const mf = new Miniflare(options({}));
after(() => mf.dispose());
const fixed = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } };
const resources = { native: { domainLists: {}, ipLists: { clients: { kind: 'inline', entries: ['192.0.2.0/24', '2001:db8::/32'] } }, addressSources: {} } };
const answer = { library: 'dns', operation: 'answer', input: { records: [fixed] } };
const setTtl = { library: 'dns', operation: 'setTtl', input: { ttl: 7 } };
const config = steps => ({ DNS_CONFIG: JSON.stringify({ version: 1, resources, steps }) });
async function setup(bindings = {}, handler) {
  calls.length = 0; logs.length = 0;
  upstream = handler ?? (async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } }));
  await mf.setOptions(options(bindings));
}
const post = (url = 'https://doh.test/dns-query', wire = query(), headers = {}, cf = {}) => mf.dispatchFetch(url, {
  method: 'POST', headers: { 'Content-Type': 'application/dns-message', ...headers }, body: wire, cf: { asn: null, country: null, region: null, city: null, colo: null, ...cf },
});
async function dns(response) {
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  return decode(new Uint8Array(await response.arrayBuffer()));
}
const policy = expression => config([answer, { if: expression, then: [setTtl] }]);
const clientExistsFalse = ['ip', 'asn', 'country', 'region', 'city'].map(key => `has(input.client.${key}) == false`);

test('platform ASN, geography, and edge colo remain separate from client-supplied headers', async () => {
  await setup(policy('input.client.asn == 64500 && input.client.country == "US" && input.client.region == "California" && input.client.city == "San Jose" && input.edge.colo == "LAX" && has(input.client.colo) == false && has(input.edge.country) == false && has(input.edge.city) == false'));
  const result = await dns(await post(undefined, query(), {
    'CF-IPCountry': 'GB', 'X-Client-ASN': '1', 'X-Client-Country': 'GB', 'X-Edge-Colo': 'HKG',
  }, { asn: 64500, country: 'US', region: 'California', city: 'San Jose', colo: 'LAX' }));
  assert.equal(result.flags & 15, 0, String(logs));
  assert.equal(result.records[0].ttl, 7, String(logs));
  assert.equal(calls.length, 0);
});

test('trusted client IP is selected by Native matchIp for IPv4, IPv6, and Pseudo IPv4', async () => {
  const steps = [answer, { data: 'matchIp', input: { name: 'clients', address: { from: 'client.ip' } }, as: 'trustedClient' },
    { if: 'input.results.trustedClient == true', then: [setTtl] }];
  await setup(config(steps));
  for (const [headers, expected] of [
    [{ 'CF-Connecting-IP': '192.0.2.9', 'X-Forwarded-For': '203.0.113.9', 'X-Real-IP': '203.0.113.10' }, 7],
    [{ 'CF-Connecting-IP': '2001:db8::9' }, 7],
    [{ 'CF-Connecting-IP': '240.0.0.1', 'CF-Connecting-IPv6': '2001:db8::9' }, 7],
  ]) assert.equal((await dns(await post(undefined, query(), headers, { colo: 'SJC' }))).records[0].ttl, expected, String(logs));
});

test('missing platform metadata never falls back to spoofed network or geography headers', async () => {
  await setup(policy([...clientExistsFalse, 'has(input.edge.colo) == false'].join(' && ')));
  const headers = { 'CF-Connecting-IP': '192.0.2.1', 'CF-IPCountry': 'US', 'CF-Region': 'California', 'CF-City': 'San Jose', 'X-Forwarded-For': '192.0.2.2', 'X-Client-ASN': '64500', 'CF-Ray': 'abc-SJC' };
  for (const cf of [{}, undefined]) assert.equal((await dns(await post(undefined, query(), headers, cf))).records[0].ttl, 7, String(logs));
  assert.equal(calls.length, 0);
});

test('unknown or malformed platform attributes stay absent instead of matching real geography', async () => {
  const expression = 'has(input.client.country) == false && has(input.client.asn) == false && has(input.client.region) == false && has(input.client.city) == false && input.edge.colo == "LAX"';
  await setup(policy(expression));
  for (const country of [null, 'XX', 'T1', '', 'invalid']) {
    const result = await dns(await post(undefined, query(), {}, { colo: 'LAX', country, asn: 0, region: '', city: 'x'.repeat(129) }));
    assert.equal(result.records[0].ttl, 7, String(logs));
  }
  await setup(policy('has(input.client.country) && input.client.country != "US"'));
  const unknownCountry = await dns(await post(undefined, query(), {}, { colo: 'LAX', country: 'XX' }));
  assert.equal(unknownCountry.flags & 15, 0, String(logs));
  assert.equal(unknownCountry.records[0].ttl, 60);
});

test('Worker subrequests do not claim original end-user identity or location', async () => {
  await setup(policy('!has(input.client) && input.edge.colo == "SJC" || (has(input.client.ip) == false && has(input.client.asn) == false && has(input.client.country) == false && has(input.client.city) == false && input.edge.colo == "SJC")'));
  for (const headers of [
    { 'CF-Worker': 'example.test', 'CF-Connecting-IP': '192.0.2.1' },
    { 'CF-Connecting-IP': '2a06:98c0:3600:0:0:0:0:103' },
    { 'CF-Connecting-IP': '240.0.0.1', 'CF-Connecting-IPv6': '2a06:98c0:3600::103' },
  ]) {
    const result = await dns(await post(undefined, query(), headers, { colo: 'SJC', asn: 64500, country: 'US', city: 'San Jose' }));
    assert.equal(result.flags & 15, 0, `${JSON.stringify(headers)} ${String(logs)}`);
    assert.equal(result.records[0].ttl, 7, String(logs));
  }
});

test('invalid, missing, or synthetic addresses are absent and forwarding headers cannot override a real IPv4', async () => {
  const steps = [answer,
    { if: '!has(input.client.ip)', then: [setTtl] },
    { if: 'has(input.client.ip)', then: [
      { data: 'matchIp', input: { name: 'clients', address: { from: 'client.ip' } }, as: 'trustedClient' },
      { if: 'input.results.trustedClient == true', then: [setTtl] },
    ] },
  ];
  await setup(config(steps));
  for (const headers of [{ 'x-test-missing-client-ip': 'true' }, { 'CF-Connecting-IP': 'bad' }, { 'CF-Connecting-IP': '192.0.2.1, 198.51.100.1' }, { 'CF-Connecting-IP': '240.0.0.1' }, { 'CF-Connecting-IP': '240.0.0.1', 'CF-Connecting-IPv6': 'bad' }]) {
    assert.equal((await dns(await post(undefined, query(), headers, { colo: 'SJC' }))).records[0].ttl, 7, String(logs));
  }
  await setup(config([answer, { data: 'matchIp', input: { name: 'clients', address: { from: 'client.ip' } }, as: 'trustedClient' },
    { if: 'input.results.trustedClient == true', then: [setTtl] }]));
  assert.equal((await dns(await post(undefined, query(), { 'CF-Connecting-IP': '192.0.2.1', 'CF-Connecting-IPv6': '2001:db8::1', 'X-Forwarded-For': '198.51.100.1' }, { colo: 'SJC' }))).records[0].ttl, 7, String(logs));
});

test('same DNS query selects upstream per trusted country with DNS cache enabled', async () => {
  const dnsResources = { ...resources, dns: {
    upstreams: { us: { transport: 'https', url: 'https://metadata.test/us' }, gb: { transport: 'https', url: 'https://metadata.test/gb' } },
    cache: { read: true, write: true, maxTtl: 300 },
  } };
  const steps = [
    { if: 'input.client.country == "US" && input.query.name == "example.com" && input.query.type == 1', then: [{ library: 'dns', operation: 'query', input: { upstream: 'us' } }] },
    { if: 'input.client.country == "GB"', then: [{ library: 'dns', operation: 'query', input: { upstream: 'gb' } }] },
  ];
  await setup({ DNS_CONFIG: JSON.stringify({ version: 1, resources: dnsResources, steps }) }, async request => {
    const last = request.url.endsWith('/us') ? 1 : 2;
    return new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: [{ name: 'example.com', type: 1, ttl: 60, data: [192, 0, 2, last] }] }), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  for (const [country, last] of [['US', 1], ['GB', 2], ['US', 1]]) {
    const result = await dns(await post(undefined, query(), {}, { colo: 'LAX', country }));
    assert.equal(result.flags & 15, 0, `${country} ${String(logs)}`);
    assert.deepEqual(result.records[0].data, [192, 0, 2, last]);
  }
  assert.equal(calls.length, 2);
  assert.deepEqual(calls.map(call => call.url), ['https://metadata.test/us', 'https://metadata.test/gb']);
});

test('trusted metadata is request-local for GET and POST and omitted from default error events', async () => {
  await setup(policy('has(input.client.country) && input.client.country == "US"'));
  const get = await mf.dispatchFetch('https://doh.test/dns-query?dns=' + Buffer.from(query()).toString('base64url'), { cf: { colo: 'SJC', country: 'US' } });
  assert.equal((await dns(get)).records[0].ttl, 7, String(logs));
  assert.equal((await dns(await post(undefined, query(), {}, { colo: 'SJC', country: 'GB' }))).records[0].ttl, 60);
  assert.equal((await dns(await post(undefined, query(), {}, undefined))).records[0].ttl, 60);
  await setup({ DNS_CONFIG: JSON.stringify({ version: 1, resources, steps: [{ library: 'dns', operation: 'setTtl', input: { ttl: 7 } }] }) });
  assert.equal((await dns(await post(undefined, query(), { 'CF-Connecting-IP': '192.0.2.193' }, { colo: 'SJC', country: 'US', city: 'PrivateCity', region: 'PrivateRegion', asn: 64500 }))).flags & 15, 2);
  assert.ok(String(logs).includes('INVALID_STATE'), String(logs));
  for (const secret of ['192.0.2.193', 'PrivateCity', 'PrivateRegion', '64500']) assert.ok(!String(logs).includes(secret));
});
