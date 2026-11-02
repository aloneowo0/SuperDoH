import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileDataAction, configureDataResources, executeDataAction, createDataProjection, preflightDataAction } from '../../src/native/data/index.js';
import { compileList, exportSnapshot } from '../../lib/ip-list/index.js';
import { httpFreshness } from '../../lib/http-freshness.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const bundle = await build({ entryPoints: [path.join(root, 'test/native/data-worker.js')], bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022' });
const worker = new Miniflare({ modules: true, modulesRoot: root, scriptPath: path.join(root, 'test/native/data-worker.js'), script: bundle.outputFiles[0].text, compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], outboundService: () => { throw new Error('Native data Worker fixture must not access the network.'); } });
after(() => worker.dispose());

const limits = Object.freeze({ maxIpLists: 16, maxIpListEntries: 4096, maxIpListBytes: 262144, maxIpListStateBytes: 4194304, maxDomainLists: 16, maxDomainListEntries: 4096, maxDomainListBytes: 262144, maxDomainListStateBytes: 4194304, maxAddressSources: 16, maxAttributionAddresses: 16, maxAttributionBytes: 16384, domainListTimeoutMs: 1500, ipListTimeoutMs: 2000, attributionTimeoutMs: 1500, maxDataCacheStates: 64, maxDataCacheBytes: 4194304 });

function ports(overrides = {}) {
  const calls = { fetch: 0, get: 0, put: 0, networkBudget: 0 };
  let now = 1000;
  const cacheValues = new Map();
  const controller = new AbortController();
  const clock = { now: () => now, setTimeout, clearTimeout };
  const network = {
    async fetch(request, signal) {
      calls.fetch++;
      calls.networkBudget++;
      if (signal?.aborted) throw signal.reason;
      if (overrides.network?.fetch) return overrides.network.fetch(request, signal);
      throw new Error('Unexpected network request in pure data lookup.');
    },
    async queryTcp() { throw new Error('DNS TCP is not a data-source transport.'); },
  };
  const cache = {
    async get(key, maximumBytes, signal) {
      calls.get++;
      if (signal?.aborted) throw signal.reason;
      const value = overrides.cache?.get ? await overrides.cache.get(key, maximumBytes, signal) : cacheValues.get(key);
      if (!value) return undefined;
      if (value.byteLength > maximumBytes) throw new RangeError('cache byte limit exceeded');
      return value.slice();
    },
    async put(key, value, ttlSeconds, signal) {
      calls.put++;
      if (signal?.aborted) throw signal.reason;
      if (overrides.cache?.put) return overrides.cache.put(key, value, ttlSeconds, signal);
      cacheValues.set(key, value.slice());
    },
  };
  const budget = {
    signal: controller.signal,
    check() { if (controller.signal.aborted) throw controller.signal.reason; },
    async run(fn) { this.check(); return fn(); },
    spendNetwork() { calls.networkBudget++; },
    spendWork() {}, child() { return this; }, dispose() {},
  };
  return { calls, budget, ports: { clock, network, cache }, setNow(value) { now = value; }, cacheValues };
}

const emptyResources = () => configureDataResources({ domainLists: {}, ipLists: {}, addressSources: {} }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });

async function runWorker(input) {
  return worker.dispatchFetch('https://native-data.test/run', { method: 'POST', body: JSON.stringify(input) });
}

test('shared HTTP freshness caps Age, Cache-Control, Date, Expires, Vary, and cookies', () => {
  const now = Date.parse('2026-10-30T12:00:00.000Z');
  assert.deepEqual(httpFreshness(new Headers({ 'Cache-Control': 'max-age=120', Age: '0' }), now), { age: 0, maxTtl: 120 });
  assert.deepEqual(httpFreshness(new Headers({ 'Cache-Control': 'max-age=120', Age: '60' }), now), { age: 60, maxTtl: 60 });
  assert.deepEqual(httpFreshness(new Headers({ Date: new Date(now - 10000).toUTCString(), Expires: new Date(now + 20000).toUTCString() }), now), { age: 10, maxTtl: 20 });
  for (const headers of [
    { 'Cache-Control': 'no-store' }, { 'Cache-Control': 'private' }, { 'Cache-Control': 'no-cache' },
    { Vary: 'Accept' }, { 'Set-Cookie': 'session=private' }, { 'Cache-Control': 'max-age=30', Age: '60' },
    { Age: 'malformed' },
  ]) assert.equal(httpFreshness(new Headers(headers), now).maxTtl, 0, JSON.stringify(headers));
});

test('isolated Worker executes explicit list and address steps with only fixed network fixtures', async () => {
  const response = await runWorker({
    resources: {
      domainLists: { blocked: { kind: 'remote', url: 'https://lists.fixture.invalid/domains.json', format: 'json', cacheTtl: 60 } },
      ipLists: {},
      addressSources: { geo: { url: 'https://geo.fixture.invalid/address', ipParam: 'ip', fields: { ip: ['address'], asn: ['meta', 'asn'], country: ['meta', 'country'] }, cacheTtl: 0 } },
    },
    actions: [
      { operation: 'loadList', input: { type: 'domain', name: 'blocked' }, as: 'loaded' },
      { operation: 'matchDomain', input: { name: 'blocked', domain: 'sub.ads.example', subdomains: true }, as: 'blocked' },
      { operation: 'enrichAddress', input: { source: 'geo', address: '192.0.2.42' }, as: 'geo' },
    ],
    projection: { client: { ip: '192.0.2.11', asn: 64512 }, edge: { colo: 'TST' }, addresses: { '192.0.2.42': { ip: '192.0.2.42', asn: 64512, country: 'ZZ' } } },
  });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  assert.deepEqual(result.values, {
    loaded: { name: 'blocked', type: 'domain', entries: 2 },
    blocked: true,
    geo: { addresses: { '192.0.2.42': { ip: '192.0.2.42', asn: 64512, country: 'ZZ' } } },
  });
  assert.equal(result.networkRequests, 2);
  assert.deepEqual(result.data, { client: { ip: '192.0.2.11', asn: 64512 }, edge: { colo: 'TST' }, addresses: { '192.0.2.42': { ip: '192.0.2.42', asn: 64512, country: 'ZZ' } } });
});

test('compiled domain-list membership is read-only and supports exact or suffix matching', async () => {
  const resources = configureDataResources({
    domainLists: { blocked: { kind: 'inline', entries: ['ads.example', 'EXACT.test.'] } },
    ipLists: {}, addressSources: {},
  }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports();
  const exact = compileDataAction({ operation: 'matchDomain', input: { name: 'blocked', domain: 'EXACT.test' } }, resources, { limits });
  const suffix = compileDataAction({ operation: 'matchDomain', input: { name: 'blocked', domain: 'img.ads.example', subdomains: true } }, resources, { limits });
  const nearMiss = compileDataAction({ operation: 'matchDomain', input: { name: 'blocked', domain: 'notads.example', subdomains: true } }, resources, { limits });
  assert.deepEqual(await executeDataAction(exact, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: true });
  assert.deepEqual(await executeDataAction(suffix, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: true });
  assert.deepEqual(await executeDataAction(nearMiss, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: false });
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('dynamic domain and client-IP selectors read only the current trusted execution context', async () => {
  const resources = configureDataResources({
    domainLists: { names: { kind: 'inline', entries: ['current.example', 'original.example'] } },
    ipLists: { clients: { kind: 'inline', entries: ['192.0.2.7', '2001:db8::7'] } },
    addressSources: {},
  }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports();
  const execute = (operation, input, context = {}) => executeDataAction(
    compileDataAction({ operation, input }, resources, { limits }),
    { view: {}, context: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal, ...context },
  );
  assert.deepEqual(await execute('matchDomain', { name: 'names', domain: { from: 'query.name' } }, {
    view: { query: { questions: [{ name: 'CURRENT.EXAMPLE.' }] }, original: { questions: [{ name: 'original.example' }] } },
  }), { value: true });
  assert.deepEqual(await execute('matchDomain', { name: 'names', domain: { from: 'original.name' } }, {
    view: { query: { questions: [{ name: 'not-listed.example' }] }, original: { questions: [{ name: 'ORIGINAL.EXAMPLE.' }] } },
  }), { value: true });
  assert.deepEqual(await execute('matchIp', { name: 'clients', address: { from: 'client.ip' } }, {
    context: Object.freeze({ client: Object.freeze({ ip: '2001:0db8:0:0:0:0:0:7' }) }),
  }), { value: true });
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('dynamic selectors fail closed for missing values and malformed references', async () => {
  const resources = configureDataResources({ domainLists: { names: { kind: 'inline', entries: ['example.test'] } }, ipLists: { clients: { kind: 'inline', entries: ['192.0.2.8'] } }, addressSources: {} }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports();
  const context = { view: {}, context: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal };
  for (const [operation, input] of [
    ['matchDomain', { name: 'names', domain: { from: 'query.name' } }],
    ['matchDomain', { name: 'names', domain: { from: 'original.name' } }],
    ['matchIp', { name: 'clients', address: { from: 'client.ip' } }],
  ]) {
    const plan = compileDataAction({ operation, input }, resources, { limits });
    await assert.rejects(executeDataAction(plan, context), error => error.code === 'DATA_VALUE_UNAVAILABLE');
  }
  for (const [operation, input] of [
    ['matchDomain', { name: 'names', domain: { from: 'response.name' } }],
    ['matchDomain', { name: 'names', domain: { from: 'query.name', extra: true } }],
    ['matchIp', { name: 'clients', address: { from: 'query.name' } }],
    ['matchIp', { name: 'clients', address: { ref: 'results.loaded.value' } }],
  ]) assert.throws(() => compileDataAction({ operation, input }, resources, { limits }), /reference|domain|IP/i);
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('data preflight validates static fields while permitting Native result refs only at selector leaves', () => {
  const resources = configureDataResources({ domainLists: { names: { kind: 'inline', entries: ['example.test'] } }, ipLists: { clients: { kind: 'inline', entries: ['192.0.2.8'] } }, addressSources: {} }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  assert.equal(preflightDataAction('matchDomain', { name: 'names', domain: { ref: 'results.query.name' } }, resources, { limits }), undefined);
  assert.equal(preflightDataAction('matchIp', { name: 'clients', address: { ref: 'results.client.ip' } }, resources, { limits }), undefined);
  assert.equal(preflightDataAction('matchIp', { name: 'clients', addresses: { from: 'response.answers' } }, resources, { limits }), undefined);
  assert.throws(() => compileDataAction({ operation: 'matchIp', input: { name: 'clients', address: '192.0.2.8', addresses: { from: 'response.answers' } } }, resources, { limits }), /exactly one/i);
  assert.throws(() => compileDataAction({ operation: 'matchIp', input: { name: 'clients', addresses: { from: 'response.authority' } } }, resources, { limits }), /response-address/i);
  assert.throws(() => preflightDataAction('matchDomain', { name: 'unknown', domain: { ref: 'results.query.name' } }, resources, { limits }), /list/i);
  assert.throws(() => preflightDataAction('matchDomain', { name: 'names', domain: { ref: 'results.query.name' }, unknown: true }, resources, { limits }), /unsupported|invalid/i);
});

test('inline IP lists match IPv4 and IPv6 addresses against exact addresses and CIDRs', async () => {
  const resources = configureDataResources({ domainLists: {}, addressSources: {}, ipLists: {
    trusted: { kind: 'inline', entries: ['192.0.2.7', '198.51.100.0/24', '2001:db8:1::/48'] },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports();
  const match = address => compileDataAction({ operation: 'matchIp', input: { name: 'trusted', address } }, resources, { limits });
  for (const [address, expected] of [['192.0.2.7', true], ['198.51.100.9', true], ['198.51.101.1', false], ['2001:db8:1::9', true], ['2001:db8:2::9', false]]) {
    assert.deepEqual(await executeDataAction(match(address), { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: expected }, address);
  }
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('IP-list boundaries include IPv4/IPv6 zero and host prefixes while keeping mapped IPv4 distinct', async () => {
  const resources = configureDataResources({ domainLists: { roots: { kind: 'inline', entries: ['.'] } }, addressSources: {}, ipLists: {
    allV4: { kind: 'inline', entries: ['0.0.0.0/0'] },
    hostV4: { kind: 'inline', entries: ['192.0.2.1/32'] },
    allV6: { kind: 'inline', entries: ['::/0'] },
    hostV6: { kind: 'inline', entries: ['2001:db8::1/128'] },
    mapped: { kind: 'inline', entries: ['::ffff:192.0.2.1'] },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports();
  const match = async (name, address) => executeDataAction(
    compileDataAction({ operation: 'matchIp', input: { name, address } }, resources, { limits }),
    { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal },
  );
  for (const [name, address, expected] of [
    ['allV4', '255.255.255.255', true], ['allV4', '::1', false],
    ['hostV4', '192.0.2.1', true], ['hostV4', '192.0.2.2', false],
    ['allV6', '::', true], ['allV6', '2001:db8::ffff', true], ['allV6', '192.0.2.1', false],
    ['hostV6', '2001:0db8:0:0:0:0:0:1', true], ['hostV6', '2001:db8::2', false],
    ['mapped', '0:0:0:0:0:ffff:c000:201', true], ['hostV4', '::ffff:192.0.2.1', false],
  ]) assert.deepEqual(await match(name, address), { value: expected }, `${name} ${address}`);
  const root = await executeDataAction(compileDataAction({ operation: 'matchDomain', input: { name: 'roots', domain: '.' } }, resources, { limits }), { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  assert.deepEqual(root, { value: true });
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('response answer IP-list matching returns a bounded canonical scalar map without implicit I/O', async () => {
  const resources = configureDataResources({ domainLists: {}, addressSources: {}, ipLists: {
    selected: { kind: 'inline', entries: ['192.0.2.0/24', '2001:db8::/32'] },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports();
  const action = compileDataAction({ operation: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } } }, resources, { limits });
  const view = { response: { answers: [
    { rtype: 1, rdata: { A: { addr: '192.0.2.7' } } },
    { rtype: 1, rdata: { A: { addr: '192.0.3.8' } } },
    { rtype: 28, rdata: { Aaaa: { addr: '2001:0db8:0:0:0:0:0:7' } } },
    { rtype: 28, rdata: { Aaaa: { addr: '2001:db8::8' } } },
    { rtype: 5, rdata: { Cname: { cname: 'not-an-ip.example' } } },
  ], authority: [{ rtype: 1, rdata: { A: { addr: '192.0.2.9' } } }], additional: [{ rtype: 28, rdata: { Aaaa: { addr: '2001:db8::9' } } }] } };
  const result = await executeDataAction(action, { view, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  assert.deepEqual(JSON.parse(JSON.stringify(result)), { value: { matched: true, addresses: {
    '192.0.2.7': true,
    '192.0.3.8': false,
    '2001:db8::7': true,
    '2001:db8::8': true,
  } } });
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.value) && Object.isFrozen(result.value.addresses));
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('response answer IP-list matching returns false for empty answers and fails closed at its address bound', async () => {
  const resources = configureDataResources({ domainLists: {}, addressSources: {}, ipLists: {
    selected: { kind: 'inline', entries: ['192.0.2.0/24'] },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const action = compileDataAction({ operation: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } } }, resources, { limits });
  const fixture = ports();
  const execute = (plan, response) => executeDataAction(plan, { view: { response }, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  assert.deepEqual(JSON.parse(JSON.stringify(await execute(action, { rcode: 3, answers: [], authority: [], additional: [] }))), { value: { matched: false, addresses: {} } });
  const limited = configureDataResources({ domainLists: {}, addressSources: {}, ipLists: { selected: { kind: 'inline', entries: ['192.0.2.0/24'] } } }, {
    limits: { ...limits, maxAttributionAddresses: 1 }, embedded: { domainLists: {}, ipLists: {} }, bindings: {},
  });
  const constrained = compileDataAction({ operation: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } } }, limited, { limits: { ...limits, maxAttributionAddresses: 1 } });
  await assert.rejects(execute(constrained, { rcode: 0, answers: [
    { rtype: 1, rdata: { A: { addr: '192.0.2.1' } } },
    { rtype: 1, rdata: { A: { addr: '192.0.3.1' } } },
  ], authority: [], additional: [] }), error => error.code === 'RESOURCE_LIMIT');
  await assert.rejects(execute(action, null), error => error.code === 'NO_RESPONSE');
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('response answer IP-list matching of a remote list requires explicit loading first', async () => {
  const resources = configureDataResources({ domainLists: {}, addressSources: {}, ipLists: {
    selected: { kind: 'remote', url: 'https://lists.fixture.invalid/response-ip.txt', format: 'text', cacheTtl: 60 },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports({ network: { async fetch() { return new Response('192.0.2.0/24', { headers: { 'content-type': 'text/plain' } }); } } });
  const view = { response: { rcode: 0, answers: [{ rtype: 1, rdata: { A: { addr: '192.0.2.8' } } }], authority: [], additional: [] } };
  const match = compileDataAction({ operation: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } } }, resources, { limits });
  const context = { view, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal };
  await assert.rejects(executeDataAction(match, context), error => error.code === 'IP_LIST_UNAVAILABLE');
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 }, 'membership does not implicitly load a remote list');
  const load = compileDataAction({ operation: 'loadList', input: { type: 'ip', name: 'selected' } }, resources, { limits });
  await executeDataAction(load, context);
  assert.deepEqual(JSON.parse(JSON.stringify(await executeDataAction(match, context))), { value: { matched: true, addresses: { '192.0.2.8': true } } });
  assert.equal(fixture.calls.fetch, 1);
});


test('embedded snapshots are validated at configuration time and remain immutable', async () => {
  const index = compileList(new TextEncoder().encode('["203.0.113.0/24"]'), 'json', 32, 4096);
  const snapshot = exportSnapshot(index, 16);
  const resources = configureDataResources({ domainLists: { names: { kind: 'embedded', id: 'common' } }, ipLists: { ranges: { kind: 'embedded', id: 'stable' } }, addressSources: {} }, {
    limits, embedded: { domainLists: { common: ['example.test'] }, ipLists: { stable: { snapshot, sha256: 'a'.repeat(64), fetchedAt: '2026-10-30T00:00:00.000Z' } } }, bindings: {},
  });
  const fixture = ports();
  const result = await executeDataAction(compileDataAction({ operation: 'matchIp', input: { name: 'ranges', address: '203.0.113.6' } }, resources, { limits }), { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  assert.deepEqual(result, { value: true });
  assert.deepEqual(await executeDataAction(compileDataAction({ operation: 'matchDomain', input: { name: 'names', domain: 'sub.example.test', subdomains: true } }, resources, { limits }), { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: true });
  assert.throws(() => configureDataResources({ domainLists: {}, ipLists: { bad: { kind: 'embedded', id: 'stable' } }, addressSources: {} }, { limits, embedded: { domainLists: {}, ipLists: { stable: { snapshot: { ...snapshot, snapshot: undefined }, sha256: 'bad', fetchedAt: 'bad' } } }, bindings: {} }), /embedded IP list/i);
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});

test('remote lists load only through explicit loadList and then match without I/O', async () => {
  const config = { domainLists: { watched: { kind: 'remote', url: 'https://lists.fixture.invalid/watched.json', format: 'json', cacheTtl: 60 } }, ipLists: {}, addressSources: {} };
  const resources = configureDataResources(config, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports({ network: { async fetch(request) {
    assert.equal(new URL(request.url).hostname, 'lists.fixture.invalid');
    return new Response('["blocked.example"]', { headers: { 'content-type': 'application/json' } });
  } } });
  const match = compileDataAction({ operation: 'matchDomain', input: { name: 'watched', domain: 'blocked.example' } }, resources, { limits });
  await assert.rejects(executeDataAction(match, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), error => error.code === 'DOMAIN_LIST_UNAVAILABLE');
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 }, 'condition-like match never consults network or cache');
  const load = compileDataAction({ operation: 'loadList', input: { type: 'domain', name: 'watched' } }, resources, { limits });
  assert.deepEqual(await executeDataAction(load, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: { name: 'watched', type: 'domain', entries: 1 } });
  assert.deepEqual(await executeDataAction(match, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), { value: true });
  assert.deepEqual(fixture.calls, { fetch: 1, get: 1, put: 1, networkBudget: 1 }, 'only the explicit load consumes one network allowance');
});

test('remote cache identity isolates same-named lists by source and cache bounds evict old snapshots', async () => {
  const tinyLimits = { ...limits, maxDataCacheStates: 1 };
  const fixture = ports({ network: { async fetch(request) {
    const source = new URL(request.url).pathname;
    return new Response(source === '/a.json' ? '["a.example"]' : '["b.example"]', { headers: { 'content-type': 'application/json' } });
  } } });
  const makeResources = path => configureDataResources({ domainLists: { same: { kind: 'remote', url: `https://lists.fixture.invalid/${path}.json`, format: 'json', cacheTtl: 60 } }, ipLists: {}, addressSources: {} }, { limits: tinyLimits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const action = (resources, operation, input) => compileDataAction({ operation, input }, resources, { limits: tinyLimits });
  const execute = plan => executeDataAction(plan, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  const a = makeResources('a');
  const b = makeResources('b');
  await execute(action(a, 'loadList', { type: 'domain', name: 'same' }));
  assert.deepEqual(await execute(action(a, 'matchDomain', { name: 'same', domain: 'a.example' })), { value: true });
  await execute(action(b, 'loadList', { type: 'domain', name: 'same' }));
  assert.deepEqual(await execute(action(b, 'matchDomain', { name: 'same', domain: 'b.example' })), { value: true });
  await assert.rejects(execute(action(a, 'matchDomain', { name: 'same', domain: 'a.example' })), error => error.code === 'DOMAIN_LIST_UNAVAILABLE');
  assert.equal(fixture.calls.fetch, 2);
  assert.equal(fixture.calls.networkBudget, 2);
  assert.equal(fixture.cacheValues.size, 2, 'persistent cache entries are keyed by full source identity');
});

test('restoring a near-expiry persistent cache entry does not extend its original TTL', async () => {
  const tinyLimits = { ...limits, maxDataCacheStates: 1 };
  const fixture = ports({ network: { async fetch(request) {
    const path = new URL(request.url).pathname;
    return new Response(path === '/a.json' ? '["a.example"]' : '["b.example"]', { headers: { 'content-type': 'application/json' } });
  } } });
  const resources = path => configureDataResources({ domainLists: { shared: { kind: 'remote', url: `https://lists.fixture.invalid/${path}.json`, format: 'json', cacheTtl: 60 } }, ipLists: {}, addressSources: {} }, { limits: tinyLimits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const run = (prepared, operation, input) => {
    const plan = compileDataAction({ operation, input }, prepared, { limits: tinyLimits });
    return executeDataAction(plan, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  };
  const first = resources('a');
  const evictor = resources('b');
  await run(first, 'loadList', { type: 'domain', name: 'shared' });
  await run(evictor, 'loadList', { type: 'domain', name: 'shared' });
  fixture.setNow(60000);
  await run(first, 'loadList', { type: 'domain', name: 'shared' });
  assert.equal(fixture.calls.fetch, 2, 'the still-fresh platform cache value avoids a second origin request');
  assert.equal(fixture.calls.get, 3, 'the A snapshot is restored from platform cache after memory eviction');
  fixture.setNow(61001);
  await assert.rejects(run(first, 'matchDomain', { name: 'shared', domain: 'a.example' }), error => error.code === 'DOMAIN_LIST_UNAVAILABLE');
  assert.equal(fixture.calls.fetch, 2, 'expired in-memory snapshots do not trigger implicit refresh from a condition');
});

test('remote list fetch and parse failures are errors, not false membership results', async () => {
  for (const [createResponse, expectedCode] of [
    [() => new Response('upstream down', { status: 503 }), 'DATA_SOURCE_FAILED'],
    [() => new Response('{', { headers: { 'content-type': 'application/json' } }), 'DOMAIN_LIST_INVALID'],
  ]) {
    const resources = configureDataResources({ domainLists: { remote: { kind: 'remote', url: 'https://lists.fixture.invalid/fail.json', format: 'json', cacheTtl: 1 } }, ipLists: {}, addressSources: {} }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
    const fixture = ports({ network: { async fetch() { return createResponse(); } } });
    const load = compileDataAction({ operation: 'loadList', input: { type: 'domain', name: 'remote' } }, resources, { limits });
    await assert.rejects(executeDataAction(load, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), error => error.code === expectedCode);
    const match = compileDataAction({ operation: 'matchDomain', input: { name: 'remote', domain: 'example.test' } }, resources, { limits });
    await assert.rejects(executeDataAction(match, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), error => error.code === 'DOMAIN_LIST_UNAVAILABLE');
    assert.equal(fixture.calls.networkBudget, 1);
  }
});

test('explicit address enrichment uses the controlled network port and yields a frozen scalar projection', async () => {
  const resources = configureDataResources({ domainLists: {}, ipLists: {}, addressSources: {
    geo: { url: 'https://geo.fixture.invalid/lookup', ipParam: 'address', params: { token: 'fixture-only' }, fields: { ip: ['data', 'ip'], asn: ['data', 'asn'], country: ['data', 'country'] }, cacheTtl: 60 },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports({ network: { async fetch(request) {
    const address = new URL(request.url).searchParams.get('address');
    return Response.json({ data: { ip: address, asn: 64512, country: 'ZZ' } }, { headers: { 'content-type': 'application/json' } });
  } } });
  const action = compileDataAction({ operation: 'enrichAddress', input: { source: 'geo', address: '2001:0db8:0:0:0:0:0:1' } }, resources, { limits });
  const result = await executeDataAction(action, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  assert.deepEqual(JSON.parse(JSON.stringify(result)), { value: { addresses: { '2001:db8::1': { ip: '2001:db8::1', asn: 64512, country: 'ZZ' } } } });
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.value) && Object.isFrozen(result.value.addresses));
  assert.deepEqual(fixture.calls, { fetch: 1, get: 1, put: 1, networkBudget: 1 });
  const projection = createDataProjection({ client: { ip: '192.0.2.4' }, edge: { colo: 'TST' }, addresses: result.value.addresses });
  assert.deepEqual(JSON.parse(JSON.stringify(projection.addresses['2001:db8::1'])), { ip: '2001:db8::1', asn: 64512, country: 'ZZ' });
  assert.ok(Object.isFrozen(projection.addresses['2001:db8::1']));
});

test('address enrichment extracts response A/AAAA addresses only when explicitly invoked and errors on source failure', async () => {
  const resources = configureDataResources({ domainLists: {}, ipLists: {}, addressSources: {
    lookup: { url: 'https://geo.fixture.invalid/lookup', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] }, cacheTtl: 0 },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports({ network: { async fetch(request) {
    const address = new URL(request.url).searchParams.get('ip');
    return Response.json({ ip: address, asn: 64500 }, { headers: { 'content-type': 'application/json' } });
  } } });
  const action = compileDataAction({ operation: 'enrichAddress', input: { source: 'lookup' } }, resources, { limits });
  const view = { response: { answers: [
    { rdata: { A: { addr: '192.0.2.8' } } },
    { rdata: { Aaaa: { addr: '2001:db8::8' } } },
  ], authority: [], additional: [] } };
  const result = await executeDataAction(action, { view, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  assert.deepEqual(Object.keys(result.value.addresses).sort(), ['192.0.2.8', '2001:db8::8']);
  assert.deepEqual(fixture.calls, { fetch: 2, get: 0, put: 0, networkBudget: 2 });
  await assert.rejects(executeDataAction(action, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), error => error.code === 'NO_RESPONSE');
  const failed = ports({ network: { async fetch() { return new Response('unavailable', { status: 503 }); } } });
  const explicit = compileDataAction({ operation: 'enrichAddress', input: { source: 'lookup', address: '192.0.2.99' } }, resources, { limits });
  await assert.rejects(executeDataAction(explicit, { view: {}, platform: failed.ports, budget: failed.budget, signal: failed.budget.signal }), error => error.code === 'ADDRESS_SOURCE_FAILED');
});

test('invalid or mismatched address source payloads are errors', async () => {
  const resources = configureDataResources({ domainLists: {}, ipLists: {}, addressSources: {
    lookup: { url: 'https://geo.fixture.invalid/lookup', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] } },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports({ network: { async fetch() { return Response.json({ ip: '192.0.2.3', asn: 64512 }, { headers: { 'content-type': 'application/json' } }); } } });
  const action = compileDataAction({ operation: 'enrichAddress', input: { source: 'lookup', address: '192.0.2.4' } }, resources, { limits });
  await assert.rejects(executeDataAction(action, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }), error => error.code === 'ADDRESS_SOURCE_INVALID');
  assert.equal(fixture.calls.networkBudget, 1);
});

test('attribution cache read, corrupt-entry, and write failures are explicit CACHE_FAILED errors', async () => {
  const resources = configureDataResources({ domainLists: {}, ipLists: {}, addressSources: {
    lookup: { url: 'https://geo.fixture.invalid/cache-failure', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] }, cacheTtl: 60 },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const actionFor = address => compileDataAction({ operation: 'enrichAddress', input: { source: 'lookup', address } }, resources, { limits });
  const execute = (fixture, address) => executeDataAction(actionFor(address), { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal });
  const failedRead = ports({ cache: { async get() { throw new Error('private-cache-read-failure'); } }, network: { async fetch() { throw new Error('source must not run after cache failure'); } } });
  await assert.rejects(execute(failedRead, '192.0.2.61'), error => error.code === 'CACHE_FAILED');
  assert.equal(failedRead.calls.fetch, 0, 'a cache read failure is not converted into an implicit source retry');
  const corruptRead = ports({ cache: { async get() { return new Uint8Array([0xff, 0x00]); } }, network: { async fetch() { throw new Error('source must not run after corrupt cache entry'); } } });
  await assert.rejects(execute(corruptRead, '192.0.2.62'), error => error.code === 'CACHE_FAILED');
  assert.equal(corruptRead.calls.fetch, 0);
  const failedWrite = ports({ network: { async fetch(request) {
    const address = new URL(request.url).searchParams.get('ip');
    return Response.json({ ip: address, asn: 64512 }, { headers: { 'content-type': 'application/json' } });
  } }, cache: { async put() { throw new Error('private-cache-write-failure'); } } });
  await assert.rejects(execute(failedWrite, '192.0.2.63'), error => error.code === 'CACHE_FAILED');
  assert.equal(failedWrite.calls.fetch, 1);
  assert.equal(failedWrite.calls.put, 1);
});

test('oversized response headers do not await a non-settling body cancellation', async () => {
  const never = new Promise(() => {});
  const body = new ReadableStream({ pull() {}, cancel() { return never; } });
  const response = new Response(body, { headers: { 'content-length': '100', 'content-type': 'text/plain' } });
  const tightLimits = { ...limits, maxDomainListBytes: 4 };
  const resources = configureDataResources({ domainLists: { remote: { kind: 'remote', url: 'https://lists.fixture.invalid/large.txt', format: 'text', cacheTtl: 60 } }, ipLists: {}, addressSources: {} }, { limits: tightLimits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const fixture = ports({ network: { async fetch() { return response; } } });
  const action = compileDataAction({ operation: 'loadList', input: { type: 'domain', name: 'remote' } }, resources, { limits: tightLimits });
  const guarded = Promise.race([
    executeDataAction(action, { view: {}, platform: fixture.ports, budget: fixture.budget, signal: fixture.budget.signal }),
    new Promise((_, reject) => setTimeout(() => reject(new Error('cancellation cleanup did not settle')), 100)),
  ]);
  await assert.rejects(guarded, error => error.code === 'RESOURCE_LIMIT');
  assert.equal(fixture.calls.networkBudget, 1);
});

test('body reads stop at the shared deadline when stream cancellation never settles', async () => {
  const controller = new AbortController();
  const timeout = Object.assign(new Error('execution deadline'), { code: 'EXECUTION_TIMEOUT' });
  const never = new Promise(() => {});
  const body = new ReadableStream({ pull() { return never; }, cancel() { return never; } });
  const response = new Response(body, { headers: { 'content-type': 'application/json' } });
  const resources = configureDataResources({ domainLists: {}, ipLists: {}, addressSources: {
    slow: { url: 'https://geo.fixture.invalid/slow', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] } },
  } }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} });
  const budget = {
    signal: controller.signal,
    check() { if (controller.signal.aborted) throw controller.signal.reason; },
    async run(callback) {
      this.check();
      let remove;
      const aborted = new Promise((_, reject) => {
        const onAbort = () => reject(controller.signal.reason);
        controller.signal.addEventListener('abort', onAbort, { once: true });
        remove = () => controller.signal.removeEventListener('abort', onAbort);
      });
      try { return await Promise.race([Promise.resolve().then(callback), aborted]); }
      finally { remove?.(); }
    },
    child() { setTimeout(() => controller.abort(timeout), 10); return this; },
    spendWork() {}, spendNetwork() {}, dispose() {},
  };
  const fixture = ports({ network: { async fetch() { return response; } } });
  const action = compileDataAction({ operation: 'enrichAddress', input: { source: 'slow', address: '192.0.2.5' } }, resources, { limits });
  const guarded = Promise.race([
    executeDataAction(action, { view: {}, platform: fixture.ports, budget, signal: budget.signal }),
    new Promise((_, reject) => setTimeout(() => reject(new Error('deadline handling did not settle')), 250)),
  ]);
  await assert.rejects(guarded, error => error.code === 'EXECUTION_TIMEOUT');
  assert.equal(fixture.calls.networkBudget, 1);
});

test('missing or invalid list references fail instead of becoming a membership miss', async () => {
  const resources = emptyResources();
  const fixture = ports();
  assert.throws(() => compileDataAction({ operation: 'matchDomain', input: { name: 'absent', domain: 'example.test' } }, resources, { limits }), /list/i);
  assert.throws(() => configureDataResources({ domainLists: { broken: { kind: 'inline', entries: ['not valid!'] } }, ipLists: {}, addressSources: {} }, { limits, embedded: { domainLists: {}, ipLists: {} }, bindings: {} }), /domain/i);
  const projection = createDataProjection({ client: { ip: '192.0.2.2', asn: 64512 }, edge: { colo: 'TST' }, addresses: {} }, resources);
  assert.deepEqual(JSON.parse(JSON.stringify(projection)), { client: { ip: '192.0.2.2', asn: 64512 }, edge: { colo: 'TST' }, addresses: {} });
  assert.ok(Object.isFrozen(projection) && Object.isFrozen(projection.client) && Object.isFrozen(projection.edge) && Object.isFrozen(projection.addresses));
  assert.equal(Object.hasOwn(projection, 'lists'), false, 'the read-only projection does not expose list indexes or definitions');
  assert.deepEqual(fixture.calls, { fetch: 0, get: 0, put: 0, networkBudget: 0 });
});
