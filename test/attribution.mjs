import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare, Log, LogLevel } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode, responseWire, nameWire } from './helpers/dns-wire.mjs';
import { embeddedIpListsTestPlugin } from './helpers/embedded-ip-lists-plugin.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const bundleWorker = entry => build({
  entryPoints: [path.join(root, entry)], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/doh-bundle.js'),
  plugins: [embeddedIpListsTestPlugin(), { name: 'wasm-external', setup(build) {
    build.onResolve({ filter: /.wasm$/ }, args => ({ path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
  } }],
});
const bundle = await bundleWorker('src/worker.js');
const trustedBundle = await bundleWorker('test/doh-options-worker.js');
const logs = [];
class TestLog extends Log { constructor() { super(LogLevel.ERROR); } log(message) { logs.push(message); } }
const calls = [];
let upstream = async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
const options = (bindings, trusted = false) => ({
  modules: true, modulesRoot: root, scriptPath: `${root}/test/doh-bundle.js`, script: (trusted ? trustedBundle : bundle).outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], bindings, log: new TestLog(),
  handleRuntimeStdio(stdout, stderr) { for (const stream of [stdout, stderr]) stream.setEncoding('utf8').on('data', text => logs.push(text)); },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: async request => { calls.push({ url: request.url, method: request.method, headers: Object.fromEntries(request.headers) }); return upstream(request); },
});
const mf = new Miniflare(options({}));
after(() => mf.dispose());
const A = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.9' } } };
const A2 = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.2' } } };
const AAAA = { name: 'example.com', type: 'AAAA', ttl: 60, rdata: { Aaaa: { addr: '2001:db8::1' } } };
const source = (url = 'https://geo.test/lookup', fields = { ip: ['ip'], asn: ['asn'], country: ['country'], region: ['region'], city: ['city'] }, extra = {}) => ({ url, ipParam: 'ip', fields, ...extra });
const resources = addressSources => ({ native: { domainLists: {}, ipLists: {}, addressSources } });
const config = (addressSources, steps, extra = {}) => ({ ...extra, DNS_CONFIG: JSON.stringify({ version: 1, resources: resources(addressSources), steps }) });
const answer = (records, rcode) => ({ library: 'dns', operation: 'answer', input: { records, ...(rcode === undefined ? {} : { rcode }) } });
const enrich = (sourceName = 'geo', as = 'geo', onError) => ({ data: 'enrichAddress', input: { source: sourceName }, as, ...(onError ? { onError } : {}) });
const setTtl = (ttl, where = 'input.item.type == 1') => ({ library: 'dns', operation: 'setTtl', input: { ttl, where } });
const addr = (as, ip) => `input.results.${as}.addresses["${ip}"]`;
const geoHandler = (values = {}) => async request => {
  const url = new URL(request.url);
  if (url.hostname !== 'geo.test') return new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
  const ip = url.searchParams.get('ip');
  return Response.json({ ip, asn: 64512, country: 'DE', ...values });
};
async function setup(bindings = {}, handler, trusted = false) {
  calls.length = 0; logs.length = 0;
  upstream = handler ?? geoHandler();
  await mf.setOptions(options(bindings, trusted));
}
const post = (url = 'https://doh.test/dns-query', wire = query(), headers = {}) => mf.dispatchFetch(url, { method: 'POST', headers: { 'Content-Type': 'application/dns-message', ...headers }, body: wire });
async function dns(response) {
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  return decode(new Uint8Array(await response.arrayBuffer()));
}

const matchEnriched = (as = 'geo', ip = '192.0.2.9', condition = 'asn == 64512 && country == "DE"') => {
  const reference = addr(as, ip);
  return `(${condition.replaceAll('asn', `${reference}.asn`).replaceAll('country', `${reference}.country`)})`;
};

test('explicit address enrichment drives a later CEL branch through the public DoH entry', async () => {
  const steps = [answer([A]), enrich(), { if: matchEnriched(), then: [setTtl(7)] }];
  await setup(config({ geo: source() }, steps), geoHandler());
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, String(logs));
  assert.equal(result.records[0].ttl, 7);
  assert.deepEqual(calls.map(call => new URL(call.url).hostname), ['geo.test']);
  assert.equal(new URL(calls[0].url).searchParams.get('ip'), '192.0.2.9');
});

test('enrichment is explicit; false branches and HTTP authorization do not perform source I/O', async () => {
  for (const steps of [[answer([A]), { if: 'false', then: [enrich()] }], [answer([A]), { if: 'true', then: [enrich()] }]]) {
    await setup(config({ geo: source() }, steps), geoHandler());
    const result = await dns(await post());
    assert.equal(result.flags & 15, 0, String(logs));
    assert.equal(calls.length, steps[1].if === 'false' ? 0 : 1);
  }
  await setup(config({ geo: source() }, [answer([A]), enrich()]), geoHandler());
  assert.equal((await post('https://doh.test/private/dns-query')).status, 404);
  assert.equal(calls.length, 0);
});

test('IPv4 and IPv6 addresses are canonicalized and deduplicated while joint selectors remain address-local', async () => {
  const steps = [answer([A, AAAA]),
    { library: 'dns', operation: 'addRecords', input: { section: 'additional', records: [AAAA] } },
    enrich(),
    { if: matchEnriched('geo', '192.0.2.9'), then: [setTtl(1)] },
    { if: matchEnriched('geo', '2001:db8::1', 'asn == 64513 && country == "US"'), then: [setTtl(8, 'input.item.type == 28')] },
  ];
  await setup(config({ geo: source() }, steps), async request => {
    const ip = new URL(request.url).searchParams.get('ip');
    return Response.json({ ip: ip.toUpperCase(), asn: ip.includes(':') ? 64513 : 64512, country: ip.includes(':') ? 'US' : 'DE' });
  });
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, String(logs));
  assert.deepEqual(result.records.map(record => record.ttl), [1, 8, 8]);
  assert.equal(calls.length, 2, 'the same canonical AAAA address in another section is queried once');
});

test('optional partial failure preserves the prior successful result and does not commit failed attributes', async () => {
  const sources = { prior: source('https://geo.test/prior'), geo: source() };
  const steps = [answer([A, A2]), enrich('prior', 'prior'), enrich('geo', 'attempt', 'continue'),
    { if: 'input.lastAction.success == false', then: [setTtl(15)] },
    { if: `${addr('prior', '192.0.2.9')}.country == "US"`, then: [setTtl(9)] },
  ];
  await setup(config(sources, steps, { DNS_LIMITS: { maxNetworkRequests: 4 } }), async request => {
    const url = new URL(request.url), ip = url.searchParams.get('ip');
    if (url.pathname === '/prior') return Response.json({ ip, asn: 64513, country: 'US' });
    if (ip === '192.0.2.2') throw new Error('private-origin-secret');
    return Response.json({ ip, asn: 64512, country: 'DE' });
  });
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, String(logs));
  assert.deepEqual(result.records.map(record => record.ttl), [9, 9]);
  assert.equal(calls.length, 4);
  assert.ok(!String(logs).includes('private-origin-secret'));
});

test('address data cache uses configured TTL capped by origin Age and cache freshness', async () => {
  for (const [cacheTtl, headers, expected] of [[30, { Age: '0', 'Cache-Control': 'max-age=120' }, 1], [30, { Age: '60', 'Cache-Control': 'max-age=120' }, 2], [0, { Age: '0', 'Cache-Control': 'max-age=120' }, 2]]) {
    let lookups = 0;
    await setup(config({ geo: source(`https://geo.test/cache-${cacheTtl}-${headers.Age}`, undefined, { cacheTtl }) }, [answer([A]), enrich()]), async request => {
      lookups++;
      const ip = new URL(request.url).searchParams.get('ip');
      return Response.json({ ip, asn: 64512, country: 'DE' }, { headers });
    });
    assert.equal((await dns(await post())).flags & 15, 0, String(logs));
    assert.equal((await dns(await post())).flags & 15, 0, String(logs));
    assert.equal(lookups, expected, 'origin Age reduces the explicit freshness lifetime; it cannot renew it');
  }
});

test('no-store/private/no-cache/Vary/cookies/failure/disabled/expired attribution responses are not reused', async () => {
  for (const mode of ['no-store', 'private', 'no-cache', 'vary', 'cookie', 'failure', 'disabled', 'expiry']) {
    let lookups = 0;
    await setup(config({ geo: source(`https://geo.test/cache-boundary-${mode}`, undefined, { cacheTtl: mode === 'disabled' ? 0 : mode === 'expiry' ? 1 : 60 }) }, [answer([A]), enrich('geo', 'geo', 'continue')]), async request => {
      lookups++;
      if (mode === 'failure' && lookups === 1) return new Response('', { status: 503 });
      const headers = mode === 'vary' ? { Vary: 'Accept' } : mode === 'cookie' ? { 'Set-Cookie': 'private-cookie=1' } : ['no-store', 'private', 'no-cache'].includes(mode) ? { 'Cache-Control': mode } : {};
      const ip = new URL(request.url).searchParams.get('ip');
      return Response.json({ ip, asn: 64512, country: 'DE' }, { headers });
    });
    assert.equal((await dns(await post())).flags & 15, 0, `${mode} ${String(logs)}`);
    if (mode === 'expiry') await new Promise(resolve => setTimeout(resolve, 1150));
    assert.equal((await dns(await post())).flags & 15, 0, `${mode} ${String(logs)}`);
    assert.equal(lookups, 2, mode);
  }
});

test('source failures and malformed payloads are errors, not missing attributes, and redact URLs and secrets', async () => {
  const faults = [
    [async () => new Response('', { status: 503 }), 'ADDRESS_SOURCE_FAILED'],
    [async () => new Response('', { status: 302, headers: { Location: 'https://private.test/secret' } }), 'ADDRESS_SOURCE_FAILED'],
    [async () => { throw new Error('private-failure-secret'); }, 'ADDRESS_SOURCE_FAILED'],
    [async () => new Response('{bad-json', { headers: { 'Content-Type': 'application/json' } }), 'ADDRESS_SOURCE_INVALID'],
    [async () => new Response('{"ip":"192.0.2.9"}', { headers: { 'Content-Type': 'text/plain' } }), 'ADDRESS_SOURCE_INVALID'],
    [async request => Response.json({ ip: new URL(request.url).searchParams.get('ip'), asn: '64512' }), 'ADDRESS_SOURCE_INVALID'],
    [async request => Response.json({ ip: new URL(request.url).searchParams.get('ip'), country: null }), 'ADDRESS_SOURCE_INVALID'],
    [async request => Response.json({ ip: new URL(request.url).searchParams.get('ip'), country: 'DE\u0000' }), 'ADDRESS_SOURCE_INVALID'],
  ];
  for (const [handler, code] of faults) {
    await setup(config({ geo: source('https://geo.test/private-secret?token=private-param') }, [answer([A]), enrich()]), handler);
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, String(logs));
    assert.ok(String(logs).includes(code), String(logs));
    assert.ok(!/private-secret|private-param|private-failure|geo\\.test/.test(String(logs)));
  }
});

test('nested response-field mappings and absent optional fields are exposed only in the named result', async () => {
  const fields = { ip: ['query', 'address'], asn: ['network', 'asn'], country: ['location', 'country'], city: ['location', 'city'] };
  const sourceDef = source('https://geo.test/nested', fields, { params: { format: 'json' }, cacheTtl: 60 });
  const steps = [answer([A]), enrich('geo', 'first'), enrich('geo', 'second'),
    { if: `${addr('second', '192.0.2.9')}.asn == 64512 && has(${addr('second', '192.0.2.9')}.city) == false`, then: [setTtl(13)] },
  ];
  await setup(config({ geo: sourceDef }, steps), async request => {
    const url = new URL(request.url);
    assert.equal(url.searchParams.get('format'), 'json');
    return Response.json({ query: { address: url.searchParams.get('ip') }, network: { asn: 64512 } });
  });
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, String(logs));
  assert.equal(result.records[0].ttl, 13);
  assert.equal(calls.length, 1, 'same source/address mapping is cached for the second explicit result');
});

test('invalid resources and unreachable references fail preflight before network work', async () => {
  const base = source();
  const invalid = [
    { ...base, url: 'http://geo.test/lookup' }, { ...base, url: 'https://user:pass@geo.test/lookup' },
    { ...base, url: 'https://geo.test/lookup#fragment' }, { ...base, fields: { asn: ['asn'] } },
    { ...base, fields: { ip: ['ip'] } }, { ...base, fields: { ip: ['ip'], asn: 'asn' } },
    { ...base, fields: { ip: ['ip'], asn: [] } }, { ...base, fields: { ip: ['ip'], unexpected: ['field'], asn: ['asn'] } },
    { ...base, params: { ip: 'fixed' } }, { ...base, url: 'https://geo.test/?ip=fixed' },
    { ...base, cacheTtl: 86401 }, { ...base, params: { token: 5 } }, { ...base, unexpected: true },
  ];
  for (const definition of invalid) {
    await setup(config({ geo: definition }, [answer([A]), { end: 'return' }]));
    assert.equal((await dns(await post())).flags & 15, 2, JSON.stringify(definition));
    assert.equal(calls.length, 0);
  }
  await setup(config({ geo: base }, [answer([A]), { end: 'return' }, enrich('missing')]));
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
});

test('DNS and enrichment share the request network budget including failures', async () => {
  for (const maxNetworkRequests of [1, 2]) {
    const resourcesWithDns = { ...resources({ geo: source() }), dns: { upstreams: { resolver: { transport: 'https', url: 'https://dns.test/query' } }, cache: { read: false, write: false, maxTtl: 0 } } };
    const steps = [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }, enrich('geo', 'first', 'continue'), enrich('geo', 'second', 'continue')];
    await setup({ DNS_LIMITS: { maxNetworkRequests }, DNS_CONFIG: JSON.stringify({ version: 1, resources: resourcesWithDns, steps }) }, async request => {
      if (new URL(request.url).hostname === 'dns.test') return new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: [{ name: 'example.com', type: 1, ttl: 60, data: [192, 0, 2, 9] }] }), { headers: { 'Content-Type': 'application/dns-message' } });
      return Response.json({ ip: new URL(request.url).searchParams.get('ip'), asn: 64512 });
    });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, String(logs));
    assert.equal(calls.length, maxNetworkRequests);
  }
});

test('address-source, response-address, and attribution-body limits stop bounded work', async () => {
  const cases = [
    [{ maxAttributionAddresses: 1 }, [A, A2], 0, () => { throw new Error('address limit must preflight before fetch'); }],
    [{ maxAttributionBytes: 32 }, [A], 1, async request => Response.json({ ip: new URL(request.url).searchParams.get('ip'), asn: 64512, extra: 'x'.repeat(256) })],
  ];
  for (const [limits, records, expectedCalls, handler] of cases) {
    await setup(config({ geo: source() }, [answer(records), enrich()], { DNS_LIMITS: limits }), handler);
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, String(logs));
    assert.ok(String(logs).includes('RESOURCE_LIMIT'), String(logs));
    assert.equal(calls.length, expectedCalls);
  }
  const twoSources = { geo: source(), backup: source('https://geo.test/backup') };
  await setup(config(twoSources, [answer([A]), { end: 'return' }], { DNS_LIMITS: { maxAddressSources: 1 } }));
  assert.equal((await dns(await post())).flags & 15, 2, String(logs));
  assert.ok(String(logs).includes('RESOURCE_LIMIT'), String(logs));
  assert.equal(calls.length, 0);
});

test('empty answers do not trigger source lookups and enrichment without a response fails explicitly', async () => {
  await setup(config({ geo: source() }, [answer([], 3), enrich()]));
  assert.equal((await dns(await post())).flags & 15, 3);
  assert.equal(calls.length, 0);
  await setup(config({ geo: source() }, [enrich()]));
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
  assert.ok(String(logs).includes('NO_RESPONSE'));
});

test('per-source timeout is optionally recoverable but total execution deadline cannot be reset', async () => {
  for (const mode of ['source', 'total']) {
    const limits = mode === 'total' ? { attributionTimeoutMs: 1000, maxExecutionTimeMs: 50 } : { attributionTimeoutMs: 50, maxExecutionTimeMs: 1500 };
    await setup(config({ geo: source() }, [answer([A]), enrich('geo', 'geo', 'continue'), { if: 'input.lastAction.success == false', then: [setTtl(12)] }], { DNS_LIMITS: limits }), async () => {
      await new Promise(resolve => setTimeout(resolve, 180));
      throw new Error('private-late-origin-failure');
    });
    const result = await dns(await post());
    assert.equal(result.flags & 15, mode === 'total' ? 2 : 0, String(logs));
    if (mode === 'source') assert.equal(result.records[0].ttl, 12);
    assert.equal(calls.length, 1);
    assert.ok(!String(logs).includes('private-late-origin-failure'));
  }
});

test('explicit enrichment does not mutate signed DNS records on normal or terminal paths', async () => {
  const signature = [0, 1, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...nameWire('example.com'), 1];
  const signed = [
    { name: 'example.com', type: 'A', ttl: 60, data: [192, 0, 2, 9] },
    { name: 'example.com', type: 46, ttl: 60, data: signature },
  ];
  const dnsResources = {
    ...resources({ geo: source() }),
    dns: { upstreams: { resolver: { transport: 'https', url: 'https://dns.test/query' } }, cache: { read: false, write: false, maxTtl: 0 } },
  };
  for (const end of [[], [{ end: 'return' }]]) {
    const steps = [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }, enrich(), ...end];
    await setup({ DNS_CONFIG: JSON.stringify({ version: 1, resources: dnsResources, steps }) }, async request => {
      if (new URL(request.url).hostname === 'dns.test') {
        return new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: signed }), { headers: { 'Content-Type': 'application/dns-message' } });
      }
      return geoHandler()(request);
    });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 0, String(logs));
    assert.ok(result.flags & 0x20, 'the upstream authenticated-data flag remains set');
    assert.deepEqual(result.records.map(record => record.type), [0, 46]);
    assert.deepEqual(result.records[1].data, signature);
  }
});

test('cache identity includes source mappings so different projections cannot collide', async () => {
  const geo = source('https://geo.test/identity', { ip: ['ip'], country: ['country'] }, { cacheTtl: 60 });
  const other = source('https://geo.test/identity', { ip: ['ip'], country: ['otherCountry'] }, { cacheTtl: 60 });
  let lookups = 0;
  await setup(config({ geo, other }, [answer([A]), enrich('geo', 'first'), enrich('other', 'second')]), async request => {
    lookups++;
    const ip = new URL(request.url).searchParams.get('ip');
    return Response.json({ ip, country: 'DE', otherCountry: 'US' });
  });
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, String(logs));
  assert.equal(lookups, 2, 'different mapping definitions have different cache identities');
});

test('trusted cancellation aborts enrichment and cannot continue to a second lookup', async () => {
  await setup(config({ geo: source() }, [answer([A]), enrich('geo', 'first', 'continue'), enrich('geo', 'second', 'continue')], { DNS_LIMITS: { attributionTimeoutMs: 5000, maxExecutionTimeMs: 6000 } }), async () => {
    await new Promise(resolve => setTimeout(resolve, 1200));
    throw new Error('private-late-attribution-error');
  }, true);
  const result = await dns(await post(undefined, query(), { 'x-test-cancel': 'true' }));
  assert.equal(result.flags & 15, 2, String(logs));
  assert.equal(calls.length, 1);
  assert.ok(!/private-cancel-reason|private-late-attribution-error/.test(String(logs)));
});
