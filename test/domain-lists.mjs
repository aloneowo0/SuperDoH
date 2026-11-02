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
    build.onResolve({ filter: /.wasm$/ }, args => ({
      path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true,
    }));
  } }],
});
const bundle = await bundleWorker('src/worker.js');
const trustedBundle = await bundleWorker('test/domain-list-clock-worker.js');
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
const fixed = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } };
function nativeConfig(resources, steps, extra = {}) { return { ...extra, DNS_CONFIG: JSON.stringify({ version: 1, resources, steps }) }; }
const answer = records => ({ library: 'dns', operation: 'answer', input: { records } });
const resourcesWithDomainList = domainList => ({ native: { domainLists: { selected: domainList } } });
const match = (domain, subdomains = false, name = 'selected') => ({ data: 'matchDomain', input: { name, domain, subdomains }, as: 'matched' });
const branchAnswer = ttl => ({ if: 'input.results.matched == true', then: [answer([{ ...fixed, ttl }])] });
const remoteSteps = (domain, { subdomains = false, ttl = 7 } = {}) => [
  answer([fixed]),
  { data: 'loadList', input: { type: 'domain', name: 'selected' }, as: 'loaded' },
  match(domain, subdomains),
  branchAnswer(ttl),
];
async function setup(bindings = {}, handler, trusted = false) {
  calls.length = 0; logs.length = 0;
  upstream = handler ?? (async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } }));
  await mf.setOptions(options(bindings, trusted));
}
const post = (url = 'https://doh.test/dns-query', wire = query(), headers = {}) => mf.dispatchFetch(url, { method: 'POST', headers: { 'Content-Type': 'application/dns-message', ...headers }, body: wire });
async function dns(response) {
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  return decode(new Uint8Array(await response.arrayBuffer()));
}
const text = value => new Response(value, { headers: { 'Content-Type': 'text/plain' } });
const json = value => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });

test('inline domain lists drive the public DoH pipeline without source access', async () => {
  const config = nativeConfig(resourcesWithDomainList({ kind: 'inline', entries: ['EXAMPLE.COM.'] }), [answer([fixed]), match({ from: 'query.name' }), branchAnswer(7)]);
  await setup(config);
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0, String(logs));
  assert.equal(result.records[0].ttl, 7);
  assert.equal(calls.length, 0);
});

test('remote text and JSON lists refresh only on explicit load and fail closed after expiration', async () => {
  for (const format of ['text', 'json']) {
    let content = ['example.com'];
    let fault = false;
    const definition = { kind: 'remote', url: `https://list.test/${format}-explicit`, format, cacheTtl: 1 };
    const config = nativeConfig(resourcesWithDomainList(definition), remoteSteps({ from: 'query.name' }));
    await setup(config, () => {
      if (fault) return new Response(format === 'json' ? '["example.com",' : 'example.com\n0.0.0.0 blocked.example', { headers: { 'Content-Type': format === 'json' ? 'application/json' : 'text/plain' } });
      return format === 'json' ? json(content) : text(content.join('\r\n') + '\r\n');
    }, true);
    const at = (time, name = 'example.com') => post(undefined, query(name), { 'x-test-time': String(time) }).then(dns);
    assert.equal((await at(10000)).records[0].ttl, 7, String(logs));
    content = ['replacement.example'];
    assert.equal((await at(10999)).records[0].ttl, 7, 'fresh isolate snapshot remains usable');
    assert.equal(calls.length, 1, 'match/load within the TTL do not redundantly fetch');
    assert.equal((await at(11000)).records[0].ttl, 60, 'the next explicit load sees the replacement');
    assert.equal((await at(11001, 'replacement.example')).records[0].ttl, 7);
    assert.equal(calls.length, 2);
    fault = true;
    assert.equal((await at(12000, 'replacement.example')).flags & 15, 2, String(logs));
    assert.equal((await at(12001, 'replacement.example')).flags & 15, 2, 'failed explicit loads never fall back to the prior list');
    assert.equal(calls.length, 4);
    assert.ok(logs.join('').includes('DATA_SOURCE_INVALID') || logs.join('').includes('DOMAIN_LIST_INVALID'), String(logs));
    assert.ok(!logs.join('').includes(`list.test/${format}-explicit`));
    fault = false; content = ['example.com'];
    assert.equal((await at(12002)).records[0].ttl, 7, 'a healthy explicit load recovers without stale state');
    assert.equal(calls.length, 5);
  }
});

test('exact and suffix matching use explicit current and original query selectors', async () => {
  const inline = resourcesWithDomainList({ kind: 'inline', entries: ['example.com'] });
  for (const [name, subdomains, matched] of [
    ['example.com', false, true], ['a.example.com', false, false],
    ['a.example.com', true, true], ['notexample.com', true, false],
  ]) {
    await setup(nativeConfig(inline, [answer([fixed]), match({ from: 'query.name' }, subdomains), branchAnswer(5)]));
    assert.equal((await dns(await post(undefined, query(name)))).records[0].ttl, matched ? 5 : 60, name);
  }
  await setup(nativeConfig(inline, [
    answer([fixed]),
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'changed.example' } },
    match({ from: 'query.name' }),
    { data: 'matchDomain', input: { name: 'selected', domain: { from: 'original.name' } }, as: 'originalMatch' },
    { if: 'input.results.originalMatch == true', then: [answer([{ ...fixed, ttl: 9 }])] },
  ]));
  assert.equal((await dns(await post())).records[0].ttl, 9);
  assert.equal(calls.length, 0);
});

test('first-load and transport/data faults are errors, not empty-list nonmatches, and never expose source URLs', async () => {
  const faults = [
    [() => new Response('', { status: 503 }), 'DATA_SOURCE_FAILED', 'json'],
    [() => new Response('', { status: 302, headers: { Location: 'https://other.test/private' } }), 'DATA_SOURCE_FAILED', 'json'],
    [() => { throw new Error('private-source-error'); }, 'DATA_SOURCE_FAILED', 'json'],
    [() => json(['example.com', false]), 'DOMAIN_LIST_INVALID', 'json'],
    [() => json(['example.com', 'bad domain']), 'DOMAIN_LIST_INVALID', 'json'],
    [() => new Response(new Uint8Array([0xff, 0xff]), { headers: { 'Content-Type': 'text/plain' } }), 'DOMAIN_LIST_INVALID', 'text'],
  ];
  for (const [handler, code, format] of faults) {
    const config = nativeConfig(resourcesWithDomainList({ kind: 'remote', urlSecret: 'LIST_SECRET', format, cacheTtl: 60 }), remoteSteps({ from: 'query.name' }), { LIST_SECRET: 'https://list.test/private-token' });
    await setup(config, handler);
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, String(logs));
    assert.equal(calls.length, 1);
    assert.ok(logs.join('').includes(code), String(logs));
    assert.ok(!/private-token|private-source-error|list\.test/.test(logs.join('')));
  }
});

test('list loading is bounded, shares the request quota, and does not begin before HTTP authorization', async () => {
  for (const [limits, handler, codes] of [
    [{ maxDomainListBytes: 8 }, () => text('example.com'), ['RESOURCE_LIMIT']],
    [{ maxDomainListEntries: 1 }, () => text('example.com\nother.example'), ['RESOURCE_LIMIT']],
    [{ domainListTimeoutMs: 30 }, async () => { await new Promise(resolve => setTimeout(resolve, 100)); return text('example.com'); }, ['UPSTREAM_TIMEOUT', 'EXECUTION_TIMEOUT']],
  ]) {
    const remote = resourcesWithDomainList({ kind: 'remote', url: 'https://list.test/bounded-explicit', format: 'text', cacheTtl: 60 });
    await setup(nativeConfig(remote, remoteSteps({ from: 'query.name' }), { DNS_LIMITS: limits }), handler);
    assert.equal((await dns(await post())).flags & 15, 2, String(logs));
    assert.equal(calls.length, 1);
    assert.ok(codes.some(code => logs.join('').includes(code)), String(logs));
  }
  const nativeResources = resourcesWithDomainList({ kind: 'remote', url: 'https://list.test/quota', format: 'text', cacheTtl: 60 });
  const quotaConfig = nativeConfig({ ...nativeResources, dns: { upstreams: { resolver: { transport: 'https', url: 'https://dns.test/query' } }, cache: { read: false, write: false, maxTtl: 0 } } }, [
    answer([fixed]), { data: 'loadList', input: { type: 'domain', name: 'selected' }, as: 'loaded' },
    { library: 'dns', operation: 'query', input: { upstream: 'resolver' }, onError: 'continue' },
  ], { DNS_LIMITS: { maxNetworkRequests: 1 } });
  await setup(quotaConfig, request => new URL(request.url).hostname === 'list.test' ? text('example.com') : new Response('', { status: 503 }));
  const quotaResult = await dns(await post());
  assert.equal(quotaResult.flags & 15, 2, String(logs));
  assert.equal(calls.length, 1);
  assert.ok(logs.join('').includes('RESOURCE_LIMIT'), String(logs));
  assert.equal(new URL(calls[0].url).hostname, 'list.test');
  const protectedConfig = nativeConfig(nativeResources, remoteSteps({ from: 'query.name' }), { DNS_PATH_KEY: 'private' });
  await setup(protectedConfig, () => text('example.com'));
  assert.equal((await post()).status, 404);
  assert.equal(calls.length, 0);
});

test('all list resources and references are validated before actions can stop or branch away', async () => {
  const invalid = [
    { kind: 'inline', entries: ['bad domain'] },
    { kind: 'remote', url: 'http://list.test', format: 'text', cacheTtl: 60 },
    { kind: 'remote', url: 'https://list.test', format: 'hosts', cacheTtl: 60 },
    { kind: 'remote', url: 'https://list.test', format: 'text', cacheTtl: 0 },
    { kind: 'remote', url: 'https://list.test', urlSecret: 'SECRET', format: 'text', cacheTtl: 60 },
  ];
  for (const definition of invalid) {
    await setup(nativeConfig(resourcesWithDomainList(definition), [answer([fixed]), { end: 'return' }]));
    assert.equal((await dns(await post())).flags & 15, 2, JSON.stringify(definition));
    assert.equal(calls.length, 0);
  }
  await setup(nativeConfig({}, [answer([fixed]), { end: 'return' }, match({ from: 'query.name' }, false, 'missing')]));
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
});

test('concurrent explicit loads do not share a pending request or reuse expired data', async () => {
  let block = false, release, started;
  const gate = new Promise(resolve => { release = resolve; });
  const ready = new Promise(resolve => { started = resolve; });
  const resources = resourcesWithDomainList({ kind: 'remote', url: 'https://list.test/concurrent-explicit', format: 'text', cacheTtl: 1 });
  await setup(nativeConfig(resources, remoteSteps({ from: 'query.name' })), async () => {
    if (block) { started(); await gate; }
    return text('example.com');
  }, true);
  const at = time => post(undefined, query(), { 'x-test-time': String(time) }).then(dns);
  assert.equal((await at(10000)).records[0].ttl, 7, String(logs));
  block = true;
  const first = at(11000);
  await ready;
  const second = at(11001);
  try {
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(calls.length, 3, 'parallel explicit loads make independent source attempts instead of sharing pending I/O');
  } finally { release(); }
  assert.equal((await first).records[0].ttl, 7);
  assert.equal((await second).records[0].ttl, 7);
});

test('configured domain-list state memory budget is enforced after explicit fetch', async () => {
  const resources = resourcesWithDomainList({ kind: 'remote', url: 'https://list.test/memory-explicit', format: 'text', cacheTtl: 60 });
  await setup(nativeConfig(resources, remoteSteps({ from: 'query.name' }), { DNS_LIMITS: { maxDomainListStateBytes: 1 } }), () => text('example.com'));
  assert.equal((await dns(await post())).flags & 15, 2, String(logs));
  assert.ok(logs.join('').includes('RESOURCE_LIMIT'));
  assert.equal(calls.length, 1);
});
