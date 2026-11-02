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
    build.onResolve({ filter: /.wasm$/ }, args => ({
      path: '../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true,
    }));
  } }],
});
const bundle = await bundleWorker('src/worker.js');
const optionsBundle = await bundleWorker('test/doh-options-worker.js');
let activeBundle = bundle;
const logs = [];
class TestLog extends Log {
  constructor() { super(LogLevel.ERROR); }
  log(message) { logs.push(message); }
}
const calls = [];
let upstream = async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
const options = bindings => ({
  modules: true, modulesRoot: root, scriptPath: `${root}/test/doh-bundle.js`, script: activeBundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'], bindings, log: new TestLog(),
  handleRuntimeStdio(stdout, stderr) {
    for (const stream of [stdout, stderr]) stream.setEncoding('utf8').on('data', text => logs.push(text));
  },
  modulesRules: [
    { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
    { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
  ],
  outboundService: async request => {
    calls.push({ url: request.url, method: request.method, headers: Object.fromEntries(request.headers) });
    const response = await upstream(request);
    // Keep these transport/record fixtures at zero HTTP age; cache tests cover aging separately.
    if (!response.headers.has('date')) response.headers.set('date', new Date(Date.now() + 60_000).toUTCString());
    return response;
  },
});
const mf = new Miniflare(options({}));
after(() => mf.dispose());
const fixed = { type: 'answer', records: [{ name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } }] };
const source = url => ({ default: { transport: 'https', url } });
const requestDefault = { type: 'queryUpstream', upstream: 'default' };
const group = actions => ({ order: 0, rules: [{ actions }] });
const nativeHttpPlan = (steps, resources) => JSON.stringify({ version: 1, ...(resources ? { resources } : {}), steps: [...steps, { end: 'return' }] });
const nativeHttpAnswer = records => nativeHttpPlan([{ library: 'dns', operation: 'answer', input: { records } }]);
const nativeHttpQuery = (url, steps = [{ library: 'dns', operation: 'query', input: { upstream: 'default' } }], resources = { cache: { read: false, write: false } }) => nativeHttpPlan(steps, { dns: { upstreams: { default: { transport: 'https', url } }, ...resources } });
const nativeHttpMulti = (upstreams, steps, dnsResources = {}) => nativeHttpPlan(steps, { dns: { upstreams, cache: { read: false, write: false }, ...dnsResources } });
const nativeNamedUpstreams = {
  primary: { transport: 'https', url: 'https://primary.test/private?token=secret' },
  backup: { transport: 'https', url: 'https://backup.test/private-backup?token=backup-secret' },
  unused: { transport: 'https', url: 'https://unused.test/dns-query' },
};
const nativeFallbackCondition = 'input.lastAction.success == false';
const nativeFallbackSteps = condition => [
  { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue' },
  { if: condition ?? nativeFallbackCondition, then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] },
];
const nativeHttpRecord = { name: 'example.com', type: 'A', class: 1, ttl: 60, rdata: { A: { addr: '192.0.2.1' } } };
const nativeAnswerConfig = nativeHttpAnswer([nativeHttpRecord]);
async function setup(bindings = {}, handler, callerOptions = false) {
  activeBundle = callerOptions ? optionsBundle : bundle;
  calls.length = 0; logs.length = 0;
  upstream = handler ?? (async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } }));
  await mf.setOptions(options(bindings));
}
const post = (url = 'https://doh.test/dns-query', wire = query(), headers = {}) => mf.dispatchFetch(url, {
  method: 'POST', headers: { 'Content-Type': 'application/dns-message', ...headers }, body: wire,
});
async function dns(response) {
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/dns-message');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  return decode(new Uint8Array(await response.arrayBuffer()));
}

test('public DoH GET and POST return custom DNS answers without contacting an upstream', async () => {
  await setup({ DNS_CONFIG: nativeAnswerConfig });
  for (const response of [await post(), await mf.dispatchFetch('https://doh.test/dns-query?dns=' + Buffer.from(query()).toString('base64url'))]) {
    const result = await dns(response);
    assert.equal(result.id, 0x4242);
    assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]);
    assert.deepEqual(result.records[0].data, [192, 0, 2, 1]);
    assert.equal(result.flags & 0x20, 0);
    assert.equal(result.flags & 0x110, 0x110);
  }
  assert.equal(calls.length, 0);
});

test('the /resolve alias shares public and keyed wire handling with /dns-query', async () => {
  await setup({ DNS_CONFIG: nativeAnswerConfig });
  const publicAlias = await dns(await post('https://doh.test/resolve'));
  const publicLegacy = await dns(await post('https://doh.test/dns-query'));
  assert.deepEqual(publicAlias.records, publicLegacy.records);
  assert.equal((await dns(await mf.dispatchFetch('https://doh.test/resolve?dns=' + Buffer.from(query()).toString('base64url')))).records[0].ttl, 60);
  assert.equal(calls.length, 0);

  await setup({ DNS_PATH_KEY: 'private-key', DNS_CONFIG: nativeAnswerConfig });
  for (const path of ['/private-key/dns-query', '/private-key/resolve']) {
    const result = await dns(await post('https://doh.test' + path));
    assert.equal(result.records[0].ttl, 60);
  }
  for (const path of ['/resolve', '/dns-query', '/private-key/other', '/']) {
    assert.equal((await post('https://doh.test' + path)).status, 404, path);
  }
  assert.equal(calls.length, 0);
});

test('DNS_PATHS accepts JSON text and array bindings and limits public/keyed routes exactly', async () => {
  await setup({ DNS_PATHS: '["/v1/q"]', DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await dns(await post('https://doh.test/v1/q'))).records[0].ttl, 60);
  for (const path of ['/dns-query', '/resolve']) assert.equal((await post('https://doh.test' + path)).status, 404, path);

  await setup({ DNS_PATHS: ['/v1/q'], DNS_PATH_KEY: 'private-key', DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await dns(await post('https://doh.test/private-key/v1/q'))).records[0].ttl, 60);
  for (const path of ['/v1/q', '/private-key/dns-query', '/private-key/resolve']) {
    assert.equal((await post('https://doh.test' + path)).status, 404, path);
  }
  const longKey = 'k'.repeat(128), longPath = '/' + 'p'.repeat(127);
  await setup({ DNS_PATHS: [longPath], DNS_PATH_KEY: longKey, DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await dns(await post('https://doh.test/' + longKey + longPath))).records[0].ttl, 60);
  assert.equal(calls.length, 0);
});

test('invalid DNS_PATHS fails before malformed request bodies or upstream work', async () => {
  const invalid = [null, false, {}, 'not-json', 'null', '[]', [], ['/resolve', '/resolve'], [null], ['/'], [''], ['/trail/'], ['/double//segment'], ['/dot/../segment'], ['/encoded%2Fsegment'], ['/query?value'], ['/fragment#value'], ['/back\\slash'], ['/' + 'x'.repeat(128)], Array.from({ length: 9 }, (_, i) => '/p' + i)];
  for (const DNS_PATHS of invalid) {
    await setup({ DNS_PATHS, DNS_CONFIG: nativeAnswerConfig });
    const response = await post('https://doh.test/resolve', new Uint8Array());
    assert.equal(response.status, 500, JSON.stringify(DNS_PATHS));
    assert.equal(calls.length, 0);
  }
});

test('an explicitly configured named upstream supplies one validated DNS response', async () => {
  await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/private-source?token=private-token') });
  const result = await dns(await post());
  assert.deepEqual(result.records[0].data, [192, 0, 2, 9]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].headers['content-type'], 'application/dns-message');
});

test('optional Secret protects only the exact key path before invalid rules or upstream work', async () => {
  await setup({ DNS_PATH_KEY: 'private-key', DNS_CONFIG: nativeAnswerConfig, DNS_LIMITS: { bad: 1 } });
  for (const path of ['/dns-query', '/wrong/dns-query', '/private-key/dns-query/', '/%70rivate-key/dns-query', '//private-key/dns-query']) {
    const response = await post('https://doh.test' + path);
    assert.equal(response.status, 404, path);
    assert.ok(!(await response.text()).includes('private-key'));
  }
  assert.equal(calls.length, 0);
  await setup({ DNS_PATH_KEY: 'private-key', DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await dns(await post('https://doh.test/private-key/dns-query'))).records[0].ttl, 60);
  assert.equal((await post('https://doh.test/dns-query?key=private-key', query(), { Authorization: 'Bearer private-key' })).status, 404);
  await setup({ DNS_PATH_KEY: '', DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await post()).status, 500);
});

test('HTTP and malformed DoH inputs return explicit HTTP errors without upstream queries', async () => {
  await setup({ DNS_CONFIG: nativeAnswerConfig });
  const encoded = Buffer.from(query()).toString('base64url');
  const cases = [
    [() => mf.dispatchFetch('https://doh.test/dns-query', { method: 'PUT' }), 405],
    [() => post(undefined, query(), { Accept: 'application/dns-json' }), 406],
    [() => post(undefined, query(), { Accept: 'application/dns-message;q=0, */*;q=1' }), 406],
    [() => post(undefined, query(), { 'Content-Type': 'text/plain' }), 415],
    [() => post(undefined, new Uint8Array()), 400],
    [() => post(undefined, Uint8Array.of(1, 2, 3)), 400],
    [() => mf.dispatchFetch('https://doh.test/dns-query'), 400],
    [() => mf.dispatchFetch('https://doh.test/dns-query?dns=' + encoded + '&dns=' + encoded), 400],
    [() => mf.dispatchFetch('https://doh.test/dns-query?dns=' + encoded + '='), 400],
    [() => mf.dispatchFetch('https://doh.test/dns-query?dns=+///'), 400],
    [() => mf.dispatchFetch('https://doh.test/dns-query?dns=A'), 400],
    [() => post('https://doh.test/dns-query?key=secret'), 400],
  ];
  for (const [send, expected] of cases) {
    const response = await send();
    assert.equal(response.status, expected);
    assert.notEqual(response.headers.get('Content-Type'), 'application/dns-message');
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
  }
  assert.equal(calls.length, 0);
});

test('valid queries failing configuration or lacking an upstream get bounded correlated SERVFAIL', async () => {
  for (const bindings of [{}, { DNS_CONFIG: '{invalid' }, { DNS_LIMITS: { unknown: 1 }, DNS_CONFIG: nativeAnswerConfig },
    { DNS_CONFIG: JSON.stringify({ version: 1, resources: { dns: { upstreams: { default: { transport: 'http', url: 'http://private.test/secret' } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'default' } }] }) },
    { DNS_LIMITS: { maxResponseBytes: 1 }, DNS_CONFIG: nativeAnswerConfig }]) {
    await setup(bindings);
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2);
    assert.equal(result.flags & 0x20, 0);
    assert.equal(result.id, 0x4242);
    assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]);
    assert.deepEqual(result.records, []);
    assert.equal(calls.length, 0);
  }
});

test('explicit queries use current questions, replace prior answers and combine with later rules', async () => {
  const sent = [];
  await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'alias.example', queryType: 'AAAA' } },
    { library: 'dns', operation: 'query', input: { upstream: 'default' } },
    { library: 'dns', operation: 'setTtl', input: { ttl: 12 } },
  ]) }, async request => {
    const wire = new Uint8Array(await request.arrayBuffer()); sent.push(decode(wire));
    return new Response(responseWire(wire, { records: [{ name: 'alias.example', type: 28, ttl: 60, data: [32, 1, 13, 184, ...Array(11).fill(0), 1] }] }), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  const result = await dns(await post());
  assert.equal(calls.length, 1);
  assert.deepEqual(sent[0].questions, [{ name: 'alias.example', type: 28, class: 1 }]);
  assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.equal(result.records.length, 1);
  assert.equal(result.records[0].type, 28);
  assert.equal(result.records[0].ttl, 12);
  assert.equal(result.flags & 0x20, 0);
});

test('valid NXDOMAIN and NOERROR empty answers never trigger an extra default query', async () => {
  for (const rcode of [0, 3]) {
    await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query') }, async request =>
      new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { rcode, records: [] }), { headers: { 'Content-Type': 'application/dns-message' } }));
    const result = await dns(await post());
    assert.equal(result.flags & 15, rcode);
    assert.equal(result.records.length, 0);
    assert.equal(calls.length, 1);
  }
  await setup({ DNS_CONFIG: nativeHttpPlan([]) });
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
});

test('optional upstream failures roll back the action, required failures return SERVFAIL with redacted events', async () => {
  for (const optional of [false, true]) {
    await setup({ DNS_PATH_KEY: 'private-key', DNS_CONFIG: nativeHttpQuery('https://resolver.test/private-source?token=private-token', [
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: optional ? 'continue' : 'throw' },
      { library: 'dns', operation: 'setTtl', input: { ttl: 19 } },
    ]) }, async () => new Response('private-response-secret', { status: 503 }));
    const result = await dns(await post('https://doh.test/private-key/dns-query'));
    assert.equal(result.flags & 15, optional ? 0 : 2);
    if (optional) {
      assert.deepEqual(result.records[0].data, [192, 0, 2, 1]);
      assert.equal(result.records[0].ttl, 19);
    }
    assert.equal(calls.length, 1);
    await new Promise(resolve => setTimeout(resolve, 20));
    const output = logs.join('');
    assert.ok(output.includes('UPSTREAM_INVALID'), output);
    assert.ok(output.includes(optional ? 'rolled_back_continue' : 'terminated'), output);
    for (const secret of ['private-key', 'private-source', 'private-token', 'private-response-secret']) assert.ok(!output.includes(secret), output);
  }
});

test('upstream transport, media, DNS validity and correspondence failures never become answers', async () => {
  for (const mode of ['http', 'redirect', 'media', 'wire', 'id', 'question', 'query', 'edns']) {
    await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/private-path') }, async request => {
      const wire = new Uint8Array(await request.arrayBuffer());
      if (mode === 'http') return new Response('secret', { status: 500 });
      if (mode === 'redirect') return new Response(null, { status: 302, headers: { Location: 'https://other.test/leak' } });
      if (mode === 'media') return new Response(responseWire(wire), { headers: { 'Content-Type': 'text/plain' } });
      let bytes = responseWire(wire);
      if (mode === 'wire') bytes = Uint8Array.of(1, 2, 3);
      if (mode === 'id') bytes[0] ^= 1;
      if (mode === 'question') bytes[13] ^= 1;
      if (mode === 'query') bytes = wire;
      if (mode === 'servfail' || mode === 'refused') bytes = responseWire(wire, { rcode: mode === 'servfail' ? 2 : 5 });
      if (mode === 'edns') bytes = responseWire(wire, { records: [{ name: '.', type: 41, class: 1232, ttl: 0x10000, data: [], section: 2 }] });
      return new Response(bytes, { headers: { 'Content-Type': 'application/dns-message' } });
    });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, mode);
    assert.deepEqual(result.records, [], mode);
    assert.equal(calls.length, 1, mode);
  }
});

test('network attempts are bounded across explicit actions without automatic retry', async () => {
  await setup({ DNS_LIMITS: { maxNetworkRequests: 1 }, DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
    { library: 'dns', operation: 'query', input: { upstream: 'default' } },
    { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: 'continue' },
    { library: 'dns', operation: 'setTtl', input: { ttl: 18 } },
  ]) });
  const budgetResult = await dns(await post());
  assert.equal(calls.length, 1, 'one outbound request occurs before the shared request budget aborts the next step');
  assert.equal(budgetResult.flags & 15, 2, `exhausted shared budget is fatal: ${logs.join('')}`);
  assert.ok(logs.join('').includes('RESOURCE_LIMIT'), logs.join(''));
  let attempts = 0;
  await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
    { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: 'continue' },
  ]) }, async request => {
    attempts++;
    return new Response(null, { status: 503 });
  });
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 1);
  assert.equal(attempts, 1);
  await setup({ DNS_LIMITS: { maxNetworkRequests: 1 }, DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query') },
    async () => new Response(null, { status: 503 }));
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 1);
});

test('HTTP input and streaming upstream bodies reject excess bytes without waiting for EOF', async () => {
  await setup({ DNS_LIMITS: { maxQueryBytes: 32 }, DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await post(undefined, new Uint8Array(33))).status, 413);
  assert.equal((await mf.dispatchFetch('https://doh.test/dns-query?dns=' + Buffer.alloc(33).toString('base64url'))).status, 414);
  await setup({ DNS_LIMITS: { maxResponseBytes: 64 }, DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query') }, async () => new Response(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(128)); },
  }), { headers: { 'Content-Type': 'application/dns-message' } }));
  assert.equal((await dns(await post())).flags & 15, 2);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.ok(logs.join('').includes('RESOURCE_LIMIT'), logs.join(''));
});

test('upstream header and body waits are bounded by per-call timeout and the shared execution deadline', async () => {
  for (const mode of ['headers', 'body', 'total']) {
    await setup({ DNS_LIMITS: { upstreamTimeoutMs: mode === 'total' ? 500 : 30, maxExecutionTimeMs: mode === 'total' ? 30 : 1000 },
      DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query'),
    }, async request => {
      if (mode !== 'body') await new Promise(resolve => setTimeout(resolve, 100));
      if (mode === 'body') return new Response(new ReadableStream({ start() {} }), { headers: { 'Content-Type': 'application/dns-message' } });
      return new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
    });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, mode);
    assert.equal(calls.length, 1);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.ok(logs.join('').includes(mode === 'total' ? 'EXECUTION_TIMEOUT' : 'UPSTREAM_TIMEOUT'), logs.join(''));
  }
});

test('optional upstream timeouts do not cancel later built-in actions or reset the shared deadline', async () => {
  await setup({ DNS_LIMITS: { upstreamTimeoutMs: 25, maxExecutionTimeMs: 1000 }, DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
    { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
    { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: 'continue' },
    { library: 'dns', operation: 'setTtl', input: { ttl: 11 } },
  ]) }, async () => { await new Promise(resolve => setTimeout(resolve, 100)); return new Response(null, { status: 503 }); });
  const result = await dns(await post());
  assert.equal(result.records[0].ttl, 11);
  assert.equal(calls.length, 1);
});


const signature = [0, 1, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...nameWire('example.com'), 1];
const signedRecords = [
  { name: 'example.com', type: 1, ttl: 60, data: [192, 0, 2, 9] },
  { name: 'example.com', type: 46, ttl: 60, data: signature },
  { name: 'other.example', type: 1, ttl: 12, data: [192, 0, 2, 8] },
  { name: 'other.example', type: 46, ttl: 12, data: signature },
  { name: '.', type: 41, class: 1232, ttl: 0, data: [], section: 2 },
];
const signedUpstream = async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { records: signedRecords }), { headers: { 'Content-Type': 'application/dns-message' } });

test('unmodified upstream answers retain AD and signatures; TTL edits invalidate only changed RRsets on every termination path', async () => {
  await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query') }, signedUpstream);
  const untouched = await dns(await post());
  assert.equal(untouched.flags & 0x20, 0x20);
  assert.equal(untouched.records.filter(rr => rr.type === 46).length, 2);
  for (const end of [[], [{ end: 'return' }]]) {
    await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
      { library: 'dns', operation: 'query', input: { upstream: 'default' } },
      { library: 'dns', operation: 'setTtl', input: { ttl: 12 } },
      ...end,
    ]) }, signedUpstream);
    const edited = await dns(await post());
    assert.equal(edited.flags & 0x20, 0);
    assert.deepEqual(edited.records.filter(rr => rr.type === 46).map(rr => rr.name), ['other.example']);
    assert.equal(edited.records.find(rr => rr.type === 41).ttl, 0);
    assert.equal(calls.length, 1);
  }
});


test('request-body waiting is bounded before DNS parsing and does not contact upstreams', async () => {
  await setup({ DNS_LIMITS: { maxExecutionTimeMs: 30 }, DNS_CONFIG: nativeAnswerConfig });
  const response = await mf.dispatchFetch('https://doh.test/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message' },
    duplex: 'half', body: new ReadableStream({ start(controller) { controller.enqueue(query()); } }),
  });
  assert.equal(response.status, 408);
  assert.equal(calls.length, 0);
});

test('standard media negotiation allows optional whitespace but never serves DNS over plaintext HTTP', async () => {
  await setup({ DNS_CONFIG: nativeAnswerConfig });
  assert.equal((await post(undefined, query(), { Accept: 'application/dns-message ; q=1' })).status, 200);
  assert.equal((await post('http://doh.test/dns-query')).status, 400);
  assert.equal(calls.length, 0);
});

test('the delivered Worker configuration disables automatic URL-bearing invocation logs and traces', async () => {
  const { readFile } = await import('node:fs/promises');
  const text = await readFile(path.join(root, 'wrangler.jsonc'), 'utf8');
  const config = JSON.parse(text.replace(/^\s*\/\/.*$/gm, ''));
  assert.equal(config.observability.logs.invocation_logs, false);
  assert.equal(config.observability.traces.enabled, false);
});


const upstreamReply = async (request, options) => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), options), { headers: { 'Content-Type': 'application/dns-message' } });

test('Native sequential fallback retains the failed action event after success', async () => {
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, nativeFallbackSteps()) }, request => new URL(request.url).hostname === 'primary.test' ? new Response('private-error', { status: 503 }) : upstreamReply(request));
  assert.equal((await dns(await post())).flags & 15, 0);
  assert.deepEqual(calls.map(call => new URL(call.url).hostname), ['primary.test', 'backup.test']);
  const output = logs.join('');
  assert.ok(output.includes('action_failed') && output.includes('rolled_back_continue'), output);
  for (const secret of ['private?', 'token=', 'backup-secret', 'private-error', 'private-backup']) assert.ok(!output.includes(secret), output);
});

test('valid DNS RCODEs fall back only for legal upstream failure RCODEs', async () => {
  for (const rcode of [0, 2, 3, 5]) {
    const condition = 'input.lastAction.success == false || input.response.rcode == 2 || input.response.rcode == 5';
    await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, nativeFallbackSteps(condition)) }, request => upstreamReply(request, { rcode: new URL(request.url).hostname === 'primary.test' ? rcode : 0, records: [] }));
    const result = await dns(await post());
    assert.equal(result.flags & 15, rcode === 2 || rcode === 5 ? 0 : rcode);
    assert.equal(result.records.length, 0);
    assert.equal(calls.length, rcode === 2 || rcode === 5 ? 2 : 1);
    assert.equal(logs.length, 0);
  }
});

test('Native response policy branches on response RCODE without hidden adoption', async () => {
  const steps = [
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue' },
    { if: 'input.response.rcode == 3', then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) }, request => upstreamReply(request,
    new URL(request.url).hostname === 'primary.test' ? { rcode: 3, records: [] } : undefined));
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0); assert.equal(result.records.length, 1); assert.equal(calls.length, 2);
});

test('all Native named sources and unreachable references are validated before any action', async () => {
  const invalidConfigs = [
    { version: 1, resources: { dns: { upstreams: '{bad' } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }, { end: 'return' }] },
    { version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'http://private.test' } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }, { end: 'return' }] },
    { version: 1, resources: { dns: { upstreams: { primary: { url: 'https://test/' } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }, { end: 'return' }] },
    { version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'https://test/', unexpected: true } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }, { end: 'return' }] },
    { version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'https://test/' } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'missing' } }, { end: 'return' }] },
    { version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'https://test/' } } } }, steps: [
      { if: 'false', then: [{ library: 'dns', operation: 'query', input: { upstream: 'toString' } }], else: [{ library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } }] },
      { end: 'return' },
    ] },
  ];
  for (const config of invalidConfigs) {
    await setup({ DNS_CONFIG: JSON.stringify(config) });
    assert.equal((await dns(await post())).flags & 15, 2);
    assert.equal(calls.length, 0);
    assert.ok(logs.join('').includes('INVALID_CONFIG'));
  }
});

test('Native named sources support JSON DNS_CONFIG and explicit reuse but never initiate requests themselves', async () => {
  const steps = [
    { library: 'dns', operation: 'query', input: { upstream: 'backup' } },
    { if: 'input.lastAction.success == true', then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) });
  assert.equal((await dns(await post())).flags & 15, 0);
  assert.deepEqual(calls.map(call => new URL(call.url).hostname), ['backup.test', 'backup.test']);
  await setup({ DNS_CONFIG: nativeHttpPlan([{ end: 'return' }], { dns: { upstreams: nativeNamedUpstreams } }) });
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
});

test('Native return never queries another source whether or not an answer exists', async () => {
  for (const hasAnswer of [false, true]) {
    const steps = hasAnswer ? [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] : [];
    await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) });
    assert.equal((await dns(await post())).flags & 15, hasAnswer ? 0 : 2);
    assert.equal(calls.length, hasAnswer ? 1 : 0);
    if (hasAnswer) assert.equal(new URL(calls[0].url).hostname, 'backup.test');
  }
});

test('Native HTTP, transport, DNS and correspondence failures trigger only the explicitly configured fallback', async () => {
  for (const mode of ['http', 'redirect', 'network', 'media', 'wire', 'id', 'question', 'edns']) {
    await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, nativeFallbackSteps()) }, async request => {
      if (new URL(request.url).hostname !== 'primary.test') return upstreamReply(request);
      if (mode === 'http') return new Response(null, { status: 503 });
      if (mode === 'redirect') return new Response(null, { status: 302, headers: { Location: 'https://unused.test/' } });
      if (mode === 'network') throw new Error('private-transport-error');
      if (mode === 'media') return new Response('not DNS');
      const wire = new Uint8Array(await request.arrayBuffer()); let bytes = responseWire(wire);
      if (mode === 'wire') bytes = Uint8Array.of(1);
      if (mode === 'id') bytes[0] ^= 1;
      if (mode === 'question') bytes[13] ^= 1;
      if (mode === 'edns') bytes = responseWire(wire, { records: [{ name: '.', type: 41, class: 1232, ttl: 0x10000, data: [], section: 2 }] });
      return new Response(bytes, { headers: { 'Content-Type': 'application/dns-message' } });
    });
    assert.equal((await dns(await post())).flags & 15, 0, mode);
    assert.deepEqual(calls.map(call => new URL(call.url).hostname), ['primary.test', 'backup.test'], mode);
  }
});

test('valid REFUSED is preserved but invalid correspondence remains a request failure', async () => {
  for (const wrongId of [false, true]) {
    await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, nativeFallbackSteps()) }, async request => {
      const bytes = responseWire(new Uint8Array(await request.arrayBuffer()), { rcode: 5, records: [] });
      if (wrongId && new URL(request.url).hostname === 'primary.test') bytes[0] ^= 1;
      return new Response(bytes, { headers: { 'Content-Type': 'application/dns-message' } });
    });
    assert.equal((await dns(await post())).flags & 15, 5); assert.equal(calls.length, wrongId ? 2 : 1);
    assert.equal(logs.join('').includes('action_failed'), wrongId);
  }
});

test('Native sequential request failures respect required and optional rollback', async () => {
  for (const optional of [false, true]) {
    await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, [
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: optional ? 'continue' : 'throw' },
      { library: 'dns', operation: 'query', input: { upstream: 'backup' }, onError: 'continue' },
      { library: 'dns', operation: 'setTtl', input: { ttl: 17 } },
    ]) }, async () => new Response(null, { status: 503 }));
    const result = await dns(await post());
    assert.equal(result.flags & 15, optional ? 0 : 2);
    if (optional) { assert.equal(result.records[0].ttl, 17); assert.deepEqual(result.records[0].data, [192, 0, 2, 1]); }
    assert.equal(calls.length, optional ? 2 : 1);
    const events = logs.join('').split('\n').flatMap(line => { try { return [JSON.parse(line)]; } catch { return []; } });
    const failures = events.filter(e => e.event === 'action_failed');
    assert.equal(failures.length, optional ? 2 : 1, logs.join(''));
    assert.deepEqual(failures.map(e => e.location.steps[0]), optional ? [1, 2] : [1]);
    assert.ok(failures.every(e => e.code === 'UPSTREAM_INVALID'));
    assert.ok(failures.every(e => e.disposition === (optional ? 'rolled_back_continue' : 'terminated') && e.rolledBack === optional));
  }
});

test('Native per-request timeout permits fallback while total deadline and cancellation prohibit more requests', async () => {
  for (const mode of ['headers', 'body', 'total', 'cancel']) {
    const bindings = { DNS_LIMITS: { upstreamTimeoutMs: mode === 'total' || mode === 'cancel' ? 1000 : 60, maxExecutionTimeMs: mode === 'total' ? 60 : 1500 },
      DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, nativeFallbackSteps()) };
    await setup(bindings, async request => {
      if (new URL(request.url).hostname !== 'primary.test') return upstreamReply(request);
      if (mode === 'body') return new Response(new ReadableStream({ start() {} }), { headers: { 'Content-Type': 'application/dns-message' } });
      await new Promise(resolve => setTimeout(resolve, 200)); return new Response(null, { status: 503 });
    }, mode === 'cancel');
    const result = await dns(await post(undefined, query(), mode === 'cancel' ? { 'x-test-cancel': 'true' } : {}));
    assert.equal(result.flags & 15, mode === 'total' || mode === 'cancel' ? 2 : 0, mode);
    assert.equal(calls.length, mode === 'total' || mode === 'cancel' ? 1 : 2, mode);
    assert.ok(logs.join('').includes(mode === 'total' ? 'EXECUTION_TIMEOUT' : mode === 'cancel' ? 'REQUEST_CANCELLED' : 'UPSTREAM_TIMEOUT'));
    assert.ok(!logs.join('').includes('private-cancel-reason'));
  }
});

test('Native upstream and shared CEL limits are enforced before networking', async () => {
  const condition = 'input.query.name == "example.com" && input.query.type == 1';
  const steps = [{ if: condition, then: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }] }];
  const cases = [
    [{ maxUpstreams: 1 }, 'RESOURCE_LIMIT'],
    [{ maxConfigBytes: 100 }, 'RESOURCE_LIMIT'],
    [{ maxConditionNodes: 1 }, 'INVALID_CONFIG'],
    [{ maxActions: 1 }, 'RESOURCE_LIMIT'],
  ];
  for (const [limits, expectedCode] of cases) {
    await setup({ DNS_LIMITS: limits, DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) });
    assert.equal((await dns(await post())).flags & 15, 2, JSON.stringify(limits));
    assert.equal(calls.length, 0);
    assert.ok(logs.join('').includes(expectedCode), logs.join(''));
  }
});

test('Native response predicates inspect the complete EDNS extended response code', async () => {
  const condition = 'input.response.rcode != 16';
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, [
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
    { if: condition, then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] },
  ]) }, request => upstreamReply(request, { records: [{ name: '.', type: 41, class: 1232, ttl: 0x01000000, data: [], section: 2 }] }));
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0); assert.equal(result.records[0].type, 41);
  assert.equal(result.records[0].ttl >>> 24, 1); assert.equal(calls.length, 1);
});

test('Native public GET preserves legal SERVFAIL without contacting a backup', async () => {
  await setup({ DNS_CONFIG: nativeHttpQuery('https://primary.test/dns-query') }, request => upstreamReply(request, { rcode: 2, records: [] }));
  const result = await dns(await mf.dispatchFetch('https://doh.test/dns-query?dns=' + Buffer.from(query()).toString('base64url')));
  assert.equal(result.flags & 15, 2); assert.equal(result.id, 0x4242); assert.equal(calls.length, 1); assert.equal(logs.length, 0);
});

test('Native sequential requests share an absolute deadline instead of restarting it', async () => {
  const steps = ['primary', 'backup', 'unused'].map(upstream => ({ library: 'dns', operation: 'query', input: { upstream }, onError: 'continue' }));
  await setup({ DNS_LIMITS: { upstreamTimeoutMs: 250, maxExecutionTimeMs: 400, maxNetworkRequests: 3 }, DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) }, async () => {
    await new Promise(resolve => setTimeout(resolve, 600)); return new Response(null, { status: 503 });
  });
  assert.equal((await dns(await post())).flags & 15, 2); assert.equal(calls.length, 2);
  assert.ok(logs.join('').includes('UPSTREAM_TIMEOUT') && logs.join('').includes('EXECUTION_TIMEOUT'));
});

test('removed extension limits are rejected instead of silently accepted', async () => {
  for (const limits of [{ maxExtensionCalls: 1 }, { maxExtensionTimeMs: 100 }]) {
    await setup({ DNS_LIMITS: limits, DNS_CONFIG: nativeAnswerConfig });
    assert.equal((await dns(await post())).flags & 15, 2);
    assert.equal(calls.length, 0);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.ok(logs.join('').includes('INVALID_CONFIG'), logs.join(''));
  }
});

test('asynchronous Native upstream requests obey execution deadlines and trusted cancellation', async () => {
  for (const cancel of [false, true]) {
    await setup({ DNS_LIMITS: { maxExecutionTimeMs: cancel ? 1000 : 30, upstreamTimeoutMs: 1000 },
      DNS_CONFIG: nativeHttpQuery('https://resolver.test/private?token=private-token') },
      async request => {
        const bytes = new Uint8Array(await request.arrayBuffer());
        await new Promise((resolve, reject) => {
          const timer = setTimeout(resolve, 150);
          const abort = () => { clearTimeout(timer); reject(new Error('private-upstream-reason')); };
          if (request.signal.aborted) abort();
          else request.signal.addEventListener('abort', abort, { once: true });
        });
        return new Response(responseWire(bytes), { headers: { 'Content-Type': 'application/dns-message' } });
      }, cancel);
    assert.equal((await dns(await post(undefined, query(), cancel ? { 'x-test-cancel': 'true' } : {}))).flags & 15, 2);
    await new Promise(resolve => setTimeout(resolve, 180));
    assert.equal(calls.length, 1);
    assert.ok(logs.join('').includes(cancel ? 'REQUEST_CANCELLED' : 'EXECUTION_TIMEOUT'), logs.join(''));
    assert.ok(!/private-cancel-reason|private-upstream-reason|private-token/.test(logs.join('')));
  }
});

test('Native no-op and TTL actions preserve OPT and invalidate only actual DNS changes', async () => {
  for (const ttl of [60, 21]) {
    const records = signedRecords.filter(rr => rr.name !== 'other.example');
    await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
      { library: 'dns', operation: 'query', input: { upstream: 'default' } },
      { library: 'dns', operation: 'setTtl', input: { ttl } },
    ]) }, request => upstreamReply(request, { records }));
    const result = await dns(await post());
    assert.equal(result.flags & 0x20, ttl === 60 ? 0x20 : 0);
    assert.equal(result.records.filter(rr => rr.type === 46).length, ttl === 60 ? 1 : 0);
    assert.equal(result.records[0].ttl, ttl);
    assert.equal(result.records.filter(rr => rr.type === 41).length, 1);
  }
});

test('Native query rewrites invalidate AD and signatures while preserving untouched client EDNS', async () => {
  let outgoing;
  await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'alias.example' } },
    { library: 'dns', operation: 'query', input: { upstream: 'default' } },
  ]) }, async request => {
    const wire = new Uint8Array(await request.arrayBuffer()); outgoing = decode(wire);
    return new Response(responseWire(wire, { records: signedRecords }), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  const wire = query(); wire[11] = 1;
  const input = Uint8Array.from([...wire, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
  const result = await dns(await post(undefined, input));
  assert.equal(outgoing.questions[0].name, 'alias.example');
  assert.equal(outgoing.records.find(rr => rr.type === 41).ttl, 0x8000);
  assert.equal(result.questions[0].name, 'example.com');
  assert.equal(result.flags & 0x20, 0);
  assert.equal(result.records.filter(rr => rr.type === 46).length, 0);
  assert.equal(result.records.filter(rr => rr.type === 41).length, 1);
});

test('Native response conditions observe current and original query domains after explicit requests', async () => {
  const steps = [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'alias.example' } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
    { if: 'input.query.name == "alias.example" && input.original.name == "example.com" && input.response.rcode == 2',
      then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) }, request => upstreamReply(request, {
    rcode: new URL(request.url).hostname === 'primary.test' ? 2 : 0,
    records: [{ name: 'alias.example', type: 1, ttl: 60, data: [192, 0, 2, 7] }],
  }));
  const result = await dns(await post());
  assert.equal(result.flags & 15, 0); assert.equal(calls.length, 2);
  assert.deepEqual(result.records[0].data, [192, 0, 2, 7]);
  assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]);
});

test('unsupported Native upstream adoption policies fail before any source access', async () => {
  const config = nativeHttpPlan([{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }], {
    dns: { upstreams: {
      primary: nativeNamedUpstreams.primary,
      unused: { ...nativeNamedUpstreams.unused, accept: 'input.response.rcode == 0' },
    } },
  });
  await setup({ DNS_CONFIG: config });
  assert.equal((await dns(await post())).flags & 15, 2); assert.equal(calls.length, 0);
  assert.ok(logs.join('').includes('INVALID_CONFIG'));
  assert.ok(!logs.join('').includes('private-params'));
});

test('Native network and condition budgets remain shared and fatal across steps', async () => {
  for (const mode of ['required', 'optional', 'steps']) {
    const steps = [
      { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
      { if: 'input.response.rcode == 0', then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' }, ...(mode === 'optional' ? { onError: 'continue' } : {}) }] },
    ];
    const limits = mode === 'steps' ? { maxConditionSteps: 1 } : { maxNetworkRequests: 1 };
    await setup({ DNS_LIMITS: limits, DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2, mode);
    assert.equal(calls.length, 1, mode);
    assert.ok(logs.join('').includes('RESOURCE_LIMIT'), logs.join(''));
  }
});

test('Native query rewrites preserve full upstream RCODE and original client correlation', async () => {
  const steps = [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'alias.example' } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti({ primary: nativeNamedUpstreams.primary }, steps) }, request => upstreamReply(request, { rcode: 0, records: [
    { name: '.', type: 41, class: 1232, ttl: 0x01000000, data: [], section: 2 },
  ] }));
  const wire = query(); wire[11] = 1;
  const input = Uint8Array.from([...wire, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
  const result = await dns(await post(undefined, input));
  assert.equal(result.id, 0x4242); assert.equal(result.questions[0].name, 'example.com');
  assert.equal(result.flags & 0x110, 0x110); assert.equal(result.flags & 0x20, 0);
  assert.equal(result.flags & 15, 0); assert.equal(calls.length, 1);
  assert.equal(result.records[0].ttl >>> 24, 1);
});

test('public module exports and execution options no longer expose user registries', async () => {
  await setup({ DNS_CONFIG: nativeAnswerConfig }, undefined, true);
  const exports = await (await post(undefined, query(), { 'x-test-exports': '1' })).json();
  assert.deepEqual(exports.sort(), ['default', 'handleRequest']);
  assert.equal((await post(undefined, query(), { 'x-test-registry': '1' })).status, 500);
  assert.equal(calls.length, 0);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.ok(logs.join('').includes('INVALID_OPTIONS'), logs.join(''));
});

test('legacy custom-action and nested condition bindings are rejected before source access', async () => {
  const old = { custom: { name: 'ttlIs', params: 'private-params' } };
  const yes = { field: 'query.type', op: 'eq', value: 'A' };
  const no = { field: 'query.type', op: 'eq', value: 'AAAA' };
  const conditions = [old, { any: [yes, old] }, { all: [no, old] }, { not: old },
    { collection: 'response.records', quantifier: 'any', where: old },
    { collection: 'response.addresses', quantifier: 'all', where: old }];
  const rules = [
    { when: no, actions: [{ type: 'custom', name: 'ttl', params: 'private-params', onError: 'continue' }] },
    ...conditions.map(when => ({ when, actions: [fixed] })),
  ];
  for (const bad of rules) {
    await setup({ DNS_UPSTREAMS: source('https://unused.test/private-source'), DNS_RULE_BAD: { order: 0, rules: [
      { actions: [fixed, { type: 'return' }] }, bad,
    ] } });
    assert.equal((await dns(await post())).flags & 15, 2);
    assert.equal(calls.length, 0);
    await new Promise(resolve => setTimeout(resolve, 20));
    const output = logs.join('');
    assert.ok(output.includes('INVALID_CONFIG'), output);
    assert.ok(!/private-params|private-source/.test(output));
  }
});

test('declarative Native plans answer, match current/original names, rewrite and return without source access', async () => {
  const steps = [
    { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'changed.example' } },
    { if: 'input.query.name == "changed.example" && input.original.name == "example.com" && input.response.rcode == 0',
      then: [{ library: 'dns', operation: 'setTtl', input: { ttl: 23 } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti({ unused: nativeNamedUpstreams.unused }, steps) });
  for (let i = 0; i < 2; i++) {
    const result = await dns(await post());
    assert.equal(result.id, 0x4242); assert.equal(result.questions[0].name, 'example.com');
    assert.equal(result.flags & 0x110, 0x110); assert.equal(result.flags & 0x20, 0);
    assert.equal(result.records[0].ttl, 23);
    assert.deepEqual(result.records[0].data, [192, 0, 2, 1]);
  }
  assert.equal(calls.length, 0);
  assert.equal(logs.length, 0);
});

test('Native failed query candidates roll back only themselves or terminate before later steps', async () => {
  for (const optional of [false, true]) {
    const steps = [
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: optional ? 'continue' : 'throw' },
      { library: 'dns', operation: 'setTtl', input: { ttl: 17 } },
    ];
    await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', steps) }, async () => new Response(null, { status: 503 }));
    const result = await dns(await post());
    assert.equal(result.flags & 15, optional ? 0 : 2);
    assert.equal(result.records.length, optional ? 1 : 0);
    if (optional) { assert.equal(result.records[0].ttl, 17); assert.deepEqual(result.records[0].data, [192, 0, 2, 1]); }
    assert.equal(calls.length, 1);
    const output = logs.join('');
    assert.ok(output.includes('UPSTREAM_INVALID'), output);
    assert.ok(output.includes(optional ? 'rolled_back_continue' : 'terminated'), output);
  }
});

test('failed Native query rewrites preserve prior current query, original question and nested EDNS', async () => {
  let outgoing;
  const longName = 'a'.repeat(50) + '.example';
  const steps = [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'good.example' } },
    { library: 'dns', operation: 'rewriteQuery', input: { name: longName }, onError: 'continue' },
    { if: 'input.query.name == "good.example" && input.original.name == "example.com"',
      then: [{ library: 'dns', operation: 'query', input: { upstream: 'default' } }] },
  ];
  await setup({ DNS_LIMITS: { maxQueryBytes: 60 }, DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', steps) }, async request => {
    const bytes = new Uint8Array(await request.arrayBuffer()); outgoing = decode(bytes);
    return upstreamReply(new Request(request, { body: bytes }));
  });
  const base = query(); base[11] = 1;
  const input = Uint8Array.from([...base, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 253, 233, 0, 2, 1, 2]);
  const before = input.slice();
  const result = await dns(await post(undefined, input));
  assert.deepEqual(input, before);
  assert.equal(outgoing.questions[0].name, 'good.example');
  assert.deepEqual(outgoing.records[0].data, [253, 233, 0, 2, 1, 2]);
  assert.equal(result.questions[0].name, 'example.com');
  assert.equal(result.id, 0x4242); assert.equal(result.flags & 0x110, 0x110);
  assert.equal(calls.length, 1);
  assert.ok(logs.join('').includes('rolled_back_continue'));
});

test('late upstream success or rejection cannot overwrite committed Native answers or another request', async () => {
  for (const reject of [false, true]) {
    let attempt = 0;
    const steps = [
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: 'continue' },
      { library: 'dns', operation: 'setTtl', input: { ttl: 17 } },
    ];
    await setup({ DNS_LIMITS: { upstreamTimeoutMs: 25, maxExecutionTimeMs: 1000 },
      DNS_CONFIG: nativeHttpQuery('https://resolver.test/private?token=private-token', steps),
    }, async request => {
      if (++attempt === 1) {
        const bytes = new Uint8Array(await request.arrayBuffer());
        await new Promise(resolve => setTimeout(resolve, 120));
        if (reject) throw new Error('private-late-rejection');
        return new Response(responseWire(bytes, { records: [{ name: 'example.com', type: 1, ttl: 999, data: [192, 0, 2, 99] }] }), { headers: { 'Content-Type': 'application/dns-message' } });
      }
      return upstreamReply(request);
    });
    const firstResponse = await post();
    const second = await dns(await post());
    await new Promise(resolve => setTimeout(resolve, 150));
    const first = await dns(firstResponse);
    const third = await dns(await post());
    assert.deepEqual(first.records[0].data, [192, 0, 2, 1]);
    for (const result of [second, third]) assert.deepEqual(result.records[0].data, [192, 0, 2, 9]);
    for (const result of [first, second, third]) {
      assert.equal(result.records[0].ttl, 17); assert.equal(result.questions[0].name, 'example.com');
    }
    assert.equal(calls.length, 3);
    const output = logs.join('');
    assert.ok(output.includes('UPSTREAM_TIMEOUT') && output.includes('rolled_back_continue'), output);
    assert.ok(!/private-token|private-late-rejection/.test(output));
  }
});

test('response-finalization failure does not undo Native source access or a previously committed answer', async () => {
  for (const optional of [false, true]) {
    const steps = [
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: optional ? 'continue' : 'throw' },
      { library: 'dns', operation: 'setTtl', input: { ttl: 14 } },
    ];
    await setup({ DNS_LIMITS: { maxResponseBytes: 100 }, DNS_CONFIG: nativeHttpQuery('https://resolver.test/private?token=secret', steps) },
      request => upstreamReply(request, { records: Array.from({ length: 6 }, (_, i) => ({ name: 'example.com', type: 1, ttl: 999, data: [192, 0, 2, i] })) }));
    const result = await dns(await post());
    assert.equal(result.flags & 15, optional ? 0 : 2); assert.equal(calls.length, 1);
    if (optional) { assert.equal(result.records[0].ttl, 14); assert.deepEqual(result.records[0].data, [192, 0, 2, 1]); }
    const output = logs.join('');
    assert.ok(output.includes('RESOURCE_LIMIT'), output);
    assert.ok(output.includes(optional ? 'rolled_back_continue' : 'terminated'), output);
    assert.ok(!/private|token=secret/.test(output));
  }
});

test('Native answers cannot inject protected records, invalid fields or executable properties', async () => {
  const records = [
    ...[41, 46, 24, 250].map(type => ({ name: '.', type, ttl: 0, rdata: { Raw: [] } })),
    { ...nativeHttpRecord, rdata: { A: { addr: '192.0.2.1', secret: 'private-field' } } },
  ];
  const steps = [
    ...records.map(record => ({ library: 'dns', operation: 'answer', input: { records: [record] }, onError: 'continue' })),
    { library: 'dns', operation: 'setTtl', input: { ttl: 1, run: 'private-function-body' } },
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'alias.example', additional: [] } },
  ];
  for (const step of steps) {
    await setup({ DNS_CONFIG: nativeHttpPlan([
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      step,
    ]) });
    assert.equal((await dns(await post())).flags & 15, 2, JSON.stringify(step));
    assert.equal(calls.length, 0);
    const output = logs.join('');
    assert.ok(output.includes('INVALID_CONFIG') || output.includes('INVALID_STATE'), output);
    assert.ok(!/private-field|private-function-body/.test(output));
  }
});

test('Native unreachable branches are fully validated before any earlier answer or network action', async () => {
  const config = nativeHttpPlan([
    { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
    { if: 'false', then: [{ library: 'dns', operation: 'missing', input: {} }] },
  ], { dns: { upstreams: nativeNamedUpstreams } });
  await setup({ DNS_CONFIG: config });
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
  assert.ok(logs.join('').includes('INVALID_CONFIG'), logs.join(''));
});

test('trusted diagnostic observer failures cannot hide Native action rollback or termination', async () => {
  for (const mode of ['throw', 'reject']) for (const optional of [false, true]) {
    const steps = [
      { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
      { library: 'dns', operation: 'query', input: { upstream: 'default' }, onError: optional ? 'continue' : 'throw' },
      { library: 'dns', operation: 'setTtl', input: { ttl: 19 } },
    ];
    await setup({ DNS_CONFIG: nativeHttpQuery('https://resolver.test/dns-query', steps) },
      async () => new Response(null, { status: 503 }), true);
    const result = await dns(await post(undefined, query(), { 'x-test-observer': mode }));
    assert.equal(result.flags & 15, optional ? 0 : 2);
    if (optional) assert.equal(result.records[0].ttl, 19);
    const output = logs.join('');
    assert.ok(output.includes('observer_failed') && output.includes('action_failed'), output);
    assert.ok(output.includes(optional ? 'rolled_back_continue' : 'terminated'), output);
    assert.ok(!output.includes('private-observer'));
    assert.equal(calls.length, 1);
  }
});

test('Native normal completion without an answer reports NO_RESPONSE without implicit source access', async () => {
  await setup({ DNS_CONFIG: nativeHttpPlan([], { dns: { upstreams: nativeNamedUpstreams } }) });
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
  assert.ok(logs.join('').includes('NO_RESPONSE'));
});

test('an explicit named HTTPS upstream makes exactly one request and accepts valid failure RCODEs', async () => {
  for (const rcode of [0, 2, 3, 5]) {
    const config = nativeHttpPlan([{ library: 'dns', operation: 'query', input: { upstream: 'A' } }], {
      dns: { upstreams: { A: { transport: 'https', url: 'https://resolver.test/private-source?token=private-token' } }, cache: { read: false, write: false } },
    });
    await setup({ DNS_CONFIG: config }, async request => new Response(responseWire(new Uint8Array(await request.arrayBuffer()), { rcode, records: [] }), { headers: { 'Content-Type': 'application/dns-message' } }));
    assert.equal((await dns(await post())).flags & 15, rcode);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://resolver.test/private-source?token=private-token');
    assert.equal(logs.length, 0);
  }
});

test('removed upstream policies and unreachable old references fail before any source access', async () => {
  const sources = { A: { transport: 'https', url: 'https://resolver.test/private?token=secret-token' } };
  const invalid = [
    { DNS_UPSTREAM: 'https://resolver.test' }, { DNS_UPSTREAM: '' },
    { DNS_UPSTREAM_GROUPS: {} }, { DNS_DEFAULT_UPSTREAM_GROUP: 'A' },
    { DNS_LIMITS: { maxUpstreamGroups: 1 } }, { DNS_LIMITS: { maxUpstreamMembers: 1 } },
    { DNS_UPSTREAMS: { A: { url: 'https://resolver.test' } } },
    ...['tcp', 'tls', 'HTTPS'].map(transport => ({ DNS_UPSTREAMS: { A: { transport, url: 'https://resolver.test' } } })),
    { DNS_UPSTREAMS: { ...sources, unused: { transport: 'https', url: 'http://bad.test' } } },
    { DNS_UPSTREAMS: { A: { ...sources.A, urlSecret: 'SECRET' } }, SECRET: 'https://resolver.test' },
    { DNS_UPSTREAMS: { A: { transport: 'https', urlSecret: 'MISSING' } } },
    { DNS_UPSTREAMS: { A: { ...sources.A, members: ['A'] } } },
    { DNS_UPSTREAMS: { A: { ...sources.A, accept: { field: 'response.rcode', op: 'eq', value: 0 } } } },
    ...[{ type: 'queryUpstream' }, { type: 'queryUpstream', group: 'A' }, { type: 'queryUpstream', upstream: 'missing' }].map(action => ({ DNS_RULE_BAD: { order: 1, rules: [{ when: { field: 'query.type', op: 'eq', value: 'TXT' }, actions: [action] }] } })),
  ];
  for (const bad of invalid) {
    await setup({ DNS_UPSTREAMS: sources, DNS_RULE_A: group([fixed, { type: 'return' }]), ...bad });
    assert.equal((await dns(await post())).flags & 15, 2, JSON.stringify(bad));
    assert.equal(calls.length, 0);
    assert.ok(logs.join('').includes('INVALID_CONFIG'), logs.join(''));
    assert.ok(!logs.join('').includes('secret-token'));
  }
});

test('Native lastAction results distinguish an optional failed request from a retained answer', async () => {
  const steps = [
    { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue' },
    { if: 'input.lastAction.success == false && input.lastAction.code == "UPSTREAM_INVALID" && input.response.rcode == 0',
      then: [{ library: 'dns', operation: 'query', input: { upstream: 'backup' } }] },
    { if: 'input.lastAction.success == true', then: [{ library: 'dns', operation: 'setTtl', input: { ttl: 27 } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) }, async request => {
    if (new URL(request.url).hostname === 'primary.test') throw new Error('private raw connection failure');
    return new Response(responseWire(new Uint8Array(await request.arrayBuffer())), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  const result = await dns(await post());
  assert.deepEqual(result.records[0].data, [192, 0, 2, 9]);
  assert.equal(result.records[0].ttl, 27);
  assert.deepEqual(calls.map(call => new URL(call.url).hostname), ['primary.test', 'backup.test']);
  assert.ok(logs.join('').includes('UPSTREAM_INVALID'));
  assert.ok(logs.join('').includes('rolled_back_continue'));
  assert.ok(!logs.join('').includes('private raw'));
});

test('Native lastAction failure state is fresh for every request and later success updates it', async () => {
  const steps = [
    { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue' },
    { if: 'input.lastAction.success == false', then: [{ library: 'dns', operation: 'setTtl', input: { ttl: 29 } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) }, async () => { throw new Error('private error'); });
  for (let i = 0; i < 3; i++) {
    const result = await dns(await post());
    assert.equal(result.records[0].ttl, 29);
    assert.equal(result.questions[0].name, 'example.com');
  }
  assert.equal(calls.length, 3);
  assert.equal(logs.join('').split('"code":"UPSTREAM_INVALID"').length - 1, 3);
});

test('Native lastAction failure survives DNS rollback and can guide a subsequent successful edit', async () => {
  const steps = [
    { library: 'dns', operation: 'answer', input: { records: [nativeHttpRecord] } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue' },
    { if: 'input.lastAction.success == false && input.response.rcode == 0',
      then: [{ library: 'dns', operation: 'setTtl', input: { ttl: 31 } }] },
  ];
  await setup({ DNS_CONFIG: nativeHttpMulti(nativeNamedUpstreams, steps) }, async () => { throw new Error('private failure'); });
  const result = await dns(await post());
  assert.equal(result.records[0].ttl, 31); assert.equal(result.records.length, 1); assert.equal(calls.length, 1);
  assert.ok(logs.join('').includes('rolled_back_continue'));
});

test('invalid Native lastAction predicates in unreachable branches are rejected before requests', async () => {
  for (const predicate of [
    'input.lastAction.success == "false"',
    'input.lastAction.step < -1',
    'input.lastAction.code < 1',
    'input.lastAction.message == "private"',
    'input.lastAction.location == "private"',
  ]) {
    const config = nativeHttpMulti(nativeNamedUpstreams, [
      { if: predicate, then: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }] },
    ]);
    await setup({ DNS_CONFIG: config });
    assert.equal((await dns(await post())).flags & 15, 2); assert.equal(calls.length, 0);
    assert.ok(!logs.join('').includes('private'));
  }
});

test('an unused unsupported DNS transport rejects the Native configuration before source access', async () => {
  const config = nativeHttpPlan([{ library: 'dns', operation: 'query', input: { upstream: 'default' } }], {
    dns: { upstreams: {
      default: { transport: 'https', url: 'https://resolver.test/private?token=secret-token' },
      unused: { transport: 'tls', address: 'private.example', serverName: 'private-identity.example' },
    } },
  });
  await setup({ DNS_CONFIG: config });
  const result = await dns(await post());
  assert.equal(result.flags & 15, 2);
  assert.equal(result.records.length, 0);
  assert.equal(calls.length, 0);
  assert.ok(logs.join('').includes('INVALID_CONFIG'));
  assert.ok(!logs.join('').includes('private-identity.example'));
  assert.ok(!logs.join('').includes('secret-token'));
});

const nativePlan = steps => JSON.stringify({ version: 1, steps: [...steps, { end: 'return' }] });
const nativeAnswer = record => nativePlan([{ library: 'dns', operation: 'answer', input: { records: [record] } }]);
const nativeQuery = (upstream, steps = [{ library: 'dns', operation: 'query', input: { upstream: 'default' } }]) => JSON.stringify({
  version: 1,
  resources: { dns: { upstreams: { default: upstream } } },
  steps: [...steps, { end: 'return' }],
});
const nativeRecord = { name: 'example.com', type: 'A', class: 1, ttl: 60, rdata: { A: { addr: '192.0.2.1' } } };

test('Native DNS_CONFIG serves the complete HTTP wire endpoint for GET and POST', async () => {
  await setup({ DNS_CONFIG: nativeAnswer(nativeRecord) });
  for (const response of [
    await post(),
    await mf.dispatchFetch('https://doh.test/dns-query?dns=' + Buffer.from(query()).toString('base64url')),
  ]) {
    const result = await dns(response);
    assert.equal(result.id, 0x4242);
    assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]);
    assert.deepEqual(result.records.map(rr => [rr.name, rr.type, rr.ttl, rr.data]), [['example.com', 1, 60, [192, 0, 2, 1]]]);
  }
  assert.equal(calls.length, 0);
});

test('Native DNS_CONFIG query uses controlled HTTPS and rewrites only the upstream query', async () => {
  let sent;
  await setup({ DNS_CONFIG: nativeQuery({ transport: 'https', url: 'https://resolver.test/native-query' }, [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'alias.example', queryType: 'AAAA' } },
    { library: 'dns', operation: 'query', input: { upstream: 'default' } },
  ]) }, async request => {
    const wire = new Uint8Array(await request.arrayBuffer());
    sent = decode(wire);
    return new Response(responseWire(wire, {
      records: [{ name: 'alias.example', type: 28, ttl: 60, data: [32, 1, 13, 184, ...Array(11).fill(0), 1] }],
    }), { headers: { 'Content-Type': 'application/dns-message' } });
  });
  const result = await dns(await post());
  assert.ok(sent, JSON.stringify({ rcode: result.flags & 15, calls, logs: logs.join('') }));
  assert.deepEqual(sent.questions, [{ name: 'alias.example', type: 28, class: 1 }]);
  assert.deepEqual(result.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(result.records.map(rr => [rr.name, rr.type]), [['alias.example', 28]]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://resolver.test/native-query');
});

test('Native DNS_CONFIG is used by opt-in DNS JSON GET', async () => {
  await setup({ DNS_JSON: true, DNS_CONFIG: nativeAnswer(nativeRecord) });
  const response = await mf.dispatchFetch('https://doh.test/dns-query?name=example.com&type=A&cd=true');
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'application/dns-json');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  const result = await response.json();
  assert.equal(result.Status, 0);
  assert.deepEqual(result.Question, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(result.Answer.map(rr => [rr.name, rr.type, rr.TTL, rr.data]), [['example.com', 1, 60, '192.0.2.1']]);
  assert.equal(calls.length, 0);
});

test('Native legacy DNS rule and upstream bindings are rejected instead of silently ignored', async () => {
  for (const legacy of [
    { DNS_RULE_FIXED: JSON.stringify(group([fixed])) },
    { DNS_UPSTREAMS: JSON.stringify(source('https://resolver.test/legacy')) },
  ]) {
    await setup({ DNS_CONFIG: nativeAnswer(nativeRecord), ...legacy });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2);
    assert.deepEqual(result.records, []);
    assert.equal(calls.length, 0);
  }
});

test('Native data URL secrets are narrowly injected only when explicitly referenced', async () => {
  const config = JSON.stringify({
    version: 1,
    resources: { native: { domainLists: { selected: { kind: 'remote', urlSecret: 'DNS_LIST_URL', format: 'text', cacheTtl: 60 } } } },
    steps: [
      { data: 'loadList', input: { type: 'domain', name: 'selected' } },
      { library: 'dns', operation: 'answer', input: { records: [nativeRecord] } },
      { end: 'return' },
    ],
  });
  await setup({ DNS_CONFIG: config, DNS_LIST_URL: 'https://lists.test/selected?token=private-token' }, async request => {
    assert.equal(request.url, 'https://lists.test/selected?token=private-token');
    return new Response('example.com\n', { headers: { 'Content-Type': 'text/plain' } });
  });
  const result = await dns(await post());
  assert.equal(result.records[0].data.join('.'), '192.0.2.1');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://lists.test/selected?token=private-token');

  await setup({ DNS_CONFIG: config.replaceAll('DNS_LIST_URL', 'DNS_RULE_PRIVATE'), DNS_RULE_PRIVATE: 'https://lists.test/legacy' });
  assert.equal((await dns(await post())).flags & 15, 2);
  assert.equal(calls.length, 0);
});
test('Native malformed, absent, and preflight-invalid DNS_CONFIG fails before upstream access', async () => {
  for (const DNS_CONFIG of [undefined, '{not-json', JSON.stringify({ version: 1, steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'default' } },
    { library: 'dns', operation: 'notRegistered', input: {} }, { end: 'return' },
  ], resources: { dns: { upstreams: { default: { transport: 'https', url: 'https://resolver.test/private' } } } } })]) {
    await setup({ ...(DNS_CONFIG === undefined ? {} : { DNS_CONFIG }) });
    const result = await dns(await post());
    assert.equal(result.flags & 15, 2);
    assert.deepEqual(result.records, []);
    assert.equal(calls.length, 0);
  }
});

test('Native DoH retains configured paths and the keyed route boundary', async () => {
  await setup({ DNS_CONFIG: nativeAnswer(nativeRecord), DNS_PATHS: ['/v1/q'], DNS_PATH_KEY: 'private-key' });
  assert.equal((await dns(await post('https://doh.test/private-key/v1/q'))).records[0].ttl, 60);
  for (const url of ['https://doh.test/v1/q', 'https://doh.test/private-key/dns-query']) assert.equal((await post(url)).status, 404);
  assert.equal(calls.length, 0);
});

test('Native trusted context reaches validation and is never taken from request JSON', async () => {
  await setup({ DNS_CONFIG: nativeAnswer(nativeRecord) }, undefined, true);
  const invalid = await dns(await post(undefined, query(), { 'x-test-context': '{"client":{"asn":"fake"}}' }));
  assert.equal(invalid.flags & 15, 2);
  const valid = await dns(await post(undefined, query(), { 'x-test-context': '{"client":{"ip":"203.0.113.9","asn":64512},"edge":{"colo":"TST"}}' }));
  assert.equal(valid.records[0].ttl, 60);
  assert.equal(calls.length, 0);
});

test('Native trusted caller cancellation aborts a pending upstream request', async () => {
  await setup({ DNS_CONFIG: nativeQuery({ transport: 'https', url: 'https://resolver.test/cancellable' }) }, request => new Promise((_, reject) => {
    const abort = () => reject(new Error('controlled cancellation'));
    if (request.signal.aborted) abort();
    else request.signal.addEventListener('abort', abort, { once: true });
  }), true);
  const result = await dns(await post(undefined, query(), { 'x-test-cancel': 'true' }));
  assert.equal(result.flags & 15, 2);
  assert.equal(calls.length, 1);
});
