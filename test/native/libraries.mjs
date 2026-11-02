import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare } from 'miniflare';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import path from 'node:path';
import { rm } from 'node:fs/promises';
import { generateRegistry } from '../../scripts/build-libraries.mjs';
import { createReporter, RuleError } from '../../src/rules/errors.js';
import { query, decode, responseWire } from '../helpers/dns-wire.mjs';
const root = fileURLToPath(new URL('../../', import.meta.url));
const testRegistry = path.join(root, 'test/native/.generated-libraries.js');
await generateRegistry({ projectRoot: root, outputFile: testRegistry, libraryRoots: [path.join(root, 'lib'), path.join(root, 'test/native/fixtures')] });
const bundle = await build({ entryPoints: [path.join(root, 'test/native/worker.js')], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/native/bundle.js'),
  plugins: [{ name: 'wasm-external', setup(build) { build.onResolve({ filter: /.wasm$/ }, args => ({ path: '../../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true })); } }],
});
const mf = new Miniflare({ modules: true, modulesRoot: root, scriptPath: `${root}/test/native/bundle.js`, script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('Native execution must not access the network'); },
});
after(async () => { await mf.dispose(); await rm(testRegistry, { force: true }); });
async function execute(config, wire = query(), options = {}) { const response = await mf.dispatchFetch('https://native.test/', { method: 'POST', body: JSON.stringify({ query: [...wire], config, options }) }); return { status: response.status, ...await response.json() }; }
async function executePrepared(config, wire = query(), options = {}) { const response = await mf.dispatchFetch('https://native.test/', { method: 'POST', body: JSON.stringify({ query: [...wire], config, options, preparedCandidateProbe: true }) }); return { status: response.status, ...await response.json() }; }
function ecsWire({ family = 1, source = 24, scope = 0, address = [192, 0, 2], duplicate = false, truncate = false } = {}) {
  let data = [family >>> 8, family & 255, source, scope, ...address];
  if (truncate) data = data.slice(0, -1);
  const option = [0, 8, 0, data.length, ...data];
  const options = duplicate ? [...option, ...option] : option;
  return Uint8Array.from([...query().slice(0, 10), 0, 1, ...query().slice(12), 0, 41, 4, 208, 0, 0, 0, 0, options.length >>> 8, options.length & 255, ...options]);
}

test('public failure reporter preserves only a bounded nested Native step path', () => {
  const events = [];
  const report = createReporter({ requestId: 'native-path-test', onEvent: event => events.push(event) });
  report(new RuleError('UPSTREAM_TIMEOUT', 'https://secret.invalid/token must not escape', { steps: [0, 2, 1], source: 'https://secret.invalid/token' }), 'dns.query', true);
  assert.deepEqual(events[0].location.steps, [0, 2, 1]);
  assert.equal(events[0].location.source, undefined);
  const libraryFailure = Object.assign(new Error('https://secret.invalid/path'), { code: 'DATA_VALUE_UNAVAILABLE' });
  report(libraryFailure, 'native.matchDomain', true);
  assert.equal(events[1].code, 'DATA_VALUE_UNAVAILABLE');
  assert.equal(events[1].message, 'A referenced Native data value is unavailable.');
  const unknownFailure = Object.assign(new Error('password=must-not-escape'), { code: 'password=must-not-escape' });
  report(unknownFailure, 'native.matchDomain', false);
  assert.equal(events[2].code, 'INVALID_STATE');
  assert.doesNotMatch(JSON.stringify(events), /secret|password|https:\/\//i);
});
test('Native executes a versioned DNS answer plan as a correlated wire response', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'dns', operation: 'answer', input: { records: [
    { name: 'example.com', type: 'A', class: 1, ttl: 60, rdata: { A: { addr: '192.0.2.7' } } },
  ] } }, { end: 'return' }] });
  assert.equal(result.status, 200);
  assert.deepEqual(decode(Uint8Array.from(result.response)), { id: 0x4242, flags: 0x8110, questions: [{ name: 'example.com', type: 1, class: 1 }], records: [{ name: 'example.com', type: 1, ttl: 60, section: 0, data: [192, 0, 2, 7] }] });
});

test('DNS prepared candidate tokens reject cross-state, cross-transaction, and replay use while snapshotting candidate values', async () => {
  const response = await mf.dispatchFetch('https://native.test/candidate-evidence', { method: 'POST', body: JSON.stringify({ candidateEvidenceProbe: true, query: [...query()] }) });
  const result = await response.json();
  assert.equal(response.status, 200);
  assert.equal(result.wrongStateRejected, true);
  assert.equal(result.wrongTransactionRejected, true);
  assert.equal(result.replayRejected, true);
  assert.equal(result.semanticCandidateRejected, true);
  assert.equal(result.committedAnswerCount, 0);
  assert.equal(result.evidenceFrozen, true);
});

test('prepared candidate versions are reused across consecutive edits without a second session prepare', async () => {
  const result = await executePrepared({ version: 1, steps: [
    { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 10, rdata: { A: { addr: '192.0.2.1' } } }] } },
    { library: 'sample', operation: 'preparedEdit', input: { ttl: 41 } },
    { library: 'sample', operation: 'preparedEdit', input: { ttl: 42 } },
  ] });
  assert.equal(result.status, 200, JSON.stringify(result));
  assert.equal(result.prepareCount, 3, 'one prepare for answer plus one producer-side prepare for each edit');
  assert.equal(result.wireReused, true, 'the final committed wire is the last prepared producer wire, without a second session encode');
  assert.equal(decode(Uint8Array.from(result.response)).records[0].ttl, 42);
});

test('real DNS answer and consecutive RRset edits reuse producer-prepared wire through finalization', async () => {
  const result = await executePrepared({ version: 1, steps: [
    { library: 'dns', operation: 'answer', input: { records: [
      { name: 'example.com', type: 'A', ttl: 10, rdata: { A: { addr: '192.0.2.1' } } },
      { name: 'example.com', type: 'AAAA', ttl: 20, rdata: { Aaaa: { addr: '2001:db8::1' } } },
    ] } },
    { library: 'dns', operation: 'setTtl', input: { ttl: 41, where: 'input.item.type == 1' } },
    { library: 'dns', operation: 'setRecordName', input: { name: 'renamed.example', where: 'input.item.type == 28' } },
  ] });
  assert.equal(result.status, 200, JSON.stringify(result));
  assert.equal(result.prepareCount, 3, 'answer and both real DNS edits prepare exactly one evidence token each');
  assert.equal(result.wireReused, true, 'the final committed DNS edit wire reaches finish without another session encode');
  assert.deepEqual(decode(Uint8Array.from(result.response)).records.map(record => [record.name, record.type, record.ttl]), [
    ['example.com', 1, 41], ['renamed.example', 28, 20],
  ]);
});

test('prepared candidate versions apply exact RRset invalidation once before commit', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns' } } } };
  const signature = (covered) => ({ name: 'example.com', type: 46, ttl: 60, data: [covered >>> 8, covered & 255, 8, 1, 0, 0, 0, 60, 0, 0, 0, 10, 0, 0, 0, 1, 0, 1, 0, 1, 65] });
  const signedReply = responseWire(query(), { flags: 0x81b0, records: [
    { name: 'example.com', type: 1, ttl: 10, data: [192, 0, 2, 1] }, signature(1),
    { name: 'example.com', type: 16, ttl: 10, data: [1, 120] }, signature(16),
  ] });
  const result = await executePrepared({ version: 1, resources, steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
    { library: 'sample', operation: 'preparedEdit', input: { ttl: 41 } },
  ] }, query(), { upstreamResponse: [...signedReply] });
  assert.equal(result.status, 200, JSON.stringify(result));
  const packet = decode(Uint8Array.from(result.response));
  assert.equal(packet.flags & 0x20, 0);
  assert.deepEqual(packet.records.filter(record => record.type === 46).map(record => record.data.slice(0, 2)), [[0, 16]]);
});

test('Native preflights every step before executing any step', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'dns', operation: 'answer', input: { records: [] } }, { library: 'missing', operation: 'answer', input: {} }, { end: 'return' }] });
  assert.equal(result.status, 400);
  assert.match(result.error, /invalid or unsupported rule configuration/i);
});

test('explicit null Native defaults fail preflight before any upstream request', async () => {
  const dns = { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns' } } };
  const queryStep = { library: 'dns', operation: 'query', input: { upstream: 'primary' } };
  for (const config of [
    { version: 1, resources: null, steps: [queryStep] },
    { version: 1, resources: { dns: null }, steps: [queryStep] },
    { version: 1, resources: { dns, native: null }, steps: [queryStep] },
    { version: 1, resources: { dns }, steps: [{ if: 'false', then: [], exports: null }, queryStep] },
  ]) {
    const result = await execute(config);
    assert.equal(result.status, 400);
    assert.ok(['INVALID_CONFIG', 'DATA_CONFIG_INVALID'].includes(result.events[0].code), result.events[0].code);
    assert.equal(result.calls.https, 0);
  }
});

test('a separately declared sample library is discovered and its private helper is not callable', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'sample', operation: 'emptyAnswer', input: {} }] });
  assert.equal(result.status, 200);
  assert.deepEqual(decode(Uint8Array.from(result.response)).records, []);
  const hidden = await execute({ version: 1, steps: [{ library: 'sample', operation: 'makeEmptyAnswer', input: {} }] });
  assert.equal(hidden.status, 400);
  assert.match(hidden.error, /invalid or unsupported rule configuration/i);
});

test('answer-only plans reject malformed, duplicate, scoped, and unsupported incoming ECS before actions', async () => {
  const plan = { version: 1, steps: [{ library: 'dns', operation: 'answer', input: { records: [] } }] };
  for (const wire of [
    ecsWire({ scope: 1 }),
    ecsWire({ duplicate: true }),
    ecsWire({ truncate: true }),
    ecsWire({ family: 3 }),
  ]) {
    const result = await execute(plan, wire);
    assert.equal(result.status, 400);
    assert.equal(result.calls.https, 0);
    assert.equal(result.calls.tcp, 0);
    assert.equal(result.events[0].code, 'INVALID_QUERY');
  }
});
test('candidate query commits revalidate ECS and roll back scoped ECS mutations', async () => {
  const record = { name: 'example.com', type: 'A', ttl: 17, rdata: { A: { addr: '192.0.2.3' } } };
  const result = await execute({ version: 1, steps: [
    { library: 'dns', operation: 'answer', input: { records: [record] } },
    { library: 'sample', operation: 'injectScopedEcs', input: {}, onError: 'continue' },
  ] });
  assert.equal(result.status, 200, result.error);
  assert.deepEqual(decode(Uint8Array.from(result.response)).records, [{ name: 'example.com', type: 1, ttl: 17, section: 0, data: [192, 0, 2, 3] }]);
  assert.equal(result.events[0].code, 'INVALID_QUERY');
  assert.deepEqual(result.events[0].location.steps, [1]);
});
test('DNS answer uses the current query at execution while preserving original response identity and clearing AD', async () => {
  const wire = query();
  wire[3] |= 0x20;
  const result = await execute({ version: 1, steps: [
    { library: 'sample', operation: 'renameQuery', input: { name: 'rewritten.example' } },
    { library: 'dns', operation: 'answer', input: { records: [
      { name: { from: 'query.name' }, type: 'A', ttl: 30, rdata: { A: { addr: '192.0.2.8' } } },
    ] } },
  ] }, wire);
  assert.equal(result.status, 200);
  const packet = decode(Uint8Array.from(result.response));
  assert.deepEqual(packet.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.equal(packet.flags & 0x20, 0);
  assert.deepEqual(packet.records, [{ name: 'rewritten.example', type: 1, ttl: 30, section: 0, data: [192, 0, 2, 8] }]);
});

test('generated Native registry dispatches all six DNS records operations', async () => {
  const record = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.7' } } };
  const cases = [
    ['addRecords', { records: [{ ...record, ttl: 31 }] }],
    ['removeRecords', { where: 'input.item.type == 1' }],
    ['replaceRecords', { where: 'input.item.type == 1', records: [{ ...record, ttl: 31 }] }],
    ['setTtl', { ttl: 15 }],
    ['setRecordName', { name: 'renamed.example', where: 'input.item.type == 1' }],
    ['rewriteQuery', { name: 'rewritten.example' }],
  ];
  for (const [operation, input] of cases) {
    const result = await execute({ version: 1, steps: [
      { library: 'dns', operation: 'answer', input: { records: [record] } },
      { library: 'dns', operation, input },
    ] });
    assert.equal(result.status, 200, `${operation}: ${result.error}`);
  }
});

test('Worker cache reads report bounded-body overflow as RESOURCE_LIMIT', async () => {
  const response = await mf.dispatchFetch('https://native.test/cache-probe', { method: 'POST', body: JSON.stringify({ cacheReadLimitProbe: true }) });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { code: 'RESOURCE_LIMIT' });
});
test('DNS answer enforces resource limits before returning a candidate', async () => {
  const record = { name: 'example.com', type: 'A', ttl: 1, rdata: { A: { addr: '192.0.2.4' } } };
  const result = await execute({ version: 1, steps: [{ library: 'dns', operation: 'answer', input: { records: [record, record] } }] }, query(), { limits: { maxRecords: 1 } });
  assert.equal(result.status, 400);
  assert.equal(result.events[0].code, 'RESOURCE_LIMIT');
});

test('oversized, deep, and cyclic library values fail atomically before candidate commit', async () => {
  const record = { name: 'example.com', type: 'A', ttl: 17, rdata: { A: { addr: '192.0.2.3' } } };
  for (const kind of ['cycle', 'deep', 'large']) {
    const result = await execute({ version: 1, steps: [
      { library: 'dns', operation: 'answer', input: { records: [record] } },
      { library: 'sample', operation: 'badValue', input: { kind }, as: 'bad', onError: 'continue' },
    ] });
    assert.equal(result.status, 200, `${kind}: ${result.error}`);
    assert.deepEqual(decode(Uint8Array.from(result.response)).records, [{ name: 'example.com', type: 1, ttl: 17, section: 0, data: [192, 0, 2, 3] }]);
    if (kind !== 'cycle') assert.equal(result.events.at(-1).code, 'RESOURCE_LIMIT');
  }
});
test('Native libraries cannot mutate a session view before failing', async () => {
  const response = await mf.dispatchFetch('https://native.test/', { method: 'POST', body: JSON.stringify({
    query: [...query()], mutateView: true,
    config: { version: 1, steps: [{ library: 'sample', operation: 'mutateViewThenThrow', input: {} }] },
  }) });
  const result = await response.json();
  assert.equal(response.status, 400);
  assert.equal(result.stateQuery, 'example.com');
});

test('dns.query uses an explicitly named HTTPS upstream through injected ports', async () => {
  const wire = query();
  const upstreamWire = responseWire(wire, { records: [{ name: 'example.com', type: 1, ttl: 42, data: [192, 0, 2, 43] }] });
  const result = await execute({ version: 1, resources: { dns: { upstreams: { explicit: { transport: 'https', url: 'https://resolver.test/dns-query' } } } }, steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'explicit' } },
  ] }, wire, { upstreamResponse: [...upstreamWire] });
  assert.equal(result.status, 200, JSON.stringify(result));
  assert.deepEqual(decode(Uint8Array.from(result.response)).records, [{ name: 'example.com', type: 1, ttl: 42, section: 0, data: [192, 0, 2, 43] }]);
  assert.deepEqual(result.calls, { https: 1, tcp: 0, target: 'https://resolver.test/dns-query', cancelled: 0 });
});

test('dns.query uses an explicitly named TCP upstream and consumes one shared network allowance', async () => {
  const wire = query();
  const upstreamWire = responseWire(wire, { records: [{ name: 'example.com', type: 1, ttl: 39, data: [192, 0, 2, 44] }] });
  const config = { version: 1, resources: { dns: { upstreams: { resolver: { transport: 'tcp', address: '192.0.2.53', port: 5353 } } } }, steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'resolver' } },
  ] };
  const one = await execute(config, wire, { upstreamResponse: [...upstreamWire] });
  assert.equal(one.status, 200, JSON.stringify(one));
  assert.deepEqual(one.calls, { https: 0, tcp: 1, target: { transport: 'tcp', address: '192.0.2.53', port: 5353 }, cancelled: 0 });
  const exhausted = await execute({ ...config, steps: [...config.steps, ...config.steps] }, wire, { upstreamResponse: [...upstreamWire], limits: { maxNetworkRequests: 1 } });
  assert.equal(exhausted.status, 400);
  assert.equal(exhausted.calls.tcp, 1);
  assert.match(exhausted.error, /resource limit exceeded/i);
});

test('all configured DNS upstreams are validated even when unreferenced and initialization stays offline', async () => {
  const answer = { version: 1, resources: { dns: { upstreams: { default: { transport: 'https', url: 'https://resolver.test/dns' } } } }, steps: [{ library: 'sample', operation: 'emptyAnswer', input: {} }] };
  const result = await execute(answer);
  assert.equal(result.status, 200);
  assert.deepEqual(result.calls, { https: 0, tcp: 0, target: null, cancelled: 0 });
  for (const upstream of [
    { transport: 'dot', address: 'resolver.test', port: 853 },
    { transport: 'tcp', address: 'bad host', port: 53 },
    { transport: 'tcp', address: '192.0.2.53', port: 65536 },
    { transport: 'https', url: 'http://resolver.test/dns' },
    { transport: 'https', url: 'https://user:secret@resolver.test/dns' },
  ]) {
    const invalid = await execute({ ...answer, resources: { dns: { upstreams: { unused: upstream } } } });
    assert.equal(invalid.status, 400, JSON.stringify(upstream));
    assert.deepEqual(invalid.calls, { https: 0, tcp: 0, target: null, cancelled: 0 });
  }
});

test('unresolved upstream names fail preflight without network access', async () => {
  const result = await execute({ version: 1, resources: { dns: { upstreams: {} } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'missing' } }] });
  assert.equal(result.status, 400);
  assert.deepEqual(result.calls, { https: 0, tcp: 0, target: null, cancelled: 0 });
});

test('declared dependencies can resolve prepared resources during generic preflight', async () => {
  const resources = { dns: { upstreams: { source: { transport: 'https', url: 'https://resolver.test/dns' } } } };
  const valid = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { library: 'sample', operation: 'checkUpstream', input: { upstream: 'source' } },
  ] });
  assert.equal(valid.status, 200, valid.error);
  const missing = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { library: 'sample', operation: 'checkUpstream', input: { upstream: 'missing' } },
  ] });
  assert.equal(missing.status, 400);
  assert.match(missing.error, /invalid or unsupported rule configuration/i);
  assert.deepEqual(missing.calls, { https: 0, tcp: 0, target: null, cancelled: 0 });
});

test('Native result aliases flow through CEL branches and explicit exports only', async () => {
  const resources = { dns: { upstreams: {
    primary: { transport: 'https', url: 'https://primary.test/dns' },
    backup: { transport: 'https', url: 'https://backup.test/dns' },
  } } };
  const plan = { version: 1, resources, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'seed' },
    { if: 'input.results.seed.upstream == "primary"', then: [
      { library: 'sample', operation: 'checkUpstream', input: { upstream: { ref: 'results.seed.upstream' } }, as: 'choice' },
    ], else: [
      { library: 'sample', operation: 'checkUpstream', input: { upstream: 'backup' }, as: 'choice' },
    ], exports: ['choice'] },
    { library: 'sample', operation: 'checkUpstream', input: { upstream: { ref: 'results.choice.upstream' } } },
  ] };
  const result = await execute(plan);
  assert.equal(result.status, 200, result.error);
  assert.deepEqual(decode(Uint8Array.from(result.response)).records, []);
});

test('Native blocks reject shadowing, unexported reads, incomplete exports, and forward references', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://primary.test/dns' } } } };
  const start = { library: 'dns', operation: 'answer', input: { records: [] } };
  const cases = [
    [{ library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'seed' }, { if: 'true', then: [{ library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'seed' }] }],
    [{ if: 'true', then: [{ library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'private' }] }, { library: 'sample', operation: 'checkUpstream', input: { upstream: { ref: 'results.private.upstream' } } }],
    [{ if: 'true', then: [{ library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'choice' }], else: [], exports: ['choice'] }],
    [{ if: 'false', then: [{ library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'maybe', onError: 'continue' }], else: [{ library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'maybe', onError: 'continue' }], exports: ['maybe'] }],
    [{ library: 'sample', operation: 'checkUpstream', input: { upstream: { ref: 'results.later.upstream' } } }, { library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'later' }],
  ];
  for (const middle of cases) {
    const result = await execute({ version: 1, resources, steps: [start, ...middle] });
    assert.equal(result.status, 400);
    assert.equal(result.calls.https, 0);
  }
});

test('dynamic result references cannot bypass preflight of static fields in unreachable branches', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://primary.test/dns' } } } };
  const response = responseWire(query(), { records: [{ name: 'example.com', type: 1, ttl: 45, data: [192, 0, 2, 7] }] });
  const prefix = [
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
    { library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'seed' },
  ];
  const invalidStaticField = await execute({ version: 1, resources, steps: [...prefix, { if: 'false', then: [
    { library: 'sample', operation: 'checkUpstream', input: { upstream: { ref: 'results.seed.upstream' }, bogus: 'https://must-not-leak.invalid/' } },
  ] }] }, query(), { upstreamResponse: [...response] });
  assert.equal(invalidStaticField.status, 400);
  assert.equal(invalidStaticField.calls.https, 0, 'static invalid fields are rejected before the valid prefix query executes');
  const invalidTtl = await execute({ version: 1, resources, steps: [...prefix, { if: 'false', then: [
    { library: 'dns', operation: 'answer', input: { records: [{ name: { ref: 'results.seed.upstream' }, type: 'A', ttl: 4294967296, rdata: { A: { addr: '192.0.2.9' } } }] } },
  ] }] }, query(), { upstreamResponse: [...response] });
  assert.equal(invalidTtl.status, 400);
  assert.equal(invalidTtl.calls.https, 0, 'static TTL errors are rejected before the valid prefix query executes');
  const invalidUpstream = await execute({ version: 1, resources, steps: [...prefix, { if: 'false', then: [
    { library: 'dns', operation: 'query', input: { upstream: 'missing' } },
  ] }] }, query(), { upstreamResponse: [...response] });
  assert.equal(invalidUpstream.status, 400);
  assert.equal(invalidUpstream.calls.https, 0, 'static upstream references are checked before the valid prefix query executes');
});
test('CEL result references are scope-checked during full preflight even under has and unreachable branches', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://primary.test/dns' } } } };
  const wire = responseWire(query(), { records: [{ name: 'example.com', type: 1, ttl: 45, data: [192, 0, 2, 7] }] });
  for (const condition of [
    'has(input.results.private)',
    'input.results["later"] == true',
  ]) {
    const result = await execute({ version: 1, resources, steps: [
      { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
      { if: 'false', then: [{ if: condition, then: [] }] },
      { library: 'sample', operation: 'checkUpstream', input: { upstream: 'primary' }, as: 'later' },
    ] }, query(), { upstreamResponse: [...wire] });
    assert.equal(result.status, 400);
    assert.equal(result.events[0].code, 'INVALID_CONFIG');
    assert.deepEqual(result.events[0].location.steps, [1, 0, 0]);
    assert.equal(result.calls.https, 0);
  }
});
test('uncoded preflight failures become INVALID_CONFIG with exact step paths before ports run', async () => {
  const invalidRecord = await execute({ version: 1, steps: [
    { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: 'not-an-ip' } } }] } },
  ] });
  assert.equal(invalidRecord.status, 400);
  assert.equal(invalidRecord.events[0].code, 'INVALID_CONFIG');
  assert.deepEqual(invalidRecord.events[0].location.steps, [0]);
  assert.deepEqual(invalidRecord.calls, { https: 0, tcp: 0, target: null, cancelled: 0 });

  const invalidCondition = await execute({ version: 1, steps: [
    { if: 'input.name.matches(".*")', then: [{ library: 'dns', operation: 'answer', input: { records: [] } }] },
  ] });
  assert.equal(invalidCondition.status, 400);
  assert.equal(invalidCondition.events[0].code, 'INVALID_CONFIG');
  assert.deepEqual(invalidCondition.events[0].location.steps, [0]);
  assert.deepEqual(invalidCondition.calls, { https: 0, tcp: 0, target: null, cancelled: 0 });
});
test('runtime CEL work limits are resource errors while static CEL limits are configuration errors', async () => {
  const answer = { library: 'dns', operation: 'answer', input: { records: [] } };
  const runtime = await execute({ version: 1, steps: [answer, { if: 'input.query.rcode == 0', then: [] }] }, query(), { limits: { maxConditionSteps: 1 } });
  assert.equal(runtime.status, 400);
  assert.equal(runtime.events[0].code, 'RESOURCE_LIMIT');
  assert.deepEqual(runtime.events[0].location.steps, [1]);
  const staticFailure = await execute({ version: 1, steps: [answer, { if: 'input.query.rcode == 0', then: [] }] }, query(), { limits: { maxConditionNodes: 1 } });
  assert.equal(staticFailure.status, 400);
  assert.equal(staticFailure.events[0].code, 'INVALID_CONFIG');
  assert.deepEqual(staticFailure.events[0].location.steps, [1]);
});
test('nested return terminates execution but the whole tree is still preflighted', async () => {
  const result = await execute({ version: 1, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { if: 'true', then: [{ end: 'return' }] },
    { library: 'dns', operation: 'missingOperation', input: {} },
  ] });
  assert.equal(result.status, 400);
  assert.equal(result.calls.https, 0);
});

test('optional upstream failures roll back candidates and update input.lastAction separately', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://primary.test/dns' } } } };
  const before = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } };
  const after = { name: 'example.com', type: 'A', ttl: 13, rdata: { A: { addr: '192.0.2.2' } } };
  const result = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'answer', input: { records: [before] } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue', as: 'failedQuery' },
    { if: 'input.lastAction.success == false && input.lastAction.code == "UPSTREAM_TIMEOUT" && has(input.results.failedQuery) == false', then: [
      { library: 'dns', operation: 'answer', input: { records: [after] } },
    ] },
  ] }, query(), { hang: true, limits: { upstreamTimeoutMs: 5, maxExecutionTimeMs: 1000 } });
  assert.equal(result.status, 200, result.error);
  assert.equal(result.calls.https, 1);
  assert.deepEqual(decode(Uint8Array.from(result.response)).records, [{ name: 'example.com', type: 1, ttl: 13, section: 0, data: [192, 0, 2, 2] }]);
});

test('optional failure does not produce an alias and cannot suppress fatal shared budget exhaustion', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://primary.test/dns' } } } };
  const missing = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue', as: 'failed' },
    { library: 'sample', operation: 'checkUpstream', input: { upstream: { ref: 'results.failed.upstream' } } },
  ] }, query(), { hang: true, limits: { upstreamTimeoutMs: 5, maxExecutionTimeMs: 1000 } });
  assert.equal(missing.status, 400);
  assert.equal(missing.events.at(-1).code, 'NATIVE_RESULT_MISSING');
  const response = responseWire(query(), { records: [{ name: 'example.com', type: 1, ttl: 45, data: [192, 0, 2, 7] }] });
  const fatal = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' }, onError: 'continue' },
  ] }, query(), { upstreamResponse: [...response], limits: { maxNetworkRequests: 1 } });
  assert.equal(fatal.status, 400);
  assert.match(fatal.error, /resource limit exceeded/i);
});

test('shared cumulative Native result exhaustion is fatal even on an optional action', async () => {
  const result = await execute({ version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns' } } } }, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { library: 'sample', operation: 'boundedValue', input: { size: 36000 }, as: 'first' },
    { library: 'sample', operation: 'boundedValue', input: { size: 36000 }, as: 'second', onError: 'continue' },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
  ] }, query(), { limits: { maxConfigBytes: 65536 } });
  assert.equal(result.status, 400);
  assert.equal(result.events.at(-1).code, 'RESOURCE_LIMIT');
  assert.equal(result.calls.https, 0, 'fatal shared result quota exhaustion prevents later network actions');
});

test('Native CEL receives scalar session projection and trusted context; Native data aliases share control flow', async () => {
  const resources = { native: {
    domainLists: { blocked: { kind: 'embedded', id: 'domains' } },
    ipLists: { trusted: { kind: 'inline', entries: ['192.0.2.1'] } },
    addressSources: { geo: { url: 'https://geo.fixture.invalid/lookup', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] } } },
  } };
  const result = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { data: 'matchDomain', input: { name: 'blocked', domain: { from: 'query.name' } }, as: 'matched' },
    { data: 'matchIp', input: { name: 'trusted', address: { from: 'client.ip' } }, as: 'clientMatch' },
    { data: 'enrichAddress', input: { source: 'geo', address: '192.0.2.9' }, as: 'geo' },
    { if: 'input.results.matched == true && input.results.clientMatch == true && input.results.geo.addresses["192.0.2.9"].asn == 64512 && input.query.name == "example.com" && input.original.name == "example.com" && input.query.rcode == 0 && input.original.rcode == 0 && input.response.rcode == 0 && input.client.ip == "192.0.2.1" && input.edge.colo == "SFO"', then: [{ end: 'return' }] },
  ] }, query(), {
    embedded: { domainLists: { domains: ['example.com'] }, ipLists: {} },
    addressResponse: { ip: '192.0.2.9', asn: 64512 },
    context: { client: { ip: '192.0.2.1' }, edge: { colo: 'SFO' } },
  });
  assert.equal(result.status, 200, `${result.error} ${JSON.stringify(result.events)}`);
});

test('Native data remote bindings are injected by name and execute through shared ports', async () => {
  const result = await execute({ version: 1, resources: { native: {
    domainLists: { remote: { kind: 'remote', urlSecret: 'DOMAIN_LIST_URL', format: 'text', cacheTtl: 60 } },
    ipLists: {},
  } }, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { data: 'loadList', input: { type: 'domain', name: 'remote' }, as: 'loaded' },
    { data: 'matchDomain', input: { name: 'remote', domain: { from: 'query.name' } }, as: 'matched' },
    { if: 'input.results.loaded.entries == 1 && input.results.matched == true', then: [{ end: 'return' }] },
  ] }, query(), {
    bindings: { DOMAIN_LIST_URL: 'https://lists.fixture.invalid/domains.txt' },
    dataResponse: 'example.com',
  });
  assert.equal(result.status, 200, result.error);
  assert.equal(result.calls.https, 1);
  assert.equal(result.calls.target, 'https://lists.fixture.invalid/domains.txt');
});
test('trusted request context is normalized, frozen, and rejects control characters', async () => {
  const config = { version: 1, steps: [
    { library: 'dns', operation: 'answer', input: { records: [] } },
    { library: 'sample', operation: 'checkContext', input: {} },
  ] };
  const accepted = await execute(config, query(), { context: { client: { ip: '192.0.2.1', country: 'US' }, edge: { colo: 'SFO' } } });
  assert.equal(accepted.status, 200, accepted.error);
  const rejected = await execute(config, query(), { context: { client: { country: 'US\n' }, edge: { colo: 'SFO' } } });
  assert.equal(rejected.status, 400);
});
test('single-upstream timeout is distinct from the request deadline', async () => {
  const config = { version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns' } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }] };
  const timeout = await execute(config, query(), { hang: true, limits: { upstreamTimeoutMs: 10, maxExecutionTimeMs: 1000 } });
  assert.equal(timeout.status, 400);
  assert.match(timeout.error, /upstream request timed out/i);
  assert.equal(timeout.calls.https, 1);
  const execution = await execute(config, query(), { hang: true, limits: { upstreamTimeoutMs: 1000, maxExecutionTimeMs: 10 } });
  assert.equal(execution.status, 400);
  assert.match(execution.error, /execution deadline exceeded/i);
  assert.equal(execution.calls.https, 1);
});

test('late HTTPS responses are cancelled when the upstream timeout already won', async () => {
  const config = { version: 1, resources: { dns: { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns' } } } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'primary' } }] };
  const late = await execute(config, query(), { lateResponseMs: 30, limits: { upstreamTimeoutMs: 5, maxExecutionTimeMs: 1000 } });
  assert.equal(late.status, 400);
  assert.match(late.error, /upstream request timed out/i);
  assert.equal(late.calls.cancelled, 1);
});
test('Native root cancellation reaches network requests with an unrelated caller signal and cancels late responses', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'sample', operation: 'fetchWithUnlinkedSignal', input: {} }] }, query(), {
    lateResponseMs: 30, cancelAfterMs: 5, limits: { upstreamTimeoutMs: 1000, maxExecutionTimeMs: 1000 },
  });
  assert.equal(result.status, 400);
  assert.equal(result.events[0].code, 'REQUEST_CANCELLED');
  assert.equal(result.calls.https, 1);
  assert.equal(result.calls.cancelled, 1);
});

test('Native root cancellation reaches cache reads with an unrelated caller signal', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'sample', operation: 'cacheWithUnlinkedSignal', input: {} }] }, query(), {
    lateCacheMs: 30, cancelAfterMs: 5, limits: { maxExecutionTimeMs: 1000 },
  });
  assert.equal(result.status, 400);
  assert.equal(result.events[0].code, 'REQUEST_CANCELLED');
  assert.equal(result.calls.cache, 1);
  assert.equal(result.calls.cacheCancelled, 1);
});

test('Native root cancellation reaches TCP requests with an unrelated budget signal', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'sample', operation: 'tcpWithUnlinkedBudget', input: {} }] }, query(), {
    hangTcp: true, cancelAfterMs: 5, limits: { maxExecutionTimeMs: 1000 },
  });
  assert.equal(result.status, 400);
  assert.equal(result.events[0].code, 'REQUEST_CANCELLED');
  assert.equal(result.calls.tcp, 1);
  assert.equal(result.calls.tcpCancelled, 1);
});

test('Native root cancellation closes a socket even when the operation ignores its signal', async () => {
  const result = await execute({ version: 1, steps: [{ library: 'sample', operation: 'connectAndIgnoreCancellation', input: {} }] }, query(), {
    hangConnect: true, cancelAfterMs: 5, limits: { maxExecutionTimeMs: 1000 },
  });
  assert.equal(result.status, 400);
  assert.equal(result.events[0].code, 'REQUEST_CANCELLED');
  assert.equal(result.calls.connect, 1);
  assert.equal(result.calls.connectClosed, 1);
});

test('DNS query condition projection includes EDNS extended RCODE', async () => {
  const result = await execute({ version: 1, steps: [
    { library: 'sample', operation: 'extendedRcode', input: {} },
    { if: 'input.response.rcode == 16', then: [{ end: 'return' }] },
  ] });
  assert.equal(result.status, 200, JSON.stringify(result));
});

test('query rewrite invalidates signed authentication only when client question identity changes', async () => {
  const resources = { dns: { upstreams: { primary: { transport: 'https', url: 'https://resolver.test/dns' } } } };
  const signature = { name: 'rewritten.example', type: 46, ttl: 60, data: [0, 1, 8, 1, 0, 0, 0, 60, 0, 0, 0, 10, 0, 0, 0, 1, 0, 1, 0, 1, 65] };
  const rewrittenWire = query('rewritten.example');
  const rewrittenReply = responseWire(rewrittenWire, { flags: 0x81b0, records: [
    { name: 'rewritten.example', type: 1, ttl: 60, data: [192, 0, 2, 9] }, signature,
  ] });
  const rewritten = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'rewriteQuery', input: { name: 'rewritten.example' } },
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
  ] }, query(), { upstreamResponse: [...rewrittenReply] });
  assert.equal(rewritten.status, 200, rewritten.error);
  const clientPacket = decode(Uint8Array.from(rewritten.response));
  assert.equal(clientPacket.questions[0].name, 'example.com');
  assert.equal(clientPacket.flags & 0x20, 0);
  assert.equal(clientPacket.records.some(record => record.type === 46), false);

  const originalReply = responseWire(query(), { flags: 0x81b0, records: [
    { name: 'example.com', type: 1, ttl: 60, data: [192, 0, 2, 9] }, { ...signature, name: 'example.com' },
  ] });
  const original = await execute({ version: 1, resources, steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'primary' } },
  ] }, query(), { upstreamResponse: [...originalReply] });
  assert.equal(original.status, 200, original.error);
  const originalPacket = decode(Uint8Array.from(original.response));
  assert.notEqual(originalPacket.flags & 0x20, 0);
  assert.equal(originalPacket.records.some(record => record.type === 46), true);

  const staleSignedReply = responseWire(query(), { flags: 0x81b0, records: [
    { name: 'example.com', type: 1, ttl: 60, data: [192, 0, 2, 9] }, { ...signature, name: 'example.com' },
  ] });
  for (const rewrite of [
    { library: 'sample', operation: 'renameQuery', input: { name: 'rewritten.example' } },
    { library: 'sample', operation: 'rewriteAndKeepResponse', input: { name: 'rewritten.example' } },
  ]) {
    const lateRewrite = await execute({ version: 1, resources, steps: [
      { library: 'dns', operation: 'query', input: { upstream: 'primary' } }, rewrite,
    ] }, query(), { upstreamResponse: [...staleSignedReply] });
    assert.equal(lateRewrite.status, 200, lateRewrite.error);
    const invalidated = decode(Uint8Array.from(lateRewrite.response));
    assert.equal(invalidated.flags & 0x20, 0);
    assert.equal(invalidated.records.some(record => record.type === 46), false);
  }
});

test('Native rejects old formats, unknown fields, invalid DNS records, and missing responses', async () => {
  for (const config of [
    { order: 0, rules: [] },
    { version: 1, extra: true, steps: [] },
    { version: 1, steps: [{ library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 1, rdata: { A: { addr: 'bad' } } }] } }] },
    { version: 1, steps: [{ library: 'sample', operation: 'noResponse', input: {} }, { end: 'return' }] },
  ]) {
    const result = await execute(config);
    assert.equal(result.status, 400);
  }
  const implicit = await execute({ version: 1, steps: [{ library: 'sample', operation: 'emptyAnswer', input: {} }] });
  assert.equal(implicit.status, 200);
});
