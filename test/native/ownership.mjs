import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { query, decode } from '../helpers/dns-wire.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const bundle = await build({ entryPoints: [path.join(root, 'test/native/ownership-worker.js')], bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', external: ['cloudflare:sockets'], plugins: [{ name: 'external-wasm', setup(build) {
  build.onResolve({ filter: /[.]wasm$/ }, args => ({ path: '../../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true }));
} }] });
const worker = new Miniflare({ modules: true, modulesRoot: root, scriptPath: path.join(root, 'test/native/ownership-worker.js'), script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('Native ownership test must not access external services.'); },
});
after(() => worker.dispose());

 test('Native session reuses unchanged state and rejects candidates atomically', async () => {
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()] }) });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  assert.deepEqual(result.probes, {
    noOpQueryIdentity: true,
    noOpResponseIdentity: true,
    rejectedCandidate: true,
    previousStateResponsePreserved: true,
  });
});

test('Native repeated no-op DNS steps preserve single finalization and bounded query copies', async () => {
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], noOpPlanProbes: true }) });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  assert.equal(result.noOpPlans.length, 2);
  for (const probe of result.noOpPlans) {
    assert.equal(probe.finalizations, 1, 'each Native completion path finalizes the client wire once');
    assert.ok(probe.clones <= 2, `64 no-op operations must not clone the query per step (${probe.clones})`);
    const packet = decode(Uint8Array.from(probe.response));
    assert.equal(packet.id, 0x4242);
    assert.deepEqual(packet.questions, [{ name: 'example.com', type: 1, class: 1 }]);
    assert.deepEqual(packet.records.map(record => [record.type, record.ttl]), [[1, 41]]);
  }
});

test('Native answer validation rejects nested unknown RDATA fields, invalid raw bytes, and protected record types', async () => {
  for (const record of [
    { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1', unexpected: 'must not be ignored' } } },
    { name: 'example.com', type: 'TYPE65280', ttl: 60, rdata: { Raw: [256] } },
    ...[41, 46, 24, 250].map(type => ({ name: 'example.com', type, ttl: 60, rdata: { Raw: [] } })),
  ]) {
    const config = { version: 1, resources: {}, steps: [{ library: 'dns', operation: 'answer', input: { records: [record] } }] };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, 'INVALID_CONFIG');
  }
  const dynamicType = {
    version: 1,
    resources: {
      native: { ipLists: { numeric: { kind: 'inline', entries: Array.from({ length: 41 }, (_, index) => `192.0.2.${index}`) } } },
    },
    steps: [
      { data: 'loadList', input: { type: 'ip', name: 'numeric' }, as: 'loaded' },
      { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: { ref: 'results.loaded.entries' }, ttl: 60, rdata: { Raw: [] } }] } },
    ],
  };
  const dynamicResponse = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config: dynamicType }) });
  assert.equal(dynamicResponse.status, 400);
  assert.equal((await dynamicResponse.json()).code, 'INVALID_STATE', 'runtime validation rejects a result-resolved protected type instead of encoding an OPT record');
});

test('a throwing Native failure observer cannot alter rolled-back DNS execution or expose its details', async () => {
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], throwObserver: true }) });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  assert.equal(result.calls, 1);
  assert.equal(result.events.length, 1);
  assert.ok(!JSON.stringify(result.events).includes('private-observer-secret'));
  assert.deepEqual(decode(Uint8Array.from(result.response)).records.map(record => [record.type, record.ttl]), [[1, 41]]);
});

test('executeDnsPlan rolls back a failed query rewrite and preserves nested EDNS through the next branch', async () => {
  const wire = [...query()];
  wire[11] = 1;
  wire.push(0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 253, 233, 0, 2, 1, 2);
  const config = {
    version: 1,
    resources: { dns: { upstreams: { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } }, cache: { read: false, write: false, maxTtl: 0 } } },
    steps: [
      { library: 'dns', operation: 'rewriteQuery', input: { name: 'good.example' } },
      { library: 'dns', operation: 'rewriteQuery', input: { name: `${'a'.repeat(40)}.example` }, onError: 'continue' },
      { if: 'input.lastAction.success == false && input.lastAction.code == "RESOURCE_LIMIT" && input.query.name == "good.example" && input.original.name == "example.com"', then: [
        { library: 'dns', operation: 'query', input: { upstream: 'resolver' }, onError: 'continue' },
      ] },
      { library: 'dns', operation: 'answer', input: { records: [{ name: 'good.example', type: 'A', ttl: 7, rdata: { A: { addr: '192.0.2.7' } } }] } },
    ],
  };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: wire, config, limits: { maxQueryBytes: 48 } }) });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  const packet = decode(Uint8Array.from(result.response));
  assert.equal(packet.id, 0x4242);
  assert.deepEqual(packet.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(packet.records.map(record => [record.name, record.type, record.ttl]), [['good.example', 1, 7]], 'the failed rewrite leaves the first committed query visible to CEL and later steps');
  assert.equal(result.outgoingQueries.length, 1);
  const sent = decode(Uint8Array.from(result.outgoingQueries[0]));
  assert.deepEqual(sent.questions, [{ name: 'good.example', type: 1, class: 1 }]);
  assert.deepEqual(sent.records.filter(record => record.type === 41).map(record => record.data), [[253, 233, 0, 2, 1, 2]], 'the committed query retains the nested unknown EDNS option byte-for-byte after the failed rewrite');
  assert.deepEqual(result.events.map(event => [event.event, event.actionType, event.code, event.disposition, event.location.steps]), [
    ['action_failed', 'dns.rewriteQuery', 'RESOURCE_LIMIT', 'rolled_back_continue', [1]],
    ['action_failed', 'dns.query', 'UPSTREAM_FAILED', 'rolled_back_continue', [2, 0, 0]],
  ]);
});

test('executeDnsPlan preserves committed wire when an optional failure observer rejects asynchronously', async () => {
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], asyncObserverReject: true, requestId: 'ownership-optional-async' }) });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  assert.equal(result.calls, 1);
  assert.equal(result.requestId, 'ownership-optional-async');
  const packet = decode(Uint8Array.from(result.response));
  assert.equal(packet.id, 0x4242);
  assert.deepEqual(packet.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(packet.records, [{ name: 'example.com', type: 1, ttl: 41, section: 0, data: [192, 0, 2, 41] }]);
  assert.deepEqual(result.events.map(event => [event.event, event.actionType, event.code, event.disposition, event.rolledBack, event.location.steps]), [['action_failed', 'dns.query', 'UPSTREAM_FAILED', 'rolled_back_continue', true, [1]]]);
  assert.ok(!JSON.stringify(result).includes('private-async-observer-secret'));
});

test('full Native entry matches mixed response addresses by a loaded IP list and filters records by explicit match polarity', async () => {
  const config = {
    version: 1,
    resources: { native: { ipLists: { selected: { kind: 'inline', entries: ['192.0.2.0/24', '2001:db8:1::/48'] } } } },
    steps: [
      { library: 'dns', operation: 'answer', input: { records: [
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.11' } } },
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.3.12' } } },
        { name: 'example.com', type: 'AAAA', ttl: 60, rdata: { Aaaa: { addr: '2001:db8:1::7' } } },
        { name: 'example.com', type: 'AAAA', ttl: 60, rdata: { Aaaa: { addr: '2001:db8:2::9' } } },
        { name: 'example.com', type: 'CNAME', ttl: 60, rdata: { Cname: { cname: 'alias.example' } } },
      ] } },
      { data: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } }, as: 'matches' },
      { library: 'dns', operation: 'removeRecords', input: { where: 'true', addressMatches: { ref: 'results.matches.addresses' }, addressMatched: false } },
      { library: 'dns', operation: 'setTtl', input: { ttl: 77, where: 'true', addressMatches: { ref: 'results.matches.addresses' }, addressMatched: true } },
      { library: 'dns', operation: 'setRecordName', input: { name: 'alias.example', where: 'input.item.type == 28', addressMatches: { ref: 'results.matches.addresses' }, addressMatched: true } },
      { library: 'dns', operation: 'replaceRecords', input: { where: 'input.item.type == 1', addressMatches: { ref: 'results.matches.addresses' }, addressMatched: true, records: [
        { name: 'example.com', type: 'A', ttl: 77, rdata: { A: { addr: '203.0.113.7' } } },
      ] } },
    ],
  };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
  assert.equal(response.status, 200, await response.clone().text());
  const result = await response.json();
  assert.equal(result.calls, 0, 'matching and record filtering do not load or refresh any list');
  const packet = decode(Uint8Array.from(result.response));
  assert.deepEqual(packet.records.map(record => [record.name, record.type, record.ttl]), [['alias.example', 28, 77], ['example.com', 5, 60], ['example.com', 1, 77]], 'all four actions intersect with the explicit address map and non-IP CNAME remains untouched');
});

test('full Native ECH probe preflight rejects explicit nulls and preserves false/zero values before dialing', async () => {
  const invalidOptions = [
    { port: null }, { alpn: null }, { timeoutMs: null }, { maxBytes: null },
    { verifyCertificate: null }, { cacheTtl: null },
  ];
  for (const option of invalidOptions) {
    const config = { version: 1, resources: {}, steps: [
      { if: 'false', then: [{ library: 'ech', operation: 'probeEch', input: { options: { hostname: 'probe.example', ...option } } }] },
      { library: 'dns', operation: 'answer', input: { records: [] } },
    ] };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
    assert.equal(response.status, 400);
    const result = await response.json();
    assert.equal(result.code, 'ECH_INVALID');
    assert.equal(result.calls, 0, 'invalid static probe options must fail before network work');
  }
  const valid = { version: 1, resources: {}, steps: [
    { if: 'false', then: [{ library: 'ech', operation: 'probeEch', input: { options: { hostname: 'probe.example', port: 443, alpn: [], verifyCertificate: false, cacheTtl: 0 } } }] },
    { library: 'dns', operation: 'answer', input: { records: [] } },
  ] };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config: valid }) });
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal((await response.json()).calls, 0);
});

test('full Native address filters fail closed when a selected IP is absent from the map', async () => {
  const config = { version: 1, resources: {}, steps: [
    { library: 'dns', operation: 'answer', input: { records: [
      { name: 'example.com', type: 'A', ttl: 30, rdata: { A: { addr: '192.0.2.11' } } },
      { name: 'example.com', type: 'AAAA', ttl: 30, rdata: { Aaaa: { addr: '2001:db8::7' } } },
    ] } },
    { library: 'dns', operation: 'removeRecords', input: { where: 'true', addressMatches: { '192.0.2.11': true }, addressMatched: true } },
  ] };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
  assert.equal(response.status, 400);
  assert.equal((await response.json()).code, 'INVALID_STATE');
});

test('full Native preflight rejects explicit null cache and ECS values before any network work', async () => {
  const upstreams = { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } };
  const invalidResources = [
    { dns: { upstreams, cache: { read: null } } },
    { dns: { upstreams, cache: { write: null } } },
    { dns: { upstreams, cache: { maxTtl: null } } },
    { dns: { upstreams, ecs: { mode: 'client', upstreams: ['resolver'], ipv4Prefix: null } } },
    { dns: { upstreams, ecs: { mode: 'client', upstreams: ['resolver'], ipv6Prefix: null } } },
    { dns: { upstreams: null } },
  ];
  for (const resources of invalidResources) {
    const config = { version: 1, resources, steps: [{ if: 'false', then: [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }] }, { library: 'dns', operation: 'answer', input: { records: [] } }] };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
    assert.equal(response.status, 400);
    const result = await response.json();
    assert.equal(result.code, 'INVALID_CONFIG');
    assert.equal(result.calls, 0, 'static null resource values must fail before network work');
  }
  const queryOverride = { version: 1, resources: { dns: { upstreams, cache: { read: true, write: true, maxTtl: 300 } } }, steps: [
    { if: 'false', then: [{ library: 'dns', operation: 'query', input: { upstream: 'resolver', cache: { read: null } } }] },
    { library: 'dns', operation: 'answer', input: { records: [] } },
  ] };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config: queryOverride }) });
  assert.equal(response.status, 400);
  assert.equal((await response.json()).code, 'INVALID_CONFIG');
});

test('full Native preflight rejects explicit null DNS record defaults before any upstream request', async () => {
  const upstreams = { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } };
  const goodRecord = { name: 'example.com', type: 'A', ttl: 30, rdata: { A: { addr: '192.0.2.7' } } };
  const invalidSteps = [
    [{ library: 'dns', operation: 'answer', input: { rcode: null, records: [] } }],
    [{ library: 'dns', operation: 'answer', input: { records: [{ ...goodRecord, class: null }] } }],
    [{ library: 'dns', operation: 'addRecords', input: { records: [{ ...goodRecord, class: null }] } }],
    [{ library: 'dns', operation: 'addRecords', input: { section: null, records: [goodRecord] } }],
    [{ library: 'dns', operation: 'replaceRecords', input: { where: 'true', records: [{ ...goodRecord, class: null }] } }],
    [{ library: 'dns', operation: 'replaceRecords', input: { where: 'true', section: null, records: [goodRecord] } }],
  ];
  for (const invalid of invalidSteps) {
    const config = { version: 1, resources: { dns: { upstreams } }, steps: [
      { if: 'false', then: invalid },
      { library: 'dns', operation: 'query', input: { upstream: 'resolver' } },
    ] };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
    assert.equal(response.status, 400);
    const result = await response.json();
    assert.equal(result.code, 'INVALID_CONFIG');
    assert.equal(result.calls, 0, 'explicit null optional fields must fail before the upstream step');
  }
});

test('full Native preflight rejects explicit null data defaults before any network work', async () => {
  const upstreams = { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } };
  const addressSource = { url: 'https://geo.fixture.invalid/lookup', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] } };
  const invalidResources = [
    { native: { domainLists: null } },
    { native: { ipLists: null } },
    { native: { addressSources: null } },
    { native: { ipLists: { remote: { kind: 'remote', url: 'https://lists.fixture.invalid/list.txt', format: 'text', cacheTtl: null } } } },
    { native: { addressSources: { geo: { ...addressSource, cacheTtl: null } } } },
    { native: { addressSources: { geo: { ...addressSource, params: null } } } },
  ];
  for (const native of invalidResources) {
    const config = { version: 1, resources: { dns: { upstreams }, ...native }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }] };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
    assert.equal(response.status, 400);
    const result = await response.json();
    assert.equal(result.code, 'DATA_CONFIG_INVALID', JSON.stringify(native));
    assert.equal(result.calls, 0, 'malformed data resources must fail during preflight before upstream work');
  }
});

test('full Native application rejects malformed names and unsupported EDNS versions as INVALID_QUERY', async () => {
  const malformedName = [...query()];
  malformedName[13] = 0x21;
  const withOpt = [...query()];
  withOpt[11] = 1;
  withOpt.push(0, 0, 41, 4, 208, 0, 1, 0, 0, 0, 0);
  const config = { version: 1, resources: {}, steps: [{ library: 'dns', operation: 'answer', input: { records: [] } }] };
  for (const wire of [malformedName, withOpt]) {
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: wire, config }) });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, 'INVALID_QUERY');
  }
});

test('full Native response-address matching rejects unloaded remote lists without I/O', async () => {
  const config = {
    version: 1,
    resources: { native: { ipLists: { selected: { kind: 'remote', url: 'https://lists.fixture.invalid/selected.txt', format: 'text', cacheTtl: 60 } } } },
    steps: [
      { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.11' } } }] } },
      { data: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } }, as: 'matches' },
    ],
  };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
  assert.equal(response.status, 400);
  const result = await response.json();
  assert.equal(result.code, 'IP_LIST_UNAVAILABLE');
  assert.equal(result.calls, 0, 'a membership action cannot implicitly fetch an unloaded list');
});

test('full Native response-address matching handles negative and empty responses and enforces address limits', async () => {
  for (const rcode of [0, 3]) {
    const config = {
      version: 1,
      resources: { native: { ipLists: { selected: { kind: 'inline', entries: ['192.0.2.0/24'] } } } },
      steps: [
        { library: 'dns', operation: 'answer', input: { records: [], rcode } },
        { data: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } }, as: 'matches' },
        { if: 'input.results.matches.matched == false && size(input.results.matches.addresses) == 0', then: [
          { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 8, rdata: { A: { addr: '192.0.2.8' } } }] } },
        ] },
      ],
    };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config }) });
    assert.equal(response.status, 200, await response.clone().text());
    const packet = decode(Uint8Array.from((await response.json()).response));
    assert.deepEqual(packet.records.map(record => record.ttl), [8], `rcode ${rcode} yields an empty, unmatched address map`);
  }
  const limited = {
    version: 1,
    resources: { native: { ipLists: { selected: { kind: 'inline', entries: ['192.0.2.0/24'] } } } },
    steps: [
      { library: 'dns', operation: 'answer', input: { records: [
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } },
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.3.1' } } },
      ] } },
      { data: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } }, as: 'matches' },
    ],
  };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config: limited, limits: { maxAttributionAddresses: 1 } }) });
  assert.equal(response.status, 400);
  assert.equal((await response.json()).code, 'RESOURCE_LIMIT', 'response answer addresses are bounded before result-map construction');
});


test('response-answer address scans debit shared work and remain fatal despite optionality before later network steps', async () => {
  const config = {
    version: 1,
    resources: {
      dns: { upstreams: { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } }, cache: { read: false, write: false, maxTtl: 0 } },
      native: { ipLists: { selected: { kind: 'inline', entries: ['192.0.2.0/24'] } } },
    },
    steps: [
      { library: 'dns', operation: 'answer', input: { records: [
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } },
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.2' } } },
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.3' } } },
        { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.4' } } },
      ] } },
      { data: 'matchIp', input: { name: 'selected', addresses: { from: 'response.answers' } }, as: 'matches', onError: 'continue' },
      { library: 'dns', operation: 'query', input: { upstream: 'resolver' } },
    ],
  };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config, limits: { maxWork: 5 } }) });
  assert.equal(response.status, 400);
  const result = await response.json();
  assert.equal(result.code, 'RESOURCE_LIMIT');
  assert.equal(result.calls, 0, 'response address scanning exhausts the shared work budget before the later network operation');
  assert.deepEqual(result.events.map(event => [event.actionType, event.code, event.disposition, event.rolledBack, event.location.steps]), [['native.matchIp', 'RESOURCE_LIMIT', 'terminated', false, [1]]]);
});

test('Native optional answer candidate overflow rolls back only itself while a required overflow stops before a later answer', async () => {
  const seed = { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.60' } } };
  const oversized = { name: 'example.com', type: 'TXT', ttl: 60, rdata: { Txt: ['x'.repeat(80)] } };
  const optionalConfig = { version: 1, resources: {}, steps: [
    { library: 'dns', operation: 'answer', input: { records: [seed] } },
    { library: 'dns', operation: 'answer', input: { records: [oversized] }, onError: 'continue' },
    { library: 'dns', operation: 'setTtl', input: { ttl: 31, where: 'true' } },
    { end: 'return' },
  ] };
  const optional = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config: optionalConfig, limits: { maxResponseBytes: 70 } }) });
  assert.equal(optional.status, 200, await optional.clone().text());
  const result = await optional.json();
  assert.deepEqual(decode(Uint8Array.from(result.response)).records.map(record => [record.type, record.ttl]), [[1, 31]]);
  assert.deepEqual(result.events.map(event => [event.actionType, event.code, event.disposition, event.rolledBack, event.location.steps]), [['dns.answer', 'RESOURCE_LIMIT', 'rolled_back_continue', true, [1]]]);

  const requiredConfig = { version: 1, resources: {}, steps: [
    { library: 'dns', operation: 'answer', input: { records: [seed] } },
    { library: 'dns', operation: 'answer', input: { records: [oversized] } },
    { library: 'dns', operation: 'answer', input: { records: [{ ...seed, ttl: 9 }] } },
  ] };
  const required = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config: requiredConfig, limits: { maxResponseBytes: 70 } }) });
  assert.equal(required.status, 400);
  const failed = await required.json();
  assert.equal(failed.code, 'RESOURCE_LIMIT');
  assert.deepEqual(failed.events.map(event => [event.actionType, event.code, event.disposition, event.location.steps]), [['dns.answer', 'RESOURCE_LIMIT', 'terminated', [1]]]);
});

test('Native response-byte limits cannot be bypassed by normal completion or end:return', async () => {
  const tooLarge = { name: 'example.com', type: 'TXT', ttl: 1, rdata: { Txt: ['x'.repeat(80)] } };
  for (const terminal of [[], [{ end: 'return' }]]) {
    const config = { version: 1, resources: {}, steps: [{ library: 'dns', operation: 'answer', input: { records: [tooLarge] } }, ...terminal] };
    const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config, limits: { maxResponseBytes: 30 } }) });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, 'RESOURCE_LIMIT');
  }
});

test('executeDnsPlan preserves the required action error when a failure observer rejects asynchronously', async () => {
  const config = {
    version: 1,
    resources: { dns: { upstreams: { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } }, cache: { read: false, write: false, maxTtl: 0 } } },
    steps: [
      { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 41, rdata: { A: { addr: '192.0.2.41' } } }] } },
      { library: 'dns', operation: 'query', input: { upstream: 'resolver' } },
    ],
  };
  const response = await worker.dispatchFetch('https://native-ownership.test/', { method: 'POST', body: JSON.stringify({ query: [...query()], config, asyncObserverReject: true, requestId: 'ownership-required-async' }) });
  assert.equal(response.status, 400);
  const result = await response.json();
  assert.equal(result.code, 'UPSTREAM_FAILED');
  assert.equal(result.error, 'DNS upstream request failed.');
  assert.equal(result.requestId, 'ownership-required-async');
  assert.deepEqual(result.events.map(event => [event.event, event.actionType, event.code, event.disposition, event.rolledBack, event.location.steps]), [['action_failed', 'dns.query', 'UPSTREAM_FAILED', 'terminated', false, [1]]]);
  assert.ok(!JSON.stringify(result).includes('controlled optional upstream failure'));
  assert.ok(!JSON.stringify(result).includes('private-async-observer-secret'));
});
