// Fixed wire vectors are literal DNS messages, independent of dns-wasm helpers.
import echFixture from '../../../lib/ech-probe/test/fixtures/meta.json' with { type: 'json' };
const queryHex = '9abc01100001000000000000067265636f7264076578616d706c650000010001';
const upstreamResponseHex = '9abc81b00001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000003c0004c0000207';
const httpsUpstream = Object.freeze({ transport: 'https', url: 'https://fixture.invalid/dns-query' });
const tcpUpstream = Object.freeze({ transport: 'tcp', address: '192.0.2.53', port: 53 });
const queryStep = Object.freeze({ library: 'dns', operation: 'query', input: { upstream: 'fixture' } });
const terminalStep = Object.freeze({ end: 'return' });
const fixedA = Object.freeze({ name: 'record.example', type: 'A', class: 1, ttl: 60, rdata: { A: { addr: '192.0.2.7' } } });
const resources = upstream => ({ dns: { upstreams: { fixture: upstream } } });
const throughUpstream = (upstream, steps) => ({ version: 1, resources: resources(upstream), steps: [...steps, terminalStep] });
const recordCase = (id, operation, input, expectedWireHex) => Object.freeze({
  id, mode: operation, upstreamTransport: 'https', upstreamResponseHex,
  queryHex, configuration: throughUpstream(httpsUpstream, [queryStep, { library: 'dns', operation, input }]), expectedWireHex,
});
const echConfigBase64 = echFixture.base64;
const echConfigBytes = Uint8Array.from(atob(echConfigBase64), character => character.charCodeAt(0));
const echQuestionHex = '9abc01100001000000000000067265636f7264076578616d706c650000410001';
const expectedEchResponseHex = (() => {
  const rdata = Uint8Array.from([0, 1, 0, 0, 5, echConfigBytes.length >>> 8, echConfigBytes.length & 255, ...echConfigBytes]);
  return toHex(Uint8Array.from([...fromHex('9abc81100001000100000000'), ...fromHex(echQuestionHex.slice(24)), ...fromHex(echQuestionHex.slice(24, -8)), 0, 65, 0, 1, 0, 0, 0, 60, rdata.length >>> 8, rdata.length & 255, ...rdata]));
})();
const sourceQueryHex = '9abc0110000100000000000006736f75726365076578616d706c650000410001';
const sourceQuestionHex = sourceQueryHex.slice(24);
const sourceResponseHex = (() => {
  const rdata = Uint8Array.from([0, 1, 0, 0, 5, echConfigBytes.length >>> 8, echConfigBytes.length & 255, ...echConfigBytes]);
  return toHex(Uint8Array.from([...fromHex('9abc81b00001000100000000'), ...fromHex(sourceQuestionHex), 0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 30, rdata.length >>> 8, rdata.length & 255, ...rdata]));
})();
const sourceQueryForEchHex = sourceQueryHex;
const withScopedEcs = (() => {
  const query = fromHex(queryHex);
  query[11] = 1;
  return toHex(Uint8Array.from([...query, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 1, 192, 0, 2]));
})();
const echAnswerConfiguration = ({ acquisition, acquisitionInput }) => ({ version: 1, resources: resources(httpsUpstream), steps: [
  { library: 'dns', operation: 'answer', input: { records: [{ name: 'record.example', type: 'HTTPS', ttl: 60, rdata: { Https: { priority: 1, target: '.', params: [] } } }] } },
  { library: 'ech', operation: acquisition, input: acquisitionInput, as: 'ech' },
  { library: 'ech', operation: 'applyEch', input: { config: { ref: 'results.ech' }, selector: 'input.item.type == 65' } },
  terminalStep,
] });

export const cases = Object.freeze([
  Object.freeze({
    id: 'fixed-a-answer', mode: 'answer', queryHex,
    configuration: { version: 1, steps: [
      { library: 'dns', operation: 'answer', input: { records: [fixedA] } }, terminalStep,
    ] },
    expectedWireHex: '9abc81100001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000003c0004c0000207',
  }),
  Object.freeze({
    id: 'fixed-aaaa-answer', mode: 'answer',
    queryHex: '5678011000010000000000000162076578616d706c6500001c0001',
    configuration: { version: 1, steps: [
      { library: 'dns', operation: 'answer', input: { records: [
        { name: 'b.example', type: 'AAAA', class: 1, ttl: 120, rdata: { Aaaa: { addr: '2001:db8::7' } } },
      ] } }, terminalStep,
    ] },
    expectedWireHex: '5678811000010001000000000162076578616d706c6500001c00010162076578616d706c6500001c000100000078001020010db8000000000000000000000007',
  }),
  Object.freeze({
    id: 'fixed-https-query', mode: 'query', upstreamTransport: 'https', upstreamResponseHex,
    queryHex, configuration: throughUpstream(httpsUpstream, [queryStep]),
    expectedWireHex: '9abc81b00001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000003c0004c0000207',
  }),
  Object.freeze({
    id: 'fixed-tcp-query', mode: 'query', upstreamTransport: 'tcp', upstreamResponseHex,
    queryHex, configuration: throughUpstream(tcpUpstream, [queryStep]),
    expectedWireHex: '9abc81b00001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000003c0004c0000207',
  }),
  recordCase('fixed-add-records', 'addRecords', { records: [
    { name: 'added.example', type: 'A', class: 1, ttl: 30, rdata: { A: { addr: '192.0.2.8' } } },
  ] }, '9abc81900001000200000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000003c0004c0000207056164646564076578616d706c6500000100010000001e0004c0000208'),
  recordCase('fixed-remove-records', 'removeRecords', { where: "input.item.type == 1 && input.item.name == 'record.example'" },
    '9abc81900001000000000000067265636f7264076578616d706c650000010001'),
  recordCase('fixed-replace-records', 'replaceRecords', { where: "input.item.type == 1 && input.item.name == 'record.example'", records: [
    { name: 'record.example', type: 'A', class: 1, ttl: 90, rdata: { A: { addr: '198.51.100.9' } } },
  ] }, '9abc81900001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000005a0004c6336409'),
  recordCase('fixed-set-ttl', 'setTtl', { ttl: 300, where: 'input.item.type == 1' },
    '9abc81900001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000012c0004c0000207'),
  recordCase('fixed-set-record-name', 'setRecordName', { name: 'alias.example', where: 'input.item.type == 1' },
    '9abc81900001000100000000067265636f7264076578616d706c65000001000105616c696173076578616d706c6500000100010000003c0004c0000207'),
  Object.freeze({
    id: 'fixed-rewrite-query', mode: 'rewriteQuery', upstreamTransport: 'https',
    queryHex, upstreamResponseHex: '9abc81b000010001000000000972657772697474656e076578616d706c6500001c00010972657772697474656e076578616d706c6500001c00010000003c001020010db8000000000000000000000007',
    expectedUpstreamQueryHex: '9abc011000010000000000000972657772697474656e076578616d706c6500001c0001',
    configuration: throughUpstream(httpsUpstream, [
      { library: 'dns', operation: 'rewriteQuery', input: { name: 'rewritten.example', queryType: 'AAAA' } }, queryStep,
    ]),
    expectedWireHex: '9abc81900001000100000000067265636f7264076578616d706c6500000100010972657772697474656e076578616d706c6500001c00010000003c001020010db8000000000000000000000007',
  }),
  Object.freeze({
    id: 'fixed-native-result-exports', mode: 'control-flow', queryHex,
    embedded: { domainLists: {}, ipLists: {} },
    configuration: { version: 1, resources: { native: { domainLists: { names: { kind: 'inline', entries: ['record.example'] } }, ipLists: {} } }, steps: [
      { library: 'dns', operation: 'answer', input: { records: [fixedA] } },
      { if: 'input.query.name == "record.example"', then: [
        { data: 'matchDomain', input: { name: 'names', domain: 'record.example' }, as: 'choice' },
      ], else: [
        { data: 'matchDomain', input: { name: 'names', domain: 'other.example' }, as: 'choice' },
      ], exports: ['choice'] },
      { if: 'input.results.choice == true', then: [
        { library: 'dns', operation: 'answer', input: { records: [{ ...fixedA, ttl: 31 }] } },
      ], else: [
        { library: 'dns', operation: 'answer', input: { records: [{ ...fixedA, ttl: 32 }] } },
      ] },
      terminalStep,
    ] },
    expectedWireHex: '9abc81100001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000001f0004c0000207',
  }),
  Object.freeze({
    id: 'fixed-optional-failure-last-action', mode: 'optional-failure', upstreamTransport: 'https', upstreamResponseHex,
    fetchFailure: true, expectedEventCode: 'UPSTREAM_FAILED', expectedEventPath: [1], queryHex,
    configuration: { version: 1, resources: resources(httpsUpstream), steps: [
      { library: 'dns', operation: 'answer', input: { records: [fixedA] } },
      { library: 'dns', operation: 'query', input: { upstream: 'fixture' }, as: 'failedQuery', onError: 'continue' },
      { if: 'input.lastAction.success == false && has(input.results.failedQuery) == false', then: [
        { library: 'dns', operation: 'answer', input: { records: [{ ...fixedA, ttl: 13 }] } },
      ], else: [
        { library: 'dns', operation: 'answer', input: { records: [{ ...fixedA, ttl: 14 }] } },
      ] },
      terminalStep,
    ] },
    expectedWireHex: '9abc81100001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000000d0004c0000207',
    expectedPortCalls: { https: 1, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-cache-hit', mode: 'cache', upstreamTransport: 'https', cacheEnvelope: true, trackCacheCalls: true,
    cacheResponseHex: upstreamResponseHex, queryHex,
    configuration: throughUpstream(httpsUpstream, [queryStep]),
    expectedWireHex: upstreamResponseHex,
    expectedPortCalls: { https: 0, tcp: 0, connect: 0, cacheGet: 1, cachePut: 0 },
  }),
  Object.freeze({
    id: 'fixed-cache-miss-write', mode: 'cache', upstreamTransport: 'https', upstreamResponseHex, trackCacheCalls: true, queryHex,
    configuration: throughUpstream(httpsUpstream, [queryStep]),
    expectedWireHex: upstreamResponseHex,
    expectedPortCalls: { https: 1, tcp: 0, connect: 0, cacheGet: 1, cachePut: 1 },
  }),
  Object.freeze({
    id: 'fixed-incoming-ecs-rejected', mode: 'ecs', expectedErrorCode: 'INVALID_QUERY', queryHex: withScopedEcs,
    configuration: { version: 1, steps: [{ library: 'dns', operation: 'answer', input: { records: [] } }] },
    expectedPortCalls: { https: 0, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-ech-direct-reference', mode: 'ech-direct', queryHex: '9abc01100001000000000000067265636f7264076578616d706c650000410001',
    configuration: echAnswerConfiguration({ acquisition: 'loadEch', acquisitionInput: { config: echConfigBase64 } }),
    expectedWireHex: expectedEchResponseHex,
  }),
  Object.freeze({
    id: 'fixed-ech-query-reference', mode: 'ech-query-apply', upstreamTransport: 'https', upstreamResponseHex: sourceResponseHex,
    queryHex: '9abc01100001000000000000067265636f7264076578616d706c650000410001',
    expectedUpstreamQueryHex: sourceQueryForEchHex,
    configuration: { version: 1, resources: resources(httpsUpstream), steps: [
      { library: 'ech', operation: 'queryEch', input: { name: 'source.example', upstream: 'fixture' }, as: 'ech' },
      { library: 'dns', operation: 'answer', input: { records: [{ name: 'record.example', type: 'HTTPS', ttl: 60, rdata: { Https: { priority: 1, target: '.', params: [] } } }] } },
      { library: 'ech', operation: 'applyEch', input: { config: { ref: 'results.ech' } } },
      terminalStep,
    ] },
    expectedWireHex: expectedEchResponseHex,
  }),
  Object.freeze({
    id: 'fixed-native-data-list-binding', mode: 'native-data-list', queryHex, upstreamResponseHex,
    listResponse: 'record.example', bindings: { DOMAIN_LIST_URL: 'https://lists.fixture.invalid/domains.txt' },
    configuration: { version: 1, resources: { native: {
      domainLists: { names: { kind: 'remote', urlSecret: 'DOMAIN_LIST_URL', format: 'text', cacheTtl: 60 } }, ipLists: {},
    } }, steps: [
      { library: 'dns', operation: 'answer', input: { records: [fixedA] } },
      { data: 'loadList', input: { type: 'domain', name: 'names' }, as: 'loaded' },
      { data: 'matchDomain', input: { name: 'names', domain: { from: 'query.name' } }, as: 'matched' },
      { if: 'input.results.loaded.entries == 1 && input.results.matched == true', then: [
        { library: 'dns', operation: 'answer', input: { records: [{ ...fixedA, ttl: 75 }] } },
      ] },
      terminalStep,
    ] },
    expectedWireHex: '9abc81100001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000004b0004c0000207',
    expectedPortCalls: { https: 1, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-native-data-address-index', mode: 'native-data-index', queryHex, addressIp: '192.0.2.9',
    addressResponse: { ip: '192.0.2.9', asn: 64512 },
    configuration: { version: 1, resources: { native: { domainLists: {}, ipLists: {}, addressSources: {
      geo: { url: 'https://geo.fixture.invalid/lookup', ipParam: 'ip', fields: { ip: ['ip'], asn: ['asn'] } },
    } } }, steps: [
      { library: 'dns', operation: 'answer', input: { records: [] } },
      { data: 'enrichAddress', input: { source: 'geo', address: '192.0.2.9' }, as: 'geo' },
      { if: 'input.results.geo.addresses["192.0.2.9"].asn == 64512', then: [
        { library: 'dns', operation: 'answer', input: { records: [{ ...fixedA, ttl: 35 }] } },
      ] },
      terminalStep,
    ] },
    expectedWireHex: '9abc81100001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c650000010001000000230004c0000207',
    expectedPortCalls: { https: 1, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-whole-tree-preflight', mode: 'preflight', expectedErrorCode: 'INVALID_CONFIG',
    upstreamTransport: 'https', upstreamResponseHex, queryHex,
    configuration: throughUpstream(httpsUpstream, [queryStep, { library: 'dns', operation: 'notRegistered', input: {} }]),
    expectedPortCalls: { https: 0, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-work-budget', mode: 'budget', expectedErrorCode: 'RESOURCE_LIMIT', upstreamTransport: 'https', upstreamResponseHex, queryHex,
    configuration: throughUpstream(httpsUpstream, [queryStep, { library: 'dns', operation: 'addRecords', input: {
      records: [{ name: 'added.example', type: 'A', class: 1, ttl: 30, rdata: { A: { addr: '192.0.2.8' } } }],
    } }]), limits: { maxWork: 2 }, expectedPortCalls: { https: 1, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-network-budget', mode: 'budget', expectedErrorCode: 'RESOURCE_LIMIT', upstreamTransport: 'https', upstreamResponseHex, queryHex,
    configuration: throughUpstream(httpsUpstream, [queryStep, queryStep]), limits: { maxNetworkRequests: 1 },
    expectedPortCalls: { https: 1, tcp: 0, connect: 0 },
  }),
  Object.freeze({
    id: 'fixed-cancellation', mode: 'cancellation', expectedErrorCode: 'REQUEST_CANCELLED', upstreamTransport: 'https', upstreamResponseHex, queryHex,
    configuration: throughUpstream(httpsUpstream, [queryStep]), cancelAfterMs: 50,
    expectedPortCalls: { https: 1, tcp: 0, connect: 0 },
  }),
]);

export function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || !/^[0-9a-f]*$/.test(hex)) throw new TypeError('Invalid lowercase hex fixture.');
  return Uint8Array.from(hex.match(/.{2}/g) ?? [], byte => Number.parseInt(byte, 16));
}
export function toHex(bytes) {
  return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
}
