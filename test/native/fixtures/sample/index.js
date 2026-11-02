import { encodeMessage } from '../../../../lib/dns-wasm/index.js';

/** Private implementation helper: intentionally absent from the manifest. */
function makeEmptyAnswer(/** @type {import('../../../../lib/dns-wasm/index.js').DnsMessage} */ query) {
  return { response: { id: query.id, flags: query.flags | 0x8000, questions: query.questions.map(question => ({ ...question })), answers: [], authority: [], additional: [] } };
}

/** @typedef {{query: import('../../../../lib/dns-wasm/index.js').DnsMessage}} SampleView */
/** @typedef {import('../../../../lib/library-protocol.js').OperationContext} SampleContext */
/** @param {SampleContext} context */
function sampleQuery(context) { return /** @type {SampleView} */ (context.view).query; }
export const library = Object.freeze({
  id: 'sample', version: '1.0.0', apiVersion: '1', dependencies: Object.freeze({ dns: '1.0.0' }), resources: Object.freeze([]), services: Object.freeze({}),
  operations: Object.freeze({ emptyAnswer: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.emptyAnswer input must be an empty object');
    return Object.freeze({});
  }, async execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    const query = /** @type {import('../../../../lib/dns-wasm/index.js').DnsMessage} */ (await context.services.dns.currentQuery({}));
    return { candidate: { response: makeEmptyAnswer(query).response } };
  } }), checkContext: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.checkContext expects empty input');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    if (context.context.client?.ip !== '192.0.2.1' || context.context.client?.country !== 'US' || context.context.edge?.colo !== 'SFO') throw new TypeError('trusted context was not forwarded');
    if (!Object.isFrozen(context.budget) || Object.hasOwn(context.budget, 'network') || context.budget.network !== undefined) throw new TypeError('raw network capability leaked through the Native budget');
    if (!Object.isFrozen(context.platform) || Object.keys(context.platform).sort().join(',') !== 'cache,clock,network' || Object.hasOwn(context.platform, 'rawNetwork')) throw new TypeError('unrestricted platform ports leaked to a Native library');
    return { value: { country: context.context.client.country, colo: context.context.edge.colo } };
  } }), checkUpstream: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {import('../../../../lib/library-protocol.js').ValidationContext} */ context) {
    const value = /** @type {{upstream?: unknown; [key: string]: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || !Object.hasOwn(value, 'upstream')) throw new TypeError('sample.checkUpstream expects one upstream name');
    if (typeof value.upstream === 'string') context.resolveResource('dns', 'upstreams', value.upstream);
    else if (!value.upstream || typeof value.upstream !== 'object' || Array.isArray(value.upstream) || Object.keys(value.upstream).length !== 1 || typeof value.upstream.ref !== 'string') throw new TypeError('sample.checkUpstream expects an upstream name or result reference');
  }, validate(/** @type {unknown} */ input, /** @type {import('../../../../lib/library-protocol.js').ValidationContext} */ context) {
    const value = /** @type {{upstream?: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || typeof value.upstream !== 'string') throw new TypeError('sample.checkUpstream expects a name');
    const target = context.resolveResource('dns', 'upstreams', value.upstream);
    return Object.freeze({ upstream: value.upstream, target });
  }, execute(/** @type {{upstream: string; target: unknown}} */ input) { return { value: { upstream: input.upstream } }; } }), badValue: Object.freeze({ validate(/** @type {unknown} */ input) {
    const value = /** @type {{kind?: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || !['cycle', 'deep', 'large'].includes(String(value.kind))) throw new TypeError('sample.badValue expects a value kind');
    return Object.freeze({ kind: value.kind });
  }, execute(/** @type {{kind: 'cycle'|'deep'|'large'}} */ input, /** @type {SampleContext} */ context) {
    const current = /** @type {{response: import('../../../../lib/dns-wasm/index.js').DnsMessage|null}} */ (context.view).response;
    if (!current) throw new Error('sample.badValue requires a response');
    const candidate = structuredClone(current);
    if (candidate.answers[0]) candidate.answers[0].ttl = 99;
    let result;
    if (input.kind === 'cycle') { const object = {}; object.self = object; result = object; }
    else if (input.kind === 'deep') { result = {}; let cursor = result; for (let index = 0; index < 128; index++) { cursor.next = {}; cursor = cursor.next; } }
    else result = { text: 'x'.repeat(70000) };
    return { candidate: { response: candidate }, value: result };
  } }), injectScopedEcs: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.injectScopedEcs expects empty input');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    const query = structuredClone(sampleQuery(context));
    query.additional.push({ name: '.', rtype: 41, class: 1232, ttl: 0, rdata: { Opt: { options: [{ code: 8, data: [0, 1, 24, 1, 192, 0, 2] }] } } });
    return { candidate: { query } };
  } }), noResponse: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.noResponse input must be an empty object');
    return Object.freeze({});
  }, execute() { return {}; } }), renameQuery: Object.freeze({ validate(/** @type {unknown} */ input) {
    const value = /** @type {{name?: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || typeof value.name !== 'string') throw new TypeError('sample.renameQuery expects a name');
    return { name: value.name };
  }, execute(/** @type {{name: string}} */ input, /** @type {SampleContext} */ context) {
    const query = structuredClone(sampleQuery(context));
    query.questions[0].name = input.name;
    return { candidate: { query } };
  } }), mutateViewThenThrow: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.mutateViewThenThrow input must be empty');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    (/** @type {{query: {name: string}}} */ (context.view)).query.name = 'tampered.example';
    throw new Error('operation failed after attempted view mutation');
  } }), fetchWithUnlinkedSignal: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.fetchWithUnlinkedSignal expects empty input');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    return context.platform.network.fetch(new Request('https://fixture.invalid/unlinked'), new AbortController().signal).then(() => ({ value: true }));
  } }), rewriteAndKeepResponse: Object.freeze({ validate(/** @type {unknown} */ input) {
    const value = /** @type {{name?: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || typeof value.name !== 'string') throw new TypeError('sample.rewriteAndKeepResponse expects a name');
    return { name: value.name };
  }, execute(/** @type {{name: string}} */ input, /** @type {SampleContext} */ context) {
    const view = /** @type {{query: import('../../../../lib/dns-wasm/index.js').DnsMessage; response: import('../../../../lib/dns-wasm/index.js').DnsMessage|null}} */ (context.view);
    if (!view.response) throw new TypeError('sample.rewriteAndKeepResponse requires a response');
    const query = structuredClone(view.query);
    query.questions[0].name = input.name;
    return { candidate: { query, response: view.response } };
  } }), cacheWithUnlinkedSignal: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.cacheWithUnlinkedSignal expects empty input');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    return context.platform.cache.get('unlinked-cache-read', 1024, new AbortController().signal).then(() => ({ value: true }));
  } }),
  connectAndIgnoreCancellation: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.connectAndIgnoreCancellation expects empty input');
    return Object.freeze({});
  }, async execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    context.platform.network.connect({ hostname: 'fixture.invalid', port: 443 }, { secureTransport: 'off', allowHalfOpen: false });
    await new Promise(() => {});
    return { value: true };
  } }),
  tcpWithUnlinkedBudget: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.tcpWithUnlinkedBudget expects empty input');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    const controller = new AbortController();
    const budget = Object.freeze({ signal: controller.signal, check() {}, run(/** @type {() => unknown | Promise<unknown>} */ callback) { return Promise.resolve().then(callback); }, dispose() {}, child() { return this; }, spendNetwork() {}, spendWork() {} });
    return context.platform.network.queryTcp({ transport: 'tcp', address: '192.0.2.53', port: 53 }, Uint8Array.of(0), 1024, budget).then(() => ({ value: true }));
  } }),
  boundedValue: Object.freeze({ validate(/** @type {unknown} */ input) {
    const value = /** @type {{size?: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || typeof value.size !== 'number' || !Number.isInteger(value.size) || value.size < 1 || value.size > 60000) throw new TypeError('sample.boundedValue expects a bounded size');
    return { size: value.size };
  }, execute(/** @type {{size: number}} */ input) { return { value: { text: 'x'.repeat(input.size) } }; } }),
  preparedEdit: Object.freeze({ validate(/** @type {unknown} */ input) {
    const value = /** @type {{ttl?: unknown}} */ (input);
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || typeof value.ttl !== 'number' || !Number.isInteger(value.ttl) || value.ttl < 0 || value.ttl > 0xffffffff) throw new TypeError('sample.preparedEdit expects a TTL');
    return { ttl: value.ttl };
  }, async execute(/** @type {{ttl: number}} */ input, /** @type {SampleContext} */ context) {
    const current = /** @type {{response: import('../../../../lib/dns-wasm/index.js').DnsMessage|null}} */ (context.view).response;
    if (!current?.answers[0]) throw new TypeError('sample.preparedEdit requires an answer');
    const response = structuredClone(current);
    response.answers[0].ttl = input.ttl;
    const candidate = Object.freeze({});
    const first = response.answers[0];
    const rrsets = [{ name: first.name, rtype: first.rtype, class: first.class }];
    const preparedCandidate = await context.prepareCandidate?.(candidate, {
      kind: 'dns-response-wire', responseWire: encodeMessage(response, { strip_message_authentication: true, invalidate_rrsets: rrsets }),
      invalidateRrsets: rrsets,
    });
    if (preparedCandidate === undefined) throw new TypeError('session candidate preparation is unavailable');
    return { candidate, preparedCandidate };
  } }), extendedRcode: Object.freeze({ validate(/** @type {unknown} */ input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length) throw new TypeError('sample.extendedRcode expects empty input');
    return Object.freeze({});
  }, execute(/** @type {unknown} */ _input, /** @type {SampleContext} */ context) {
    const query = sampleQuery(context);
    return { candidate: { response: {
      id: query.id, flags: query.flags | 0x8000, questions: query.questions.map(question => ({ ...question })), answers: [], authority: [],
      additional: [{ name: '.', rtype: 41, class: 1232, ttl: 0x01000000, rdata: { Opt: { options: [] } } }],
    } } };
  } }) }),
});
