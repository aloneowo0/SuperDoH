import { library } from '../../lib/ech/index.js';
import { createDnsSession } from '../../lib/dns/session.js';
import { encodeMessage, getSvcParam, normalizeMessage, parseMessage, setSvcParam, TYPES } from '../../lib/dns-wasm/index.js';
import { probeCacheKey } from '../../lib/ech/probe.js';
import { validateProbeOptions } from '../../lib/ech/internal.js';
import { compileCondition } from '../../src/native/conditions.js';

const caches = new Map();
function resolveReferences(value, results) {
  if (Array.isArray(value)) return value.map(item => resolveReferences(item, results));
  if (!value || typeof value !== 'object') return value;
  if (Object.keys(value).length === 1 && typeof value.ref === 'string') {
    const match = /^results\.([A-Za-z][A-Za-z0-9_-]{0,63})(?:\.(.*))?$/.exec(value.ref);
    if (!match || !Object.hasOwn(results, match[1])) throw new TypeError('Missing Native result reference.');
    let result = results[match[1]];
    if (match[2]) for (const key of match[2].split('.')) {
      if (!result || typeof result !== 'object' || !Object.hasOwn(result, key)) throw new TypeError('Missing Native result reference.');
      result = result[key];
    }
    return result;
  }
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, resolveReferences(item, results)]));
}
function serviceMode(rr) { return rr.rtype === TYPES.HTTPS && rr.rdata?.Https && rr.rdata.Https.priority !== 0; }
function sectionItem(rr) { return { name: rr.name, type: rr.rtype, ttl: rr.ttl, section: 'answer' }; }

export default { async fetch(request) {
  let networkCalls = 0, queryCalls = 0, applyCalls = 0, budgetWork = 0, body;
  const connectArguments = [], queryCachePolicies = [];
  try {
    body = await request.json();
    const limits = { maxQueryBytes: 4096, maxResponseBytes: 16384, maxRecords: 64, maxWork: 100000, maxExecutionTimeMs: 3000, maxEchProbeTimeoutMs: 2000, maxEchProbeBytes: 65536, ...body.limits };
    const signalController = new AbortController();
    if (body.cancel) signalController.abort();
    const signal = signalController.signal, platform = {};
    const budget = {
      signal,
      check() { if (signal.aborted) throw Object.assign(new Error('cancelled'), { code: 'REQUEST_CANCELLED' }); },
      spendWork(amount = 1) { budgetWork += amount; if (budgetWork > limits.maxWork) throw Object.assign(new Error('work limit'), { code: 'RESOURCE_LIMIT' }); },
      spendNetwork() { networkCalls++; if (networkCalls > (limits.maxNetworkRequests ?? 16)) throw Object.assign(new Error('network limit'), { code: 'RESOURCE_LIMIT' }); },
      async run(callback) { this.check(); const result = await callback(); this.check(); return result; },
    };
    const cache = {
      async get(key, maximumBytes, cacheSignal) {
        if (body.failCache) throw new Error('controlled cache read failure');
        if (cacheSignal.aborted) throw new Error('aborted cache read');
        const value = caches.get(key);
        if (!value) return undefined;
        if (value.bytes.byteLength > maximumBytes) throw new RangeError('cache value too large');
        if (value.expiresAt <= Date.now()) { caches.delete(key); return undefined; }
        return value.bytes.slice();
      },
      async put(key, value, ttlSeconds, cacheSignal) {
        if (cacheSignal.aborted) throw new Error('aborted cache write');
        if (ttlSeconds > 0) caches.set(key, { bytes: value.slice(), expiresAt: Date.now() + ttlSeconds * 1000 });
      },
    };
    const connect = (target, options) => { connectArguments.push({ target, options }); budget.spendNetwork(); throw new Error('controlled socket failure'); };
    platform.cache = cache;
    platform.network = { connect };
    const session = createDnsSession();
    let state = session.initialize(Uint8Array.from(body.queryWire), { limits, signal, platform });
    if (body.responseWire) state = session.commit(state, { candidate: { response: parseMessage(Uint8Array.from(body.responseWire)) } }, {}, { limits, signal, platform });
    if (body.seedProbe) {
      const seedOptions = validateProbeOptions(body.seedProbe.options);
      const key = await probeCacheKey(seedOptions);
      caches.set(key, { bytes: Uint8Array.from(body.seedProbe.bytes), expiresAt: Date.now() + (body.seedProbe.ttlSeconds ?? 60) * 1000 });
    }
    if (body.probeIdentityOptions) {
      const probeKeys = await Promise.all(body.probeIdentityOptions.map(async options => probeCacheKey(validateProbeOptions(options))));
      const keyComparisons = { allSame: probeKeys.every(key => key === probeKeys[0]), unique: new Set(probeKeys).size };
      body._probeKeyComparisons = keyComparisons;
    }
    if (body.probeOptions) {
      const validatedProbe = validateProbeOptions(body.probeOptions);
      body._probeDefaults = { verifyCertificate: validatedProbe.verifyCertificate, cacheTtl: validatedProbe.cacheTtl };
    }
    const resources = body.resources ?? { upstreams: { default: { transport: 'https', url: 'https://upstream.test/dns' } } };
    const predicate = {
      compile(source) { return compileCondition(source, limits); },
      evaluate(plan, bindings) { return plan.evaluate(bindings, { spendWork: count => budget.spendWork(count) }); },
    };
    const dns = {
      async query({ name, queryType, upstream, cache: cachePolicy }) {
        queryCalls++;
        if (upstream !== 'default' && !Object.hasOwn(resources.upstreams ?? {}, upstream)) throw new TypeError('Unknown DNS upstream reference.');
        if (name !== body.expectedSourceName && body.expectedSourceName) throw new TypeError('Unexpected DNS ECH source name.');
        if (queryType !== TYPES.HTTPS) throw new TypeError('DNS ECH query type must be HTTPS.');
        queryCachePolicies.push(cachePolicy);
        void cachePolicy;
        if (!body.sourceResponseWire) throw new Error('Missing controlled DNS source fixture.');
        return parseMessage(Uint8Array.from(body.sourceResponseWire));
      },
      async applyEch({ config, selector }) {
        applyCalls++;
        const source = session.view(state).response;
        if (!source) throw new Error('NO_RESPONSE');
        const next = { ...source, answers: source.answers.map(rr => ({ ...rr, rdata: structuredClone(rr.rdata) })), authority: source.authority.map(rr => ({ ...rr, rdata: structuredClone(rr.rdata) })), additional: source.additional.map(rr => ({ ...rr, rdata: structuredClone(rr.rdata) })) };
        const changed = [];
        let selected = 0;
        for (const rr of next.answers) {
          budget.spendWork();
          if (!serviceMode(rr) || (selector && !predicate.evaluate(selector, { input: { item: sectionItem(rr) } }))) continue;
          selected++;
          if (getSvcParam(rr, 5) === config.base64) continue;
          setSvcParam(rr, 5, config.base64);
          changed.push({ name: rr.name, rtype: rr.rtype, class: rr.class });
        }
        if (!selected) throw new Error('NO_ECH_RECORD');
        if (changed.length) {
          next.flags &= ~0x20;
          const response = normalizeMessage(next, { strip_message_authentication: true, invalidate_rrsets: changed });
          return { candidate: { response } };
        }
        return { candidate: { response: source } };
      },
    };
    const validationContext = () => ({ view: session.view(state), libraryConfig: {}, limits, predicate,
      resolveResource(libraryId, resourceName, key) {
        if (libraryId !== 'dns' || resourceName !== 'upstreams' || !Object.hasOwn(resources.upstreams ?? {}, key)) throw new TypeError(`Unknown ${libraryId}.${resourceName} reference.`);
        return resources.upstreams[key];
      },
    });
    const operationContext = () => ({ ...validationContext(), transaction: session.begin(state), platform, signal, budget, services: { dns } });
    const steps = body.steps ?? [{ operation: body.operation, input: body.input, ...(body.as ? { as: body.as } : {}) }];
    const compiled = [];
    for (const step of steps) {
      const operation = library.operations[step.operation];
      if (!operation) throw new TypeError('Unknown ECH operation.');
      const input = operation.validate(step.input, validationContext());
      if (step.as !== undefined && (typeof step.as !== 'string' || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(step.as))) throw new TypeError('Invalid result binding name.');
      compiled.push({ operation, input, raw: step.input, as: step.as });
    }
    const results = Object.create(null);
    for (const step of compiled) {
      budget.check();
      const input = step.operation.validate(resolveReferences(step.raw, results), validationContext());
      const result = await step.operation.execute(input, operationContext());
      state = session.commit(state, result, session.begin(state), { limits, signal, platform });
      if (step.as !== undefined) {
        if (!result || !Object.hasOwn(result, 'value')) throw new TypeError('ECH step did not produce a value for its binding.');
        results[step.as] = result.value;
      }
    }
    const current = session.view(state);
    return Response.json({ status: 200, response: current.response ? Array.from(session.finish(state)) : null,
      resultNames: Object.keys(results), queryCalls, queryCachePolicies, applyCalls, networkCalls, connectArguments, budgetWork, cacheCount: caches.size, probeKeyComparisons: body._probeKeyComparisons, probeDefaults: body._probeDefaults });
  } catch (error) {
    return Response.json({ status: 400, error: error.message, code: error.code, queryCalls, queryCachePolicies, applyCalls, networkCalls, connectArguments, budgetWork, cacheCount: caches.size, probeKeyComparisons: body?._probeKeyComparisons, probeDefaults: body?._probeDefaults });
  }
} };
