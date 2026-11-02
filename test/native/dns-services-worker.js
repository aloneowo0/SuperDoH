import { library as dns } from '../../lib/dns/index.js';
import { library as ech } from '../../lib/ech/index.js';
import { createDnsSession } from '../../lib/dns/session.js';
import { parseMessage, encodeMessage, TYPES, encodeEcs } from '../../lib/dns-wasm/index.js';
import { compileCondition } from '../../src/native/conditions.js';

const cacheStore = new Map();
let clockNow = Date.now();
export default { async fetch(request) {
  let body, fetchCalls = 0, tcpCalls = 0, cacheReads = 0, cacheWrites = 0, sentQueries = [];
  try {
    body = await request.json();
    if (Number.isSafeInteger(body.setClockMs)) clockNow = body.setClockMs;
    if (Number.isSafeInteger(body.advanceTimeMs) && body.advanceTimeMs >= 0) clockNow += body.advanceTimeMs;
    const limits = { maxQueryBytes: 4096, maxResponseBytes: 16384, maxRecords: 128, maxWork: 100000, maxExecutionTimeMs: 3000, maxNetworkRequests: 8, upstreamTimeoutMs: 1000, maxUpstreams: 16, ...body.limits };
    const controller = new AbortController(), signal = controller.signal;
    const budget = {
      signal,
      check() { if (signal.aborted) throw new Error('cancelled'); },
      spendWork() {}, spendNetwork() {},
      async run(callback) { this.check(); const value = await callback(); this.check(); return value; },
      child() { return this; }, dispose() {},
    };
    const cache = {
      async get(key, maximum, s) { cacheReads++; if (body.failCacheRead) throw new Error('controlled cache read failure'); if (s.aborted) throw new Error('aborted'); const item = cacheStore.get(key); if (!item || item.until <= clockNow) return undefined; if (item.bytes.length > maximum) throw new Error('too large'); return item.bytes.slice(); },
      async put(key, bytes, ttl, s) { cacheWrites++; if (body.failCacheWrite) throw new Error('controlled cache write failure'); if (s.aborted) throw new Error('aborted'); if (ttl > 0) cacheStore.set(key, { bytes: bytes.slice(), until: clockNow + ttl * 1000 }); },
    };
    const network = {
      async fetch(req) { fetchCalls++; sentQueries.push([...new Uint8Array(await req.arrayBuffer())]); if (body.failFetch) throw new Error('controlled network failure'); return new Response(Uint8Array.from(body.upstreamResponseWire), { status: 200, headers: { 'content-type': 'application/dns-message', ...(body.headers ?? {}) } }); },
      async queryTcp(target, wire) { tcpCalls++; sentQueries.push([...wire]); return Uint8Array.from(body.upstreamResponseWire); },
    };
    const platform = { network, cache, clock: { now: () => clockNow, setTimeout, clearTimeout } };
    const session = createDnsSession();
    let state = session.initialize(Uint8Array.from(body.queryWire), { limits, signal, platform });
    if (body.seedResponseWire) state = session.commit(state, { candidate: { response: parseMessage(Uint8Array.from(body.seedResponseWire)) } }, {}, { limits, signal, platform });
    const config = dns.configure(body.resources ?? { upstreams: { primary: { transport: 'https', url: 'https://upstream.test/dns-query' } } }, { limits });
    const predicate = { compile: source => compileCondition(source, limits), evaluate: (plan, bindings) => plan.evaluate(bindings, { spendWork() {} }) };
    const base = { view: session.view(state), libraryConfig: config, predicate, transaction: session.begin(state), platform, signal, budget, context: {}, limits, services: {} };
    base.services = { dns: {
      query: input => dns.services.query(input, { ...base, view: session.view(state) }),
      applyEch: input => dns.services.applyEch(input, { ...base, view: session.view(state) }),
    } };
    let candidate;
    if (body.action === 'preflight') {
      const owner = body.library === 'ech' ? ech : dns, operation = owner.operations[body.operation];
      if (!operation?.preflight) throw new TypeError('Operation has no preflight hook.');
      operation.preflight(body.input, { view: base.view, libraryConfig: body.library === 'ech' ? {} : config, limits, predicate,
        resolveResource(libraryId, resourceName, key) { if (libraryId !== 'dns' || resourceName !== 'upstreams' || !Object.hasOwn(config.upstreams, key)) throw new TypeError('Unknown upstream.'); return config.upstreams[key]; },
      });
      candidate = { value: { preflight: true } };
    } else if (body.action === 'applyEch') {
      const validated = ech.operations.applyEch.validate(body.input, { view: base.view, libraryConfig: config, limits, predicate, resolveResource() { throw new Error('not used'); } });
      const result = await ech.operations.applyEch.execute(validated, base);
      candidate = result;
    } else if (body.action === 'queryEch') {
      const validated = ech.operations.queryEch.validate(body.input, { view: base.view, libraryConfig: {}, limits, predicate, resolveResource(_lib, _resource, key) { if (!config.upstreams[key]) throw new Error('unknown'); return config.upstreams[key]; } });
      const sourceResponse = parseMessage(Uint8Array.from(body.upstreamResponseWire));
      const result = await ech.operations.queryEch.execute(validated, base);
      candidate = { value: result.value, sourceResponse: sourceResponse.questions[0] };
    } else if (body.action === 'queryService') {
      const result = await dns.services.query(body.input, base);
      candidate = { value: result, committed: session.view(state).response !== result };
    } else {
      const operation = dns.operations.query;
      const validated = operation.validate(body.input, { view: base.view, libraryConfig: config, limits, predicate, resolveResource() { throw new Error('not used'); } });
      candidate = await operation.execute(validated, base);
    }
    if (candidate?.candidate) state = session.commit(state, candidate, session.begin(state), { limits, signal, platform });
    const current = session.view(state);
    return Response.json({ status: 200, candidate: candidate?.value ?? candidate?.candidate ?? candidate, response: current.response ? [...session.finish(state)] : null, query: [...encodeMessage(current.query)], fetchCalls, tcpCalls, cacheReads, cacheWrites, sentQueries });
  } catch (error) { return Response.json({ status: 400, error: error.message, errorCode: error.code ?? null, fetchCalls, tcpCalls, cacheReads, cacheWrites, sentQueries }); }
} };
