import { executeDnsPlan } from '../../src/native/application.js';
import { executeNative } from '../../src/native/index.js';
import { createDnsSession } from '../../lib/dns/session.js';
import { buildResponse, parseMessage, TYPES } from '../../lib/dns-wasm/index.js';
import { createIsolatedPorts } from '../../src/platform/ports.js';

const limits = { maxQueryBytes: 4096, maxResponseBytes: 16384, maxRecords: 16, maxWork: 100000, maxExecutionTimeMs: 3000, maxNetworkRequests: 8, upstreamTimeoutMs: 1000, maxUpstreams: 16 };
function sessionProbes(queryWire) {
  const signal = new AbortController().signal;
  const platform = createIsolatedPorts();
  const session = createDnsSession();
  const state0 = session.initialize(queryWire, { limits, signal, platform });
  const view0 = session.view(state0);
  const noOpQuery = session.commit(state0, { candidate: { query: structuredClone(view0.query) } }, {}, { limits, signal, platform });
  const seed = parseMessage(buildResponse(view0.query, { answers: [{ name: 'example.com', rtype: TYPES.A, class: 1, ttl: 41, rdata: { A: { addr: '192.0.2.41' } } }] }));
  const state1 = session.commit(state0, { candidate: { response: seed } }, {}, { limits, signal, platform });
  const view1 = session.view(state1);
  const noOpResponse = session.commit(state1, { candidate: { response: view1.response } }, {}, { limits, signal, platform });
  const tooMany = parseMessage(buildResponse(view1.query, { answers: [
    { name: 'example.com', rtype: TYPES.A, class: 1, ttl: 42, rdata: { A: { addr: '192.0.2.42' } } },
    { name: 'example.com', rtype: TYPES.A, class: 1, ttl: 43, rdata: { A: { addr: '192.0.2.43' } } },
  ] }));
  let rejected = false;
  try { session.commit(state1, { candidate: { response: tooMany } }, {}, { limits: { ...limits, maxRecords: 1 }, signal, platform }); }
  catch { rejected = true; }
  return {
    noOpQueryIdentity: noOpQuery === state0,
    noOpResponseIdentity: noOpResponse === state1,
    rejectedCandidate: rejected,
    previousStateResponsePreserved: session.view(state1).response === view1.response,
  };
}
async function noOpPlanProbes(queryWire) {
  const originalClone = globalThis.structuredClone;
  let clones = 0, finalizations = 0;
  globalThis.structuredClone = (...args) => { clones++; return originalClone(...args); };
  try {
    const base = createDnsSession();
    const session = Object.freeze({ ...base, finish(...args) { finalizations++; return base.finish(...args); } });
    const answer = { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 41, rdata: { A: { addr: '192.0.2.41' } } }] } };
    const noop = { library: 'dns', operation: 'setTtl', input: { ttl: 41 } };
    const run = async end => {
      finalizations = 0; clones = 0;
      const wire = await executeNative(queryWire, { version: 1, resources: {}, steps: [answer, ...Array.from({ length: 64 }, () => noop), ...(end ? [{ end: 'return' }] : [])] }, { session, limits });
      return { finalizations, clones, response: Array.from(wire) };
    };
    return [await run(false), await run(true)];
  } finally { globalThis.structuredClone = originalClone; }
}
export default { async fetch(request) {
  let calls = 0;
  const events = [];
  const outgoingQueries = [];
  let requestId;
  try {
    const body = await request.json();
    requestId = body.requestId ?? 'native-ownership-request';
    const queryWire = Uint8Array.from(body.query);
    const isolated = createIsolatedPorts();
    const network = Object.freeze({ ...isolated.network, async fetch(request) { calls++; outgoingQueries.push(Array.from(new Uint8Array(await request.arrayBuffer()))); throw new Error('controlled optional upstream failure'); } });
    const ports = Object.freeze({ ...isolated, network });
    const config = body.config ?? {
      version: 1,
      resources: { dns: { upstreams: { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } }, cache: { read: false, write: false, maxTtl: 0 } } },
      steps: [
        { library: 'dns', operation: 'answer', input: { records: [{ name: 'example.com', type: 'A', ttl: 41, rdata: { A: { addr: '192.0.2.41' } } }] } },
        { library: 'dns', operation: 'query', input: { upstream: 'resolver' }, onError: 'continue' },
      ],
    };
    const originalInput = queryWire.slice();
    const requestLimits = body.limits ? { ...limits, ...body.limits } : limits;
    const onEvent = event => {
      events.push(event);
      if (body.mutateCallerWire) queryWire.fill(0);
      if (body.throwObserver) throw new Error('private-observer-secret');
      if (body.asyncObserverReject) return Promise.reject(new Error('private-async-observer-secret'));
    };
    const response = await executeDnsPlan(queryWire, config, { ports, limits: requestLimits, requestId, onEvent });
    const noOpPlans = body.noOpPlanProbes ? await noOpPlanProbes(originalInput) : undefined;
    return Response.json({ response: Array.from(response), calls, events, outgoingQueries, probes: sessionProbes(originalInput), noOpPlans, requestId });
  } catch (error) { return Response.json({ error: String(error?.message ?? error), code: error?.code, calls, events, outgoingQueries, requestId }, { status: 400 }); }
} };
