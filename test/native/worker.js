import { executeDnsPlan } from '../../src/native/application.js';
import { executeNative } from '../../src/native/index.js';
import { createDnsSession } from '../../lib/dns/session.js';
import { loadLimits } from '../../src/rules/limits.js';
import { createIsolatedPorts, createWorkerPorts } from '../../src/platform/ports.js';
import * as testRegistry from './.generated-libraries.js';
function mockPorts(options = {}) {
  const isolated = createIsolatedPorts();
  const calls = { https: 0, tcp: 0, target: null, cancelled: 0 };
  const response = () => Uint8Array.from(options.upstreamResponse ?? []);
  const network = Object.freeze({
    async fetch(request, signal) {
      calls.https += 1;
      calls.target = request.url;
      if (options.hang) await new Promise((resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
      if (options.lateResponseMs) await new Promise(resolve => setTimeout(resolve, options.lateResponseMs));
      if (options.lateResponseMs) return new Response(new ReadableStream({ cancel() { calls.cancelled += 1; } }), { headers: { 'Content-Type': 'application/dns-message' } });
      if (options.dataResponse !== undefined && request.url.includes('lists.fixture.invalid')) return new Response(options.dataResponse, { headers: { 'Content-Type': 'text/plain' } });
      if (options.addressResponse !== undefined && request.url.includes('geo.fixture.invalid')) return new Response(JSON.stringify(options.addressResponse), { headers: { 'Content-Type': 'application/json' } });
      return new Response(response(), { headers: { 'Content-Type': 'application/dns-message' } });
    },
    async queryTcp(target, _query, _maximum, budget) {
      calls.tcp += 1;
      calls.target = target;
      budget.check();
      if (options.hangTcp) await new Promise((resolve, reject) => budget.signal.addEventListener('abort', () => { calls.tcpCancelled = (calls.tcpCancelled ?? 0) + 1; reject(budget.signal.reason); }, { once: true }));
      return response();
    },
    connect(target, connectionOptions) {
      calls.connect = (calls.connect ?? 0) + 1;
      calls.connectTarget = target;
      let resolveClosed, closeCounted = false;
      const closed = new Promise(resolve => { resolveClosed = resolve; });
      return {
        opened: options.hangConnect ? new Promise(() => {}) : Promise.resolve(),
        closed, readable: new ReadableStream(), writable: new WritableStream(),
        close() { if (!closeCounted) { closeCounted = true; calls.connectClosed = (calls.connectClosed ?? 0) + 1; resolveClosed(); } return Promise.resolve(); },
        connectionOptions,
      };
    },
  });
  const cache = Object.freeze({ async get(_key, _maximumBytes, signal) {
    if (options.lateCacheMs) {
      calls.cache = (calls.cache ?? 0) + 1;
      await new Promise((resolve, reject) => {
        const timer = setTimeout(resolve, options.lateCacheMs);
        signal.addEventListener('abort', () => { clearTimeout(timer); calls.cacheCancelled = (calls.cacheCancelled ?? 0) + 1; reject(signal.reason); }, { once: true });
      });
    }
    return undefined;
  }, async put() {} });
  return { ports: Object.freeze({ ...isolated, network, cache }), calls };
}
export default { async fetch(request) {
  const body = await request.json();
  if (body.cacheReadLimitProbe) {
    const platform = createWorkerPorts(), controller = new AbortController();
    const key = `native-cache-limit-${crypto.randomUUID()}`;
    await platform.cache.put(key, Uint8Array.of(1, 2, 3), 60, controller.signal);
    try {
      await platform.cache.get(key, 2, controller.signal);
      return Response.json({ code: 'UNEXPECTED_SUCCESS' });
    } catch (error) {
      return Response.json({ code: error && typeof error === 'object' && 'code' in error ? error.code : 'NO_CODE' });
    }
  }
  if (body.candidateEvidenceProbe) {
    const session = createDnsSession(), queryWire = Uint8Array.from(body.query), limits = loadLimits(), signal = new AbortController().signal, platform = createIsolatedPorts();
    const options = { limits, signal, platform };
    const state = session.initialize(queryWire, options), otherState = session.initialize(queryWire.slice(), options);
    const transaction = session.begin(state), result = { candidate: { response: {
      id: 0x4242, flags: 0x8180, questions: [{ name: 'example.com', rtype: 1, class: 1 }], answers: [], authority: [], additional: [],
    } } };
    const token = session.prepareCandidate(state, result.candidate, transaction, options);
    let wrongStateRejected = false, wrongTransactionRejected = false, wrongCandidateRejected = false, staleStateRejected = false, replayRejected = false, semanticCandidateRejected = false;
    try { session.prepareCandidate(state, { query: state && session.view(state).query }, transaction, options, { kind: 'dns-query-wire', queryWire }); } catch { semanticCandidateRejected = true; }
    try { session.commit(otherState, result, transaction, options, token); } catch { wrongStateRejected = true; }
    try { session.commit(state, result, session.begin(state), options, token); } catch { wrongTransactionRejected = true; }
    try { session.commit(state, { candidate: structuredClone(result.candidate) }, transaction, options, token); } catch { wrongCandidateRejected = true; }
    const staleCandidate = { response: { id: 0x4242, flags: 0x8180, questions: [{ name: 'example.com', rtype: 1, class: 1 }], answers: [], authority: [], additional: [] } };
    const staleTransaction = session.begin(state), staleToken = session.prepareCandidate(state, staleCandidate, staleTransaction, options);
    const advanced = session.commit(state, { candidate: { response: { ...staleCandidate.response, flags: 0x8181 } } }, session.begin(state), options);
    try { session.commit(advanced, { candidate: staleCandidate }, staleTransaction, options, staleToken); } catch { staleStateRejected = true; }
    result.candidate.response.answers.push({ name: 'example.com', rtype: 1, class: 1, ttl: 1, rdata: { A: { addr: '192.0.2.1' } } });
    const committed = session.commit(state, result, transaction, options, token);
    try { session.commit(state, result, transaction, options, token); } catch { replayRejected = true; }
    return Response.json({
      wrongStateRejected, wrongTransactionRejected, wrongCandidateRejected, staleStateRejected, replayRejected, semanticCandidateRejected,
      committedAnswerCount: session.view(committed).response.answers.length,
      evidenceFrozen: Object.isFrozen(token),
    });
  }
  if (body.mutateView) {
    const query = Object.freeze({ name: 'example.com' });
    const state = { query };
    const session = {
      initialize() { return state; },
      view(value) { return Object.freeze({ query: value.query }); },
      begin() { return Object.freeze({}); },
      commit(value) { return value; },
      finish(value) { return value.query.name; },
    };
    try { await executeNative(Uint8Array.from(body.query), body.config, { session, ports: createIsolatedPorts(), registry: testRegistry }); }
    catch (error) { return Response.json({ error: error.message, stateQuery: state.query.name }, { status: 400 }); }
  }
  const fixture = mockPorts(body.options);
  const events = [];
  const controller = body.options?.cancelAfterMs ? new AbortController() : undefined;
  const cancellationTimer = controller ? setTimeout(() => controller.abort(new Error('test request cancelled')), body.options.cancelAfterMs) : undefined;
  const options = { ...body.options, ...(controller ? { signal: controller.signal } : {}), onEvent: event => events.push(event), ports: fixture.ports, registry: testRegistry };
  if (body.preparedCandidateProbe) {
    const base = createDnsSession();
    let prepareCount = 0, latestResponseWire;
    const session = { ...base, prepareCandidate(state, candidate, transaction, options, evidence) {
      prepareCount += 1;
      if (evidence?.responseWire instanceof Uint8Array) latestResponseWire = evidence.responseWire.slice();
      return base.prepareCandidate(state, candidate, transaction, options, evidence);
    } };
    try {
      const response = await executeNative(Uint8Array.from(body.query), body.config, { ...options, session });
      const wireReused = latestResponseWire instanceof Uint8Array && response.byteLength === latestResponseWire.byteLength && response.every((byte, index) => byte === latestResponseWire[index]);
      return Response.json({ response: Array.from(response), calls: fixture.calls, events, prepareCount, wireReused });
    }
    catch (error) { return Response.json({ error: error.message, calls: fixture.calls, events, prepareCount }, { status: 400 }); }
  }
  try { return Response.json({ response: Array.from(await executeDnsPlan(Uint8Array.from(body.query), body.config, options)), calls: fixture.calls, events }); }
  catch (error) {
    if (body.options?.lateResponseMs) await new Promise(resolve => setTimeout(resolve, body.options.lateResponseMs + 5));
    return Response.json({ error: error.message, calls: fixture.calls, events }, { status: 400 });
  } finally { if (cancellationTimer) clearTimeout(cancellationTimer); }
} };
