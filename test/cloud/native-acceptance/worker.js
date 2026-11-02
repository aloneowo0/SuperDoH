import { executeDnsPlan } from '../../../src/native/application.js';
import { cases, fromHex, toHex } from './fixtures.mjs';

function equalBytes(left, right) {
  if (left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index++) if (left[index] !== right[index]) return false;
  return true;
}

function cacheEnvelope(wire) {
  const value = new Uint8Array(16 + wire.byteLength);
  value.set([83, 68, 67, 49]);
  const header = new DataView(value.buffer);
  header.setBigUint64(4, BigInt(Date.now()));
  header.setUint32(12, 60);
  value.set(wire, 16);
  return value;
}

/** Every operation is a hermetic fixed response or an immediate deny; no mock charges budgets. */
function controlledPorts(testCase, portCalls) {
  const responseWire = testCase.upstreamResponseHex ? fromHex(testCase.upstreamResponseHex) : undefined;
  const rawCachedResponse = testCase.cacheResponseHex ? fromHex(testCase.cacheResponseHex) : undefined;
  const cachedResponseWire = rawCachedResponse && testCase.cacheEnvelope ? cacheEnvelope(rawCachedResponse) : rawCachedResponse;
  const expectedQueryWire = fromHex(testCase.expectedUpstreamQueryHex ?? testCase.queryHex);
  const checkQuery = query => {
    if (!equalBytes(query, expectedQueryWire)) throw new Error('Acceptance fixture received an unexpected upstream DNS query.');
  };
  const network = Object.freeze({
    async fetch(request, signal) {
      portCalls.https++;
      const url = new URL(request.url);
      if (testCase.listResponse !== undefined) {
        if (request.method !== 'GET' || url.href !== 'https://lists.fixture.invalid/domains.txt') throw new Error('Acceptance fixture received an unexpected list request.');
        return new Response(testCase.listResponse, { status: 200, headers: { 'content-type': 'text/plain' } });
      }
      if (testCase.addressResponse !== undefined) {
        if (request.method !== 'GET' || url.origin !== 'https://geo.fixture.invalid' || url.pathname !== '/lookup' || url.searchParams.get('ip') !== testCase.addressIp) throw new Error('Acceptance fixture received an unexpected address attribution request.');
        return new Response(JSON.stringify(testCase.addressResponse), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (testCase.upstreamTransport !== 'https' || !responseWire) throw new Error('Acceptance fixture forbids HTTPS egress.');
      if (request.method !== 'POST' || request.url !== 'https://fixture.invalid/dns-query') throw new Error('Acceptance fixture received an unexpected HTTPS target.');
      if (request.headers.get('accept') !== 'application/dns-message' || request.headers.get('content-type') !== 'application/dns-message') throw new Error('Acceptance fixture received invalid DNS-over-HTTPS headers.');
      checkQuery(new Uint8Array(await request.arrayBuffer()));
      if (testCase.fetchFailure) throw new Error('Fixed upstream failure fixture.');
      if (testCase.cancelAfterMs !== undefined) {
        return await new Promise((_, reject) => {
          const abort = () => reject(signal.reason ?? new Error('Acceptance fixture cancelled.'));
          if (signal.aborted) abort();
          else signal.addEventListener('abort', abort, { once: true });
        });
      }
      return new Response(responseWire.slice(), { status: 200, headers: { 'content-type': 'application/dns-message' } });
    },
    async queryTcp(target, query, maximumBytes) {
      portCalls.tcp++;
      if (testCase.upstreamTransport !== 'tcp' || !responseWire) throw new Error('Acceptance fixture forbids TCP egress.');
      if (!target || target.transport !== 'tcp' || target.address !== '192.0.2.53' || target.port !== 53) throw new Error('Acceptance fixture received an unexpected TCP target.');
      checkQuery(query);
      if (responseWire.byteLength > maximumBytes) throw new RangeError('Acceptance fixture response exceeds the configured limit.');
      return responseWire.slice();
    },
    connect() {
      portCalls.connect++;
      throw new Error('Acceptance fixture forbids socket egress.');
    },
  });
  const cache = Object.freeze({
    async get(_key, maximumBytes, signal) {
      if (signal.aborted) throw signal.reason;
      if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 0) throw new RangeError('Invalid cache read bound in acceptance fixture.');
      if (testCase.trackCacheCalls) portCalls.cacheGet++;
      if (cachedResponseWire) {
        if (cachedResponseWire.byteLength > maximumBytes) throw new RangeError('Acceptance fixture cache response exceeds the configured limit.');
        return cachedResponseWire.slice();
      }
      return undefined;
    },
    async put(_key, value, _ttlSeconds, signal) {
      if (signal.aborted) throw signal.reason;
      if (!(value instanceof Uint8Array)) throw new TypeError('Acceptance cache accepts only bytes.');
      if (testCase.trackCacheCalls) portCalls.cachePut++;
    },
  });
  const clock = Object.freeze({
    now: () => Date.now(),
    setTimeout: (callback, delay) => setTimeout(callback, delay),
    clearTimeout: timer => clearTimeout(timer),
  });
  return Object.freeze({ clock, network, cache });
}

export default {
  async fetch(request, env) {
    const route = new URL(request.url).pathname.split('/').filter(Boolean);
    if (request.method !== 'POST' || route[0] !== 'run' || route.length !== 2) return new Response('not found', { status: 404 });
    if (!env.ACCEPTANCE_TOKEN || request.headers.get('authorization') !== `Bearer ${env.ACCEPTANCE_TOKEN}`) return new Response('unauthorized', { status: 401 });
    const expiresAt = Number(env.ACCEPTANCE_EXPIRES_AT);
    if (!Number.isFinite(expiresAt) || Date.now() > expiresAt) return new Response('expired', { status: 410 });
    const id = route[1];
    const testCase = cases.find(item => item.id === id);
    if (!testCase) return Response.json({ error: 'unknown-case' }, { status: 400 });

    const portCalls = { https: 0, tcp: 0, connect: 0 };
    if (testCase.trackCacheCalls) { portCalls.cacheGet = 0; portCalls.cachePut = 0; }
    const events = [];
    const controller = new AbortController();
    const cancellationTimer = testCase.cancelAfterMs === undefined
      ? undefined
      : setTimeout(() => controller.abort(), testCase.cancelAfterMs);
    try {
      const response = await executeDnsPlan(fromHex(testCase.queryHex), testCase.configuration, {
        ports: controlledPorts(testCase, portCalls),
        limits: testCase.limits,
        signal: controller.signal,
        context: { client: { ip: '192.0.2.44', asn: 64512, country: 'ZZ' }, edge: { colo: 'TST' } },
        embedded: testCase.embedded,
        bindings: testCase.bindings,
        onEvent: event => events.push({ event: event.event, code: event.code, location: event.location, actionType: event.actionType, disposition: event.disposition }),
      });
      if (testCase.expectedEventCode && !events.some(event => event.code === testCase.expectedEventCode)) return Response.json({ suite: 'native-cloud-acceptance-v1', id, portCalls, eventMismatch: testCase.expectedEventCode, events }, { status: 500, headers: { 'cache-control': 'no-store' } });
      return Response.json({ suite: 'native-cloud-acceptance-v1', id, mode: testCase.mode, responseHex: toHex(response), portCalls, ...(testCase.expectedEventCode ? { events } : {}) }, { headers: { 'cache-control': 'no-store' } });
    } catch (error) {
      return Response.json({
        suite: 'native-cloud-acceptance-v1', id, portCalls, events,
        error: { code: error?.code ?? 'EXECUTION_FAILED', message: String(error?.message ?? 'Execution failed') },
      }, { status: 422, headers: { 'cache-control': 'no-store' } });
    } finally {
      if (cancellationTimer !== undefined) clearTimeout(cancellationTimer);
    }
  },
};
