import { configureDataResources, compileDataAction, executeDataAction, createDataProjection } from '../../src/native/data/index.js';

const limits = Object.freeze({
  maxIpLists: 16, maxIpListEntries: 4096, maxIpListBytes: 262144, maxIpListStateBytes: 4194304,
  maxDomainLists: 16, maxDomainListEntries: 4096, maxDomainListBytes: 262144, maxDomainListStateBytes: 4194304,
  maxAddressSources: 16, maxAttributionAddresses: 16, maxAttributionBytes: 16384,
  domainListTimeoutMs: 1500, ipListTimeoutMs: 2000, attributionTimeoutMs: 1500,
  maxDataCacheStates: 64, maxDataCacheBytes: 4194304,
});

function ports(signal, onNetwork) {
  const cached = new Map();
  const clock = Object.freeze({ now: () => Date.now(), setTimeout, clearTimeout });
  const network = Object.freeze({
    async fetch(request, requestSignal) {
      if (signal.aborted || requestSignal.aborted) throw new Error('request cancelled');
      onNetwork();
      const url = new URL(request.url);
      if (url.hostname === 'lists.fixture.invalid' && url.pathname === '/domains.json') {
        return Response.json(['ads.example', 'block.test'], { headers: { 'content-type': 'application/json' } });
      }
      if (url.hostname === 'geo.fixture.invalid' && url.pathname === '/address') {
        const address = url.searchParams.get('ip');
        if (!address) throw new Error('missing fixed test address');
        return Response.json({ address, meta: { asn: 64512, country: 'ZZ' } }, { headers: { 'content-type': 'application/json' } });
      }
      throw new Error('acceptance fixture rejects outbound destination');
    },
    async queryTcp() { throw new Error('DNS TCP is not enabled in the Native data fixture.'); },
  });
  const cache = Object.freeze({
    async get(key, maximumBytes, requestSignal) {
      if (requestSignal.aborted) throw new Error('request cancelled');
      const value = cached.get(key);
      if (!value) return undefined;
      if (value.byteLength > maximumBytes) throw new RangeError('cache byte limit exceeded');
      return value.slice();
    },
    async put(key, value, ttlSeconds, requestSignal) {
      if (requestSignal.aborted) throw new Error('request cancelled');
      if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) throw new RangeError('invalid cache lifetime');
      cached.set(key, value.slice());
    },
  });
  return Object.freeze({ clock, network, cache });
}

export default {
  async fetch(request) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/run') return new Response('not found', { status: 404 });
    let input;
    try { input = await request.json(); }
    catch { return Response.json({ error: { code: 'INVALID_INPUT' } }, { status: 400 }); }
    const controller = new AbortController();
    request.signal.addEventListener('abort', () => controller.abort(request.signal.reason), { once: true });
    let networkRequests = 0;
    const platform = ports(controller.signal, () => { networkRequests++; });
    const sharedBudget = Object.freeze({
      signal: controller.signal,
      check() { if (controller.signal.aborted) throw Object.assign(new Error('request cancelled'), { code: 'REQUEST_CANCELLED' }); },
      async run(callback) { this.check(); return callback(); },
      child() { return this; },
      spendNetwork() { networkRequests++; },
      spendWork() {}, dispose() {},
    });
    try {
      const resources = configureDataResources(input.resources, { limits, embedded: input.embedded ?? { domainLists: {}, ipLists: {} }, bindings: {} });
      const values = Object.create(null);
      for (const step of input.actions ?? []) {
        const { as, ...action } = step;
        const plan = compileDataAction(action, resources, { limits });
        const result = await executeDataAction(plan, { view: input.view ?? {}, platform, budget: sharedBudget, signal: sharedBudget.signal });
        if (typeof as === 'string') values[as] = result.value;
        else values[`step${Object.keys(values).length}`] = result.value;
      }
      const data = createDataProjection(input.projection ?? {}, resources);
      return Response.json({ values, data, networkRequests }, { headers: { 'cache-control': 'no-store' } });
    } catch (error) {
      return Response.json({ error: { code: error?.code ?? 'DATA_EXECUTION_FAILED' }, networkRequests }, { status: 422, headers: { 'cache-control': 'no-store' } });
    } finally { sharedBudget.dispose(); }
  },
};
