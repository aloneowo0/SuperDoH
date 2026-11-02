import { queryStream } from '../doh/dns-stream.js';
import { connect } from 'cloudflare:sockets';

const CACHE_READ_CEILING = 16 * 1024 * 1024;
function cacheLimitError() { return Object.assign(new RangeError('Configured resource limit exceeded.'), { code: 'RESOURCE_LIMIT' }); }
/** @param {Response} response @param {number} maximumBytes @param {AbortSignal} signal */
async function readCacheResponse(response, maximumBytes, signal) {
  const cancel = () => { try { void response.body?.cancel().catch(() => {}); } catch { /* Best-effort cleanup. */ } };
  const length = response.headers.get('content-length');
  if (length !== null && /^\d+$/.test(length.trim()) && Number(length.trim()) > maximumBytes) { cancel(); throw cacheLimitError(); }
  if (!response.body) { cancel(); return new Uint8Array(); }
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  const abort = () => { try { void reader.cancel(signal.reason).catch(() => {}); } catch { /* Best-effort cleanup. */ } };
  signal.addEventListener('abort', abort, { once: true });
  try {
    while (true) {
      if (signal.aborted) throw signal.reason;
      const item = await reader.read();
      if (item.done) break;
      size += item.value.byteLength;
      if (size > maximumBytes) throw cacheLimitError();
      chunks.push(item.value);
    }
    const output = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.byteLength; }
    return output;
  } catch (error) { abort(); throw error; }
  finally { signal.removeEventListener('abort', abort); try { reader.releaseLock(); } catch { /* A cancelled read may still settle. */ } }
}

/** @returns {import('../../lib/platform-ports.js').PlatformPorts} */
export function createWorkerPorts() {
  /** @type {import('../../lib/platform-ports.js').ClockPort} */
  const clock = Object.freeze({ now: () => Date.now(), setTimeout: (fn, ms) => setTimeout(fn, ms), clearTimeout: handle => clearTimeout(handle) });
  /** @type {import('../../lib/platform-ports.js').NetworkPort} */
  const network = Object.freeze({
    fetch: (request, signal) => fetch(request, { signal }),
    connect: (target, options = {}) => connect({ hostname: target.hostname, port: target.port }, { secureTransport: options.secureTransport ?? 'off', allowHalfOpen: options.allowHalfOpen ?? false }),
    queryTcp: (target, query, maximum, budget) => {
      if (!target || typeof target !== 'object' || !('transport' in target) || target.transport !== 'tcp') throw new TypeError('Invalid DNS TCP target.');
      return queryStream(/** @type {import('../rules/types.js').ResolvedUpstream & {transport: 'tcp'}} */ (target), query, maximum, budget);
    },
  });
  /** @type {import('../../lib/platform-ports.js').CachePort} */
  const cache = Object.freeze({
    async get(key, maximumBytes, signal) {
      if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 0 || maximumBytes > CACHE_READ_CEILING) throw new RangeError('Invalid cache byte limit.');
      const store = await caches.open('superdoh-native-v1');
      if (signal.aborted) throw signal.reason;
      const pending = store.match(new Request(`https://superdoh-cache.invalid/${encodeURIComponent(key)}`));
      pending.then(response => { if (signal.aborted && response) { try { void response.body?.cancel().catch(() => {}); } catch { /* Best-effort cleanup. */ } } }, () => {});
      const response = await pending;
      return response ? readCacheResponse(response, maximumBytes, signal) : undefined;
    },
    async put(key, value, ttlSeconds, signal) {
      if (signal.aborted) throw signal.reason;
      const store = await caches.open('superdoh-native-v1');
      if (signal.aborted) throw signal.reason;
      await store.put(new Request(`https://superdoh-cache.invalid/${encodeURIComponent(key)}`), new Response(value, { headers: { 'Cache-Control': `max-age=${ttlSeconds}` } }));
      if (signal.aborted) throw signal.reason;
    },
  });
  return Object.freeze({ clock, network, cache });
}

/** Test/runtime-safe default: deny external resources rather than making hidden requests.
 * @returns {import('../../lib/platform-ports.js').PlatformPorts}
 */
export function createIsolatedPorts() {
  /** @type {import('../../lib/platform-ports.js').ClockPort} */
  const clock = Object.freeze({ now: () => Date.now(), setTimeout: (fn, ms) => setTimeout(fn, ms), clearTimeout: handle => clearTimeout(handle) });
  /** @type {import('../../lib/platform-ports.js').NetworkPort} */
  const network = Object.freeze({ fetch: async () => { throw new Error('Network capability is not configured.'); }, queryTcp: async () => { throw new Error('Network capability is not configured.'); }, connect: () => { throw new Error('Network capability is not configured.'); } });
  /** @type {import('../../lib/platform-ports.js').CachePort} */
  const cache = Object.freeze({ get: async () => { throw new Error('Cache capability is not configured.'); }, put: async () => { throw new Error('Cache capability is not configured.'); } });
  return Object.freeze({ clock, network, cache });
}
