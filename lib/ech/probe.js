// @ts-check
import { parseEchConfigList } from '../ech-probe/config.js';
import { probeWithConnect } from '../ech-probe/internal/probe.js';
import { directEch, EchOperationError, mapProbeError } from './internal.js';

/** @typedef {{hostname: string; port: number; serverName: string; alpn: string[]; timeoutMs: number; maxBytes: number; verifyCertificate: boolean; caCertificates?: Uint8Array[]; cacheTtl: number}} ProbeOptions */
/** @typedef {import('../library-protocol.js').OperationContext & {platform: import('../platform-ports.js').PlatformPorts}} ProbeContext */
/** @typedef {ProbeOptions & {caCertificates?: Array<Uint8Array | string>}} ProbeIdentityOptions */

/** @param {ProbeIdentityOptions} options */
export async function probeCacheKey(options) {
  const trust = options.caCertificates?.map(anchor => typeof anchor === 'string' ? { pem: anchor } : { bytes: Array.from(anchor) });
  const encoded = new TextEncoder().encode(JSON.stringify({ hostname: options.hostname, port: options.port, serverName: options.serverName,
    alpn: options.alpn, timeoutMs: options.timeoutMs, maxBytes: options.maxBytes, verifyCertificate: options.verifyCertificate,
    caCertificates: trust, cacheTtl: options.cacheTtl }));
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  const hex = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
  return `ech-probe:v1:${hex}`;
}

/**
 * Probe ECH through the injected generic socket/cache ports. The shared signal reaches
 * the probe and cache calls; network port accounting is automatic, not duplicated here.
 * @param {ProbeOptions} options
 * @param {ProbeContext} context
 * @param {import('../library-protocol.js').RequestLimits} limits
 */
export async function executeProbe(options, context, limits) {
  const overallCap = Number.isSafeInteger(limits.maxExecutionTimeMs) && limits.maxExecutionTimeMs > 0 ? limits.maxExecutionTimeMs : 60000;
  const actionCap = Number.isSafeInteger(limits.maxEchProbeTimeoutMs) && limits.maxEchProbeTimeoutMs > 0 ? limits.maxEchProbeTimeoutMs : 60000;
  const timeoutMs = Math.min(options.timeoutMs, 60000, overallCap, actionCap);
  const byteCap = Number.isSafeInteger(limits.maxEchProbeBytes) && limits.maxEchProbeBytes >= 1024 ? Math.min(1048576, limits.maxEchProbeBytes) : 1048576;
  const maxBytes = Math.min(options.maxBytes, byteCap);
  if (maxBytes < 1024) throw new EchOperationError('RESOURCE_LIMIT', 'ECH probe exceeds its configured byte limit.');
  const effective = { ...options, timeoutMs, maxBytes };
  const cache = context.platform.cache;
  const key = options.cacheTtl > 0 ? await probeCacheKey(effective) : undefined;
  if (key) {
    try {
      const cached = await context.budget.run(() => cache.get(key, maxBytes, context.signal));
      if (cached !== undefined) {
        parseEchConfigList(cached);
        context.budget.check();
        return Object.freeze({ ...directEch(toBase64(cached)), source: 'probe' });
      }
    } catch (error) {
      try { context.budget.check(); } catch (failure) { throw failure; }
      throw new EchOperationError('CACHE_FAILED', 'ECH probe cache operation failed.', { cause: error });
    }
  }
  context.budget.check();
  const connect = context.platform.network.connect;
  if (typeof connect !== 'function') throw new EchOperationError('ECH_PROBE_UNAVAILABLE', 'The network socket port is unavailable.');
  let result;
  try {
    result = await context.budget.run(() => probeWithConnect(connect, {
      hostname: options.hostname, port: options.port, serverName: options.serverName,
      alpn: options.alpn, timeoutMs, maxBytes, signal: context.signal,
      verifyCertificate: options.verifyCertificate,
      ...(options.caCertificates === undefined ? {} : { caCertificates: options.caCertificates }),
    }));
  } catch (error) { throw mapProbeError(error, context.budget); }
  let candidate;
  try { candidate = directEch(toBase64(result.bytes)); }
  catch (error) { throw new EchOperationError('ECH_INVALID', 'ECH probe returned an invalid ECHConfigList.', { cause: error }); }
  context.budget.check();
  if (key && options.cacheTtl > 0) {
    try { await context.budget.run(() => cache.put(key, candidate.bytes.slice(), options.cacheTtl, context.signal)); }
    catch (error) {
      try { context.budget.check(); } catch (failure) { throw failure; }
      throw new EchOperationError('CACHE_FAILED', 'ECH probe cache operation failed.', { cause: error });
    }
  }
  return Object.freeze({ ...candidate, source: 'probe' });
}
/** @param {Uint8Array} bytes */
function toBase64(bytes) {
  let text = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) text += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  return btoa(text);
}
