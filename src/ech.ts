/**
 * Policy-driven Encrypted Client Hello (ECH) fetcher, TLS probe, cache, and HTTPS RR injector
 * backed by `@superdoh/dns/ech` native `wire -> wire` WASM operations and `@superdoh/ech-probe`.
 */

import { TYPES, normalizeDomainName, query, type ParsedMessage } from '@superdoh/dns';
import { inspectHttps, parseEchConfigList, rewriteHttpsEch } from '@superdoh/dns/ech';
import { probeEch, probeWithConnect } from '@superdoh/ech-probe';
import { queryDualPath } from './upstream.js';
import type { CachedEchConfig, EchPolicy, Env, WorkerConfig } from './types.js';

export const FRESH_TTL_MS = 600_000;
export const STALE_TTL_MS = 3_600_000;

const DEFAULT_ALPN: readonly string[] = ['h2', 'h3'];

export type EchInjectionStatus =
  | 'injected'
  | 'built'
  | 'rcode_not_noerror'
  | 'unchanged'
  | 'failed';

export interface InjectHttpsEchResult {
  readonly wire: Uint8Array;
  readonly changed: boolean;
  readonly status: EchInjectionStatus;
}

interface TimestampedEchCache {
  readonly ts: number;
  readonly data: CachedEchConfig;
}

const echCache = new Map<string, TimestampedEchCache>();
const inFlight = new Map<string, Promise<CachedEchConfig | null>>();
let cacheGeneration = 0;

function randomQueryId(): number {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  return arr[0]!;
}

function policyCacheKey(policy: EchPolicy): string {
  const alpnSuffix =
    policy.defaultAlpn && policy.defaultAlpn.length > 0
      ? `:alpn=${policy.defaultAlpn.join('|')}`
      : '';
  if (policy.kind === 'dns') {
    return `dns:${normalizeDomainName(policy.domain)}${alpnSuffix}`;
  }
  const targetsKey = policy.targets
    .map((t) => `${t.hostname}:${t.port ?? 443}:${t.serverName}`)
    .join(',');
  const preferredSuffix =
    policy.preferredPublicNames && policy.preferredPublicNames.length > 0
      ? `:${policy.preferredPublicNames.join('|')}`
      : '';
  return `tls:${targetsKey}${preferredSuffix}${alpnSuffix}`;
}

/**
 * Filter and reorder an RFC 9849 `ECHConfigList` so entries matching `preferredPublicNames`
 * (case-insensitive, in `preferredPublicNames` priority order) are kept.
 * Falls back to the canonical full list when `preferredPublicNames` is empty or 0 entries match.
 */
export function filterEchConfigListBase64(
  base64OrBytes: string | Uint8Array,
  preferredPublicNames?: readonly string[],
): string {
  const parsed = parseEchConfigList(base64OrBytes);
  if (!preferredPublicNames || preferredPublicNames.length === 0) {
    return parsed.base64;
  }

  const rawEntries: Uint8Array[] = [];
  let offset = 2;
  for (let i = 0; i < parsed.configs.length; i++) {
    if (offset + 4 > parsed.bytes.byteLength) {
      return parsed.base64;
    }
    const entryLen = (parsed.bytes[offset + 2]! << 8) | parsed.bytes[offset + 3]!;
    const nextOffset = offset + 4 + entryLen;
    if (nextOffset > parsed.bytes.byteLength) {
      return parsed.base64;
    }
    rawEntries.push(parsed.bytes.subarray(offset, nextOffset));
    offset = nextOffset;
  }

  const matchedSlices: Uint8Array[] = [];
  const used = new Uint8Array(parsed.configs.length);
  let totalMatchedBytes = 0;

  for (let p = 0; p < preferredPublicNames.length; p++) {
    const wanted = preferredPublicNames[p]!.trim().toLowerCase().replace(/\.+$/, '');
    if (wanted.length === 0) continue;

    for (let i = 0; i < parsed.configs.length; i++) {
      if (used[i] === 1) continue;
      const cfg = parsed.configs[i]!;
      if (!cfg.known) continue;
      const pubName = cfg.publicName.trim().toLowerCase().replace(/\.+$/, '');
      if (pubName === wanted) {
        used[i] = 1;
        const slice = rawEntries[i]!;
        matchedSlices.push(slice);
        totalMatchedBytes += slice.byteLength;
      }
    }
  }

  if (matchedSlices.length === 0) {
    return parsed.base64;
  }

  const filteredBytes = new Uint8Array(2 + totalMatchedBytes);
  filteredBytes[0] = (totalMatchedBytes >>> 8) & 0xff;
  filteredBytes[1] = totalMatchedBytes & 0xff;
  let writeOffset = 2;
  for (let i = 0; i < matchedSlices.length; i++) {
    const slice = matchedSlices[i]!;
    filteredBytes.set(slice, writeOffset);
    writeOffset += slice.byteLength;
  }

  return parseEchConfigList(filteredBytes).base64;
}

async function refreshDnsEch(
  policy: Extract<EchPolicy, { kind: 'dns' }>,
  config: WorkerConfig,
  env: Env | undefined,
  cacheKey: string,
  gen: number,
): Promise<CachedEchConfig | null> {
  try {
    const queryWire = query(policy.domain, TYPES.HTTPS, { id: randomQueryId(), edns: true });
    const res = await queryDualPath(queryWire, config.upstreams, {
      timeoutMs: config.hardTimeoutMs,
      ecsProtectMs: config.ecsProtectMs,
      blockedCidrs: config.blockedCidrs,
      foreignOnly: true,
      connectFn: env?.__DNS_CONNECT__,
      accept: (_evalRes, respWire) => {
        try {
          return inspectHttps(respWire).echConfigs.length > 0;
        } catch {
          return false;
        }
      },
    });

    if (!res.ok || res.classification !== 'positive') return null;

    const summary = inspectHttps(res.wire);
    const base64 = summary.echConfigs[0];
    if (!base64) return null;

    const alpn =
      policy.defaultAlpn !== undefined && policy.defaultAlpn.length > 0
        ? policy.defaultAlpn
        : summary.alpn.length > 0
          ? summary.alpn
          : DEFAULT_ALPN;
    const data: CachedEchConfig = { base64, alpn };
    if (gen === cacheGeneration) {
      echCache.set(cacheKey, { ts: Date.now(), data });
    }
    return data;
  } catch (err) {
    console.warn(`[ech] dns refresh failed for ${policy.domain}:`, err);
    return null;
  }
}

async function refreshTlsProbeEch(
  policy: Extract<EchPolicy, { kind: 'tls-probe' }>,
  config: WorkerConfig,
  env: Env | undefined,
  cacheKey: string,
  gen: number,
): Promise<CachedEchConfig | null> {
  const connectFn = env?.__ECH_CONNECT__;
  const timeoutMs = connectFn
    ? config.hardTimeoutMs
    : Math.min(Math.max(config.hardTimeoutMs, 1500), 3000);
  const alpn =
    policy.defaultAlpn !== undefined && policy.defaultAlpn.length > 0
      ? policy.defaultAlpn
      : DEFAULT_ALPN;

  let lastError: unknown = null;

  for (let i = 0; i < policy.targets.length; i++) {
    const target = policy.targets[i]!;
    try {
      const options = {
        hostname: target.hostname,
        ...(target.port !== undefined ? { port: target.port } : {}),
        serverName: target.serverName,
        alpn: ['h2'] as const,
        timeoutMs,
      };
      const result = connectFn
        ? await probeWithConnect(connectFn, options)
        : await probeEch(options);

      const base64 = filterEchConfigListBase64(result.base64, policy.preferredPublicNames);
      const data: CachedEchConfig = {
        base64,
        alpn,
      };
      if (gen === cacheGeneration) {
        echCache.set(cacheKey, { ts: Date.now(), data });
      }
      return data;
    } catch (err) {
      lastError = err;
    }
  }

  console.warn(
    `[ech] tls-probe failed across ${policy.targets.length} target(s):`,
    lastError instanceof Error ? lastError.message : String(lastError ?? 'unknown error'),
  );
  return null;
}

/**
 * Fetch an ECH configuration for a declarative `EchPolicy` with single-flight dedup
 * and 10-minute fresh / 1-hour stale-while-revalidate caching.
 */
export async function getEchConfig(
  policy: EchPolicy,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<CachedEchConfig | null> {
  const key = policyCacheKey(policy);
  const now = Date.now();
  const cached = echCache.get(key);
  if (cached && now - cached.ts < FRESH_TTL_MS) {
    return cached.data;
  }

  let task = inFlight.get(key);
  if (!task) {
    const gen = cacheGeneration;
    const promise = (
      policy.kind === 'dns'
        ? refreshDnsEch(policy, config, env, key, gen)
        : refreshTlsProbeEch(policy, config, env, key, gen)
    ).finally(() => {
      if (inFlight.get(key) === promise) {
        inFlight.delete(key);
      }
    });
    inFlight.set(key, promise);
    task = promise;
  }

  if (cached && now - cached.ts < STALE_TTL_MS && execCtx !== undefined) {
    execCtx.waitUntil(task.then(() => {}));
    return {
      base64: cached.data.base64,
      alpn: cached.data.alpn,
      stale: true,
    };
  }

  const fresh = await task;
  if (fresh) return fresh;

  const staleCandidate = echCache.get(key);
  if (staleCandidate && Date.now() - staleCandidate.ts < STALE_TTL_MS) {
    console.warn(`[ech] serving stale ECH config for ${key}`);
    return {
      base64: staleCandidate.data.base64,
      alpn: staleCandidate.data.alpn,
      stale: true,
    };
  }

  console.warn(`[ech] no ECH config available for ${key}`);
  return null;
}

/**
 * Single-pass `wire -> wire` HTTPS(65) ECH injection or synthesis via `@superdoh/dns/ech`.
 */
export function injectHttpsEch(
  responseWire: Uint8Array,
  _clientQuery: ParsedMessage | null,
  clientWire: Uint8Array,
  policy: EchPolicy,
  echConfig: CachedEchConfig,
  forceStripHints = false,
  forceStripCname = false,
): InjectHttpsEchResult {
  try {
    return rewriteHttpsEch(responseWire, clientWire, echConfig.base64, {
      alpn: echConfig.alpn,
      stripCname: policy.stripCname === true || forceStripCname,
      stripHints: policy.stripHints === true || forceStripHints,
      overrideAlpn: policy.defaultAlpn !== undefined && policy.defaultAlpn.length > 0,
      ttl: 300,
    });
  } catch (err) {
    console.warn('[ech] injectHttpsEch failed:', err);
    return { wire: responseWire, changed: false, status: 'failed' };
  }
}

/**
 * If an ECH refresh for `policy` is currently in flight in this isolate, await it
 * so concurrent `A` responses do not outrun cold `HTTPS(65)` synthesis past Chromium's
 * 50ms `HttpsSvcbExtraTime` deadline (starts zero network requests if idle).
 */
export async function waitForInFlightEch(policy: EchPolicy): Promise<void> {
  const pending = inFlight.get(policyCacheKey(policy));
  if (pending) {
    await pending;
  }
}

/** Clear all module-level ECH caches and in-flight promises (test-only helper). */
export function __resetEchCachesForTests(): void {
  cacheGeneration++;
  echCache.clear();
  inFlight.clear();
}
