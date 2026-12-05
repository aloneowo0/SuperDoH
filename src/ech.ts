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

function getSharedCache(): Cache | null {
  try {
    const storage = (globalThis as unknown as { caches?: { default?: Cache } }).caches;
    return storage?.default ?? null;
  } catch {
    return null;
  }
}

function echSharedCacheUrl(key: string, gen: number): string {
  return `https://ech-cache.superdoh.internal/v1-g${gen}/${encodeURIComponent(key)}`;
}

async function readSharedEchCache(key: string, gen: number): Promise<TimestampedEchCache | null> {
  const cfCache = getSharedCache();
  if (!cfCache) return null;
  try {
    const matched = await cfCache.match(echSharedCacheUrl(key, gen));
    if (!matched) return null;
    const payload = (await matched.json()) as {
      ts?: unknown;
      base64?: unknown;
      alpn?: unknown;
    };
    if (
      !payload ||
      typeof payload !== 'object' ||
      typeof payload.ts !== 'number' ||
      !Number.isFinite(payload.ts) ||
      typeof payload.base64 !== 'string' ||
      payload.base64.length === 0 ||
      !Array.isArray(payload.alpn) ||
      !payload.alpn.every((item): item is string => typeof item === 'string')
    ) {
      return null;
    }
    if (Date.now() - payload.ts >= STALE_TTL_MS) {
      return null;
    }
    const entry: TimestampedEchCache = {
      ts: payload.ts,
      data: {
        base64: payload.base64,
        alpn: payload.alpn,
      },
    };
    if (gen === cacheGeneration) {
      const existing = echCache.get(key);
      if (!existing || existing.ts < entry.ts) {
        echCache.set(key, entry);
      }
    }
    return entry;
  } catch {
    return null;
  }
}

function writeSharedEchCache(
  key: string,
  gen: number,
  entry: TimestampedEchCache,
  execCtx?: ExecutionContext,
): void {
  const cfCache = getSharedCache();
  if (!cfCache) return;
  try {
    const res = new Response(
      JSON.stringify({
        ts: entry.ts,
        base64: entry.data.base64,
        alpn: entry.data.alpn,
      }),
      {
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'public, max-age=3600',
        },
      },
    );
    const p = cfCache.put(echSharedCacheUrl(key, gen), res).catch(() => {});
    if (execCtx !== undefined) {
      execCtx.waitUntil(p);
    }
  } catch {
    // Ignore Cache API errors.
  }
}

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
  execCtx?: ExecutionContext,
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
      const entry: TimestampedEchCache = { ts: Date.now(), data };
      echCache.set(cacheKey, entry);
      writeSharedEchCache(cacheKey, gen, entry, execCtx);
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
  execCtx?: ExecutionContext,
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
        const entry: TimestampedEchCache = { ts: Date.now(), data };
        echCache.set(cacheKey, entry);
        writeSharedEchCache(cacheKey, gen, entry, execCtx);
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
 * Fetch an ECH configuration for a declarative `EchPolicy` with single-flight dedup,
 * two-tier L1 isolate + L2 `caches.default` PoP sharing, and 10m fresh / 1h SWR caching.
 */
export async function getEchConfig(
  policy: EchPolicy,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<CachedEchConfig | null> {
  const key = policyCacheKey(policy);
  let cached = echCache.get(key);
  if (cached && Date.now() - cached.ts < FRESH_TTL_MS) {
    return cached.data;
  }

  if (getSharedCache() !== null) {
    const l2 = await readSharedEchCache(key, cacheGeneration);
    if (l2 && Date.now() - l2.ts < FRESH_TTL_MS) {
      return l2.data;
    }
    cached = echCache.get(key);
  }

  let task = inFlight.get(key);
  if (!task) {
    const gen = cacheGeneration;
    const promise = (
      policy.kind === 'dns'
        ? refreshDnsEch(policy, config, env, key, gen, execCtx)
        : refreshTlsProbeEch(policy, config, env, key, gen, execCtx)
    ).finally(() => {
      if (inFlight.get(key) === promise) {
        inFlight.delete(key);
      }
    });
    inFlight.set(key, promise);
    task = promise;
  }

  if (cached && Date.now() - cached.ts < STALE_TTL_MS && execCtx !== undefined) {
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
 * Synchronize cold `A` responses with concurrent `HTTPS(65)` ECH synthesis across both
 * single-isolate (`inFlight`) and multi-isolate (`caches.default`) cold starts so
 * `A` never outruns `HTTPS(65)` past Chromium's 50ms `HttpsSvcbExtraTime` deadline.
 */
export async function syncColdEchForAddress(
  policy: EchPolicy,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<void> {
  const key = policyCacheKey(policy);
  const cached = echCache.get(key);
  if (cached && Date.now() - cached.ts < STALE_TTL_MS) {
    return;
  }

  const pending = inFlight.get(key);
  if (pending) {
    await pending;
    return;
  }

  if (getSharedCache() !== null) {
    const l2 = await readSharedEchCache(key, cacheGeneration);
    if (l2 && Date.now() - l2.ts < STALE_TTL_MS) {
      return;
    }
    const pendingAfterL2 = inFlight.get(key);
    if (pendingAfterL2) {
      await pendingAfterL2;
      return;
    }
  }

  if (execCtx !== undefined) {
    await getEchConfig(policy, config, env, execCtx);
  }
}

/** Clear module-level ECH caches and in-flight promises (test-only helper). */
export function __resetEchCachesForTests(clearL1Only = false): void {
  if (!clearL1Only) {
    cacheGeneration++;
  }
  echCache.clear();
  inFlight.clear();
}
