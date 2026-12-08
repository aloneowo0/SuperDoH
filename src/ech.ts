/**
 * Strict CF / Meta / Vercel ECH config discovery, single-flight L1/L2 caching, cold-start A sync,
 * and HTTPS(65) CNAME-flattening ECH injection backed by `@superdoh/dns/ech` and `@superdoh/ech-probe`.
 */

import {
  TYPES,
  edit,
  inspect,
  reply,
  sanitizeDohResponseWire,
  type DnsEditor,
} from '@superdoh/dns';
import {
  filterEchConfigList,
  inspectHttps,
  parseEchConfigList,
  rewriteHttpsEch,
} from '@superdoh/dns/ech';
import { probeEch, probeWithConnect } from '@superdoh/ech-probe';
import { getOrLoadCached } from './cache.js';
import { matchCompiledBytes } from './cidr.js';
import { VRC_CIDRS } from './data/cidrs.js';
import { buildNoEcsQuery } from './edns.js';
import type { CachedEchConfig, CompiledCidrs, Env, WorkerConfig } from './types.js';
import { queryPrimaryFallback } from './upstream.js';

export const ECH_CF_PUBLIC_NAME = 'cloudflare-ech.com';
export const ECH_META_PUBLIC_NAME = 'ech-public.atmeta.com';
export const ECH_VRC_PUBLIC_NAME = 'vercel-ech.com';

export type EchGroup = 'cf' | 'meta' | 'vrc';

const ECH_CACHE_NAMESPACE = 'ech';
const META_PROBE_HOST = 'www.meta.com';
const VRC_PROBE_HOST = 'vercel-ech.com';

const CF_ECH_MIN_TTL_S = 300; // 5m
const CF_ECH_MAX_TTL_S = 7200; // 2h
const PROBE_ECH_FRESH_TTL_MS = 3_600_000; // 1h
const ECH_STALE_TTL_MS = 43_200_000; // 12h
const CF_ALPN: readonly string[] = ['h3', 'h2'];
const H2_ONLY_ALPN: readonly string[] = ['h2'];

function clampSeconds(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  const rounded = Math.floor(value);
  if (rounded < min) return min;
  if (rounded > max) return max;
  return rounded;
}

function deserializeCachedEchConfig(raw: unknown): CachedEchConfig | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.base64 !== 'string' ||
    obj.base64.length === 0 ||
    !Array.isArray(obj.alpn) ||
    !obj.alpn.every((item): item is string => typeof item === 'string' && item.length > 0)
  ) {
    return null;
  }
  return {
    base64: obj.base64,
    alpn: obj.alpn,
  };
}

function extractCfEchTtlSeconds(responseWire: Uint8Array, queryWire: Uint8Array): number {
  let ttl: number | null = null;
  try {
    ttl = inspect(responseWire).minAnswerTtl;
  } catch {
    // Fall back to sanitizeDohResponseWire below.
  }

  if (ttl === null) {
    try {
      ttl = sanitizeDohResponseWire(responseWire, queryWire).cacheTtl;
    } catch {
      // Fall back to minimum clamped TTL.
    }
  }

  return clampSeconds(ttl ?? CF_ECH_MIN_TTL_S, CF_ECH_MIN_TTL_S, CF_ECH_MAX_TTL_S);
}

async function loadCfEchConfig(
  config: WorkerConfig,
  env?: Env,
): Promise<{ value: CachedEchConfig; freshTtlMs: number } | null> {
  const queryWire = buildNoEcsQuery(ECH_CF_PUBLIC_NAME, TYPES.HTTPS);
  const res = await queryPrimaryFallback(queryWire, config.upstreams, {
    timeoutMs: config.upstreams.hardTimeoutMs,
    primaryGraceMs: config.upstreams.primaryGraceMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
    accept: (_evalRes, respWire) => {
      try {
        return inspectHttps(respWire).echConfigs.length > 0;
      } catch {
        return false;
      }
    },
  });

  if (!res.ok || res.classification !== 'positive') {
    return null;
  }

  let base64: string;
  try {
    const summary = inspectHttps(res.wire);
    const rawBase64 = summary.echConfigs[0];
    if (!rawBase64) return null;
    base64 = parseEchConfigList(rawBase64).base64;
  } catch {
    return null;
  }

  const ttlSeconds = extractCfEchTtlSeconds(res.wire, queryWire);
  return {
    value: { base64, alpn: CF_ALPN },
    freshTtlMs: ttlSeconds * 1000,
  };
}

interface TlsEchProbeSpec {
  readonly probeHost: string;
  readonly publicName: string;
  readonly alpn: readonly string[];
  readonly overrideIps?: readonly string[] | undefined;
  readonly allowedCidrs?: CompiledCidrs | undefined;
}

const TLS_PROBE_SPECS: Readonly<
  Record<Exclude<EchGroup, 'cf'>, Omit<TlsEchProbeSpec, 'overrideIps'>>
> = {
  meta: {
    probeHost: META_PROBE_HOST,
    publicName: ECH_META_PUBLIC_NAME,
    alpn: H2_ONLY_ALPN,
  },
  vrc: {
    probeHost: VRC_PROBE_HOST,
    publicName: ECH_VRC_PUBLIC_NAME,
    alpn: H2_ONLY_ALPN,
    allowedCidrs: VRC_CIDRS,
  },
};

async function resolveProbeTargets(
  spec: TlsEchProbeSpec,
  config: WorkerConfig,
  env?: Env,
): Promise<readonly string[]> {
  if (spec.overrideIps && spec.overrideIps.length > 0) {
    return spec.overrideIps;
  }

  const queryWire = buildNoEcsQuery(spec.probeHost, TYPES.A);
  const dnsRes = await queryPrimaryFallback(queryWire, config.upstreams, {
    timeoutMs: config.upstreams.hardTimeoutMs,
    primaryGraceMs: config.upstreams.primaryGraceMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
  });

  if (!dnsRes.ok || dnsRes.classification !== 'positive') {
    return [];
  }

  const targets: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < dnsRes.ips.length; i++) {
    const item = dnsRes.ips[i]!;
    if (item.rtype !== TYPES.A) continue;
    if (matchCompiledBytes(item.bytes, config.blockedCidrs)) continue;
    if (spec.allowedCidrs !== undefined && !matchCompiledBytes(item.bytes, spec.allowedCidrs)) {
      continue;
    }
    if (!seen.has(item.address)) {
      seen.add(item.address);
      targets.push(item.address);
    }
  }
  return targets;
}

async function loadTlsEchConfig(
  spec: TlsEchProbeSpec,
  config: WorkerConfig,
  env?: Env,
): Promise<{ value: CachedEchConfig; freshTtlMs: number } | null> {
  const targets = await resolveProbeTargets(spec, config, env);
  if (targets.length === 0) {
    return null;
  }

  const connectFn = env?.__ECH_CONNECT__;

  for (let i = 0; i < targets.length; i++) {
    const hostname = targets[i]!;
    try {
      const options = {
        hostname,
        port: 443,
        serverName: spec.probeHost,
        alpn: spec.alpn,
        timeoutMs: config.probeTimeoutMs,
      };
      const probeResult = connectFn
        ? await probeWithConnect(connectFn, options)
        : await probeEch(options);

      const filtered = filterEchConfigList(probeResult.bytes, spec.publicName);
      if (filtered.configs.length > 0) {
        return {
          value: { base64: filtered.base64, alpn: spec.alpn },
          freshTtlMs: PROBE_ECH_FRESH_TTL_MS,
        };
      }
    } catch {
      // Reject failed/mismatched probe target and continue to next IP.
    }
  }

  return null;
}

function echCacheKey(group: EchGroup): string {
  switch (group) {
    case 'cf':
      return 'cf:h3h2';
    case 'meta':
      return 'meta';
    case 'vrc':
      return `vrc:${ECH_VRC_PUBLIC_NAME}`;
  }
}

/**
 * Retrieve cached or freshly fetched ECH configuration for `'cf'`, `'meta'`, or `'vrc'`
 * using single-flight deduplication and L1/L2 SWR caching.
 */
export async function getEchConfig(
  group: EchGroup,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<CachedEchConfig | null> {
  const cached = await getOrLoadCached<CachedEchConfig>({
    namespace: ECH_CACHE_NAMESPACE,
    key: echCacheKey(group),
    freshTtlMs: PROBE_ECH_FRESH_TTL_MS,
    staleTtlMs: ECH_STALE_TTL_MS,
    execCtx,
    deserialize: deserializeCachedEchConfig,
    loader: () =>
      group === 'cf'
        ? loadCfEchConfig(config, env)
        : loadTlsEchConfig(
            {
              ...TLS_PROBE_SPECS[group],
              ...(group === 'meta' ? { overrideIps: config.metaProbeIps } : {}),
            },
            config,
            env,
          ),
  });

  if (cached === null) {
    return null;
  }

  return cached.stale ? { ...cached.value, stale: true } : cached.value;
}

/**
 * Synchronize cold-start `A` responses with concurrent `HTTPS(65)` ECH discovery
 * by awaiting the exact same single-flight `getEchConfig` promise.
 */
export async function syncColdEch(
  group: EchGroup,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<void> {
  await getEchConfig(group, config, env, execCtx);
}

/**
 * Inject ECH config, optionally force `echConfig.alpn` (`forceAlpn = true`, or when upstream/synthetic
 * record lacks a non-empty `ALPN`), and flatten CNAMEs to `qname` on an `HTTPS(65)` response.
 * When `responseWire === null` (e.g. special domains skipping Stage-1), synthesizes from an empty `NOERROR` wire.
 */
export function applyEchToHttpsResponse(
  responseWire: Uint8Array | null,
  clientWire: Uint8Array,
  echConfig: CachedEchConfig,
  ttl?: number,
  forceAlpn = false,
): { wire: Uint8Array; changed: boolean } {
  const resolvedTtl = ttl ?? 300;
  const fallbackAlpn = echConfig.alpn.length > 0 ? echConfig.alpn : H2_ONLY_ALPN;

  if (responseWire === null) {
    const emptyWire = reply.nodata(clientWire, { ttl: resolvedTtl });
    const res = rewriteHttpsEch(emptyWire, clientWire, echConfig.base64, {
      alpn: fallbackAlpn,
      stripCname: true,
      overrideAlpn: true,
      ttl: resolvedTtl,
    });
    return { wire: res.wire, changed: res.changed };
  }

  let editor: DnsEditor | undefined;
  try {
    const summary = inspectHttps(responseWire);
    if (summary.rcode !== 0) {
      return { wire: responseWire, changed: false };
    }
    if (summary.serviceModeCount === 0) {
      const res = rewriteHttpsEch(responseWire, clientWire, echConfig.base64, {
        alpn: fallbackAlpn,
        stripCname: true,
        overrideAlpn: true,
        ttl: resolvedTtl,
      });
      return { wire: res.wire, changed: res.changed };
    }

    const effectiveAlpn =
      forceAlpn || summary.alpn.length === 0 ? fallbackAlpn : summary.alpn;

    editor = edit(responseWire);
    editor
      .alignToQuery(clientWire)
      .flattenHttps()
      .ech(echConfig.base64, { alpn: effectiveAlpn, overrideAlpn: true });

    const encoded = editor.toResponseWire(clientWire);
    if (encoded !== null) {
      return { wire: encoded, changed: true };
    }
  } catch {
    // Fall back to WASM single-pass synthesis below if editing failed.
  } finally {
    editor?.dispose();
  }

  const fallback = rewriteHttpsEch(responseWire, clientWire, echConfig.base64, {
    alpn: fallbackAlpn,
    stripCname: true,
    overrideAlpn: forceAlpn,
    ttl: resolvedTtl,
  });
  return { wire: fallback.wire, changed: fallback.changed };
}
