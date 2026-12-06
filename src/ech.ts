/**
 * Strict CF / Meta ECH config discovery, single-flight L1/L2 caching, cold-start A sync,
 * and HTTPS(65) CNAME-flattening ECH injection backed by `@superdoh/dns/ech` and `@superdoh/ech-probe`.
 */

import {
  SVC_PARAMS,
  TYPES,
  edns,
  edit,
  parse,
  sanitizeDohResponseWire,
  svcb,
  type DnsRecord,
} from '@superdoh/dns';
import {
  inspectHttps,
  parseEchConfigList,
  rewriteHttpsEch,
  setHttpsEch,
} from '@superdoh/dns/ech';
import { probeEch, probeWithConnect } from '@superdoh/ech-probe';
import { getOrLoadCached } from './cache.js';
import { buildIpResponseWire, buildNoEcsQuery } from './edns.js';
import type { CachedEchConfig, Env, WorkerConfig } from './types.js';
import { queryPrimaryFallback } from './upstream.js';

export const ECH_META_PUBLIC_NAME = 'ech-public.atmeta.com';

const ECH_CACHE_NAMESPACE = 'ech';
const CF_ECH_DOMAIN = 'cloudflare-ech.com';
const META_PROBE_HOST = 'www.meta.com';

const CF_ECH_MIN_TTL_S = 300; // 5m
const CF_ECH_MAX_TTL_S = 7200; // 2h
const META_ECH_FRESH_TTL_MS = 3_600_000; // 1h
const ECH_STALE_TTL_MS = 43_200_000; // 12h
const CF_ALPN: readonly string[] = ['h3', 'h2'];
const META_ALPN: readonly string[] = ['h2'];

function normalizePublicName(name: string): string {
  return name.trim().toLowerCase().replace(/\.+$/, '');
}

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
  let minTtl = Number.POSITIVE_INFINITY;
  try {
    const parsed = parse(responseWire);
    for (let i = 0; i < parsed.answers.length; i++) {
      const rr = parsed.answers[i]!;
      if (rr.rtype !== TYPES.HTTPS || !('Https' in rr.rdata)) continue;
      if (rr.rdata.Https.priority === 0) continue;
      const echParam = svcb.getParam(rr, SVC_PARAMS.ECH);
      if (typeof echParam === 'string' && echParam.length > 0 && rr.ttl < minTtl) {
        minTtl = rr.ttl;
      }
    }
  } catch {
    // Fall back to sanitizeDohResponseWire below.
  }

  if (!Number.isFinite(minTtl)) {
    try {
      const sanitized = sanitizeDohResponseWire(responseWire, queryWire);
      if (sanitized.cacheTtl !== null) {
        minTtl = sanitized.cacheTtl;
      }
    } catch {
      // Fall back to minimum clamped TTL.
    }
  }

  return clampSeconds(
    Number.isFinite(minTtl) ? minTtl : CF_ECH_MIN_TTL_S,
    CF_ECH_MIN_TTL_S,
    CF_ECH_MAX_TTL_S,
  );
}

/**
 * Strictly parse an RFC 9849 `ECHConfigList` and retain ONLY entries whose `publicName`
 * matches `allowedPublicName` (case-insensitive, trailing dots ignored).
 * Returns canonical Base64, or `null` if parsing fails or 0 entries match.
 */
export function filterEchConfigListStrict(
  base64OrBytes: string | Uint8Array,
  allowedPublicName: string,
): string | null {
  const wanted = normalizePublicName(allowedPublicName);
  if (wanted.length === 0) return null;

  let parsed;
  try {
    parsed = parseEchConfigList(base64OrBytes);
  } catch {
    return null;
  }

  const matchedSlices: Uint8Array[] = [];
  let totalMatchedBytes = 0;
  let offset = 2;

  for (let i = 0; i < parsed.configs.length; i++) {
    if (offset + 4 > parsed.bytes.byteLength) {
      return null;
    }
    const entryLen = (parsed.bytes[offset + 2]! << 8) | parsed.bytes[offset + 3]!;
    const nextOffset = offset + 4 + entryLen;
    if (nextOffset > parsed.bytes.byteLength) {
      return null;
    }

    const cfg = parsed.configs[i]!;
    if (cfg.known && normalizePublicName(cfg.publicName) === wanted) {
      const slice = parsed.bytes.subarray(offset, nextOffset);
      matchedSlices.push(slice);
      totalMatchedBytes += slice.byteLength;
    }

    offset = nextOffset;
  }

  if (matchedSlices.length === 0) {
    return null;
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

  try {
    return parseEchConfigList(filteredBytes).base64;
  } catch {
    return null;
  }
}

async function loadCfEchConfig(
  config: WorkerConfig,
  env?: Env,
): Promise<{ value: CachedEchConfig; freshTtlMs: number } | null> {
  const queryWire = buildNoEcsQuery(CF_ECH_DOMAIN, TYPES.HTTPS);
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

async function resolveMetaProbeTargets(config: WorkerConfig, env?: Env): Promise<readonly string[]> {
  if (config.metaProbeIps && config.metaProbeIps.length > 0) {
    return config.metaProbeIps;
  }

  const queryWire = buildNoEcsQuery(META_PROBE_HOST, TYPES.A);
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
    if (!seen.has(item.address)) {
      seen.add(item.address);
      targets.push(item.address);
    }
  }
  return targets;
}

async function loadMetaEchConfig(
  config: WorkerConfig,
  env?: Env,
): Promise<{ value: CachedEchConfig; freshTtlMs: number } | null> {
  const targets = await resolveMetaProbeTargets(config, env);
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
        serverName: META_PROBE_HOST,
        alpn: META_ALPN,
        timeoutMs: config.probeTimeoutMs,
      };
      const probeResult = connectFn
        ? await probeWithConnect(connectFn, options)
        : await probeEch(options);

      const filteredBase64 = filterEchConfigListStrict(
        probeResult.bytes,
        ECH_META_PUBLIC_NAME,
      );
      if (filteredBase64 !== null) {
        return {
          value: { base64: filteredBase64, alpn: META_ALPN },
          freshTtlMs: META_ECH_FRESH_TTL_MS,
        };
      }
    } catch {
      // Reject failed/mismatched probe target and continue to next IP.
    }
  }

  return null;
}

/**
 * Retrieve cached or freshly fetched ECH configuration for `'cf'` or `'meta'`
 * using single-flight deduplication and L1/L2 SWR caching.
 */
export async function getEchConfig(
  group: 'cf' | 'meta',
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<CachedEchConfig | null> {
  const cached = await getOrLoadCached<CachedEchConfig>({
    namespace: ECH_CACHE_NAMESPACE,
    key: group === 'cf' ? 'cf:h3h2' : 'meta',
    freshTtlMs: META_ECH_FRESH_TTL_MS,
    staleTtlMs: ECH_STALE_TTL_MS,
    execCtx,
    deserialize: deserializeCachedEchConfig,
    loader: () => (group === 'cf' ? loadCfEchConfig(config, env) : loadMetaEchConfig(config, env)),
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
  group: 'cf' | 'meta',
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<void> {
  await getEchConfig(group, config, env, execCtx);
}

function isServiceModeHttps(record: DnsRecord): record is DnsRecord & {
  rdata: { Https: { priority: number; target: string; params: Array<{ key: number; data: number[] | Uint8Array }> } };
} {
  return record.rtype === TYPES.HTTPS && 'Https' in record.rdata && record.rdata.Https.priority > 0;
}

function pruneMandatoryKey(record: DnsRecord, keyToRemove: number): void {
  const mandatory = svcb.getParam(record, SVC_PARAMS.MANDATORY);
  if (!Array.isArray(mandatory)) return;
  const filtered = mandatory.filter((k) => k !== keyToRemove);
  if (filtered.length === mandatory.length) return;
  if (filtered.length === 0) {
    svcb.removeParam(record, SVC_PARAMS.MANDATORY);
  } else {
    svcb.setParam(record, SVC_PARAMS.MANDATORY, filtered);
  }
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
  const alpn = echConfig.alpn.length > 0 ? echConfig.alpn : META_ALPN;

  if (responseWire === null) {
    const emptyWire = buildIpResponseWire(clientWire, TYPES.HTTPS, [], resolvedTtl, 0);
    const res = rewriteHttpsEch(emptyWire, clientWire, echConfig.base64, {
      alpn,
      stripCname: true,
      overrideAlpn: true,
      ttl: resolvedTtl,
    });
    return { wire: res.wire, changed: res.changed };
  }

  try {
    const clientMsg = parse(clientWire);
    const editor = edit(responseWire);

    if (edns.getRcode(editor.message) !== 0) {
      return { wire: responseWire, changed: false };
    }

    const qname = clientMsg.questions[0]?.name ?? editor.message.questions[0]?.name ?? '.';
    const hasServiceMode = editor.message.answers.some((rr) => isServiceModeHttps(rr));

    if (!hasServiceMode) {
      const res = rewriteHttpsEch(responseWire, clientWire, echConfig.base64, {
        alpn,
        stripCname: true,
        overrideAlpn: true,
        ttl: resolvedTtl,
      });
      return { wire: res.wire, changed: res.changed };
    }

    editor.message.id = clientMsg.id;
    editor.remove({ section: 'answers', rtype: TYPES.CNAME });
    editor.remove({
      section: 'answers',
      rtype: TYPES.HTTPS,
      predicate: (rr) => 'Https' in rr.rdata && rr.rdata.Https.priority === 0,
    });
    editor.rename(qname, { section: 'answers', rtype: TYPES.HTTPS });

    editor.mutate((msg) => {
      const invalidated = [];
      for (let i = 0; i < msg.answers.length; i++) {
        const rr = msg.answers[i]!;
        if (!isServiceModeHttps(rr)) continue;
        if (rr.rdata.Https.target !== '.') {
          rr.rdata.Https.target = '.';
        }
        const existingAlpn = svcb.getParam(rr, SVC_PARAMS.ALPN);
        if (forceAlpn || !Array.isArray(existingAlpn) || existingAlpn.length === 0) {
          svcb.setParam(rr, SVC_PARAMS.ALPN, alpn);
        }
        svcb.removeParam(rr, SVC_PARAMS.NO_DEFAULT_ALPN);
        pruneMandatoryKey(rr, SVC_PARAMS.NO_DEFAULT_ALPN);
        setHttpsEch(rr, echConfig.base64);
        invalidated.push({ name: rr.name, rtype: rr.rtype, class: rr.class });
      }
      return invalidated;
    });

    const encoded = editor.toResponseWire(clientWire);
    if (encoded !== null) {
      return { wire: encoded, changed: true };
    }
  } catch {
    // Fall back to WASM single-pass synthesis below if editing failed.
  }

  const fallback = rewriteHttpsEch(responseWire, clientWire, echConfig.base64, {
    alpn,
    stripCname: true,
    overrideAlpn: forceAlpn,
    ttl: resolvedTtl,
  });
  return { wire: fallback.wire, changed: fallback.changed };
}
