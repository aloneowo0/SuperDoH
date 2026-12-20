/**
 * Fastly Anycast IPv4 `/22` certificate-slot translation rule:
 * dynamically extracts carrier-optimal `/22` POP prefixes from `worker.fastly.182682.xyz`
 * (validated against `FASTLY_POP_CIDRS` with L1/L2 SWR caching) and synthesizes target
 * 10-bit `(s = c & 3, y = d)` certificate slots, falling back seamlessly to static
 * `167.82.<base + s>.<y>` bases when dynamic lookup is unavailable or disabled.
 */

import { TYPES, normalizeDomainName, type ExtractedIp } from '@superdoh/dns';
import { FASTLY_CIDRS } from '../data/cidrs.js';
import { bytesToHex, computeClientEcsKey } from '../dns/edns.js';
import { getOrLoadCached } from '../infra/cache.js';
import { matchCompiledBytes } from '../infra/cidr.js';
import type { AddressSet, CompiledCidrs } from '../types.js';
import { queryPrimaryFallback } from '../upstream/index.js';
import {
  OPT_CACHE_NAMESPACE,
  buildClientEcsQuery,
  clampSeconds,
  extractValidRecordTtl,
  type ProviderContext,
  type ProviderResolver,
} from './types.js';

export const DEFAULT_FASTLY_PREFERRED_DOMAIN = 'worker.fastly.182682.xyz';
export const DEFAULT_FASTLY_POP_BASES: readonly number[] = [0, 48, 80];

/**
 * Official Fastly IPv4 blocks with prefix length <= 22 (`>= 1024` addresses per block),
 * sourced from `https://api.fastly.com/public-ip-list` (sorted, merged, strictly disjoint).
 * Prevents untrusted/hijacked preferred-domain answers and fragmented `/23`/`/24` blocks
 * from corrupting `+ s` 10-bit `/22` slot synthesis.
 */
export const FASTLY_POP_CIDRS: CompiledCidrs = {
  v4: new Uint32Array([
    0x17eb2000, 0x17eb2fff, // 23.235.32.0/20
    0x2bf94800, 0x2bf94bff, // 43.249.72.0/22
    0x5a620000, 0x5a62bfff, // 90.98.0.0/17 + 90.98.128.0/18
    0x689c5000, 0x689c5fff, // 104.156.80.0/20
    0x8cf84000, 0x8cf8ffff, // 140.248.64.0/18 + 140.248.128.0/17
    0x924b0000, 0x924bffff, // 146.75.0.0/16
    0x97650000, 0x9765ffff, // 151.101.0.0/16
    0x9d344000, 0x9d347fff, // 157.52.64.0/18
    0xa7520000, 0xa7528fff, // 167.82.0.0/17 + 167.82.128.0/20
    0xa752a000, 0xa752afff, // 167.82.160.0/20
    0xa752e000, 0xa752efff, // 167.82.224.0/20
    0xac6f4000, 0xac6f7fff, // 172.111.64.0/18
    0xb91f1000, 0xb91f13ff, // 185.31.16.0/22
    0xc71b4800, 0xc71b4fff, // 199.27.72.0/21
    0xc7e80000, 0xc7e8ffff, // 199.232.0.0/16
  ]),
  v6: [],
};

const FASTLY_PREFERRED_MIN_TTL_S = 180; // 3m
const FASTLY_PREFERRED_MAX_TTL_S = 1800; // 30m
const FASTLY_PREFERRED_DEFAULT_TTL_MS = 300_000; // 5m (overridden by loader)
const FASTLY_PREFERRED_STALE_TTL_MS = 14_400_000; // 4h

interface FastlyPopPrefixEntry {
  readonly prefixes: readonly number[];
  readonly ttl: number;
}

function isValidPopPrefix24(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xfffffc &&
    (value & 3) === 0
  );
}

function deserializeFastlyPopPrefixes(raw: unknown): FastlyPopPrefixEntry | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (
    !Array.isArray(obj.prefixes) ||
    obj.prefixes.length === 0 ||
    typeof obj.ttl !== 'number' ||
    !Number.isFinite(obj.ttl) ||
    obj.ttl <= 0
  ) {
    return null;
  }

  const prefixes: number[] = [];
  for (let i = 0; i < obj.prefixes.length; i++) {
    const p = obj.prefixes[i];
    if (!isValidPopPrefix24(p)) return null;
    prefixes.push(p);
  }
  return { prefixes, ttl: obj.ttl };
}

/**
 * Extract deduplicated 24-bit `/22` POP prefixes (`(a << 16) | (b << 8) | (c & 0xfc)`)
 * from preferred-domain IPv4 bytes, preserving upstream carrier-ranked order while
 * dropping blocked and non-`/22` non-Fastly addresses.
 */
export function extractFastlyPopPrefixes(
  ipBytesList: readonly (readonly number[] | Uint8Array)[],
  blockedCidrs?: CompiledCidrs,
): number[] {
  const prefixes: number[] = [];
  const seen = new Set<number>();

  for (let i = 0; i < ipBytesList.length; i++) {
    const raw = ipBytesList[i]!;
    if (raw.length !== 4) continue;
    if (blockedCidrs !== undefined && matchCompiledBytes(raw, blockedCidrs)) continue;
    if (!matchCompiledBytes(raw, FASTLY_POP_CIDRS)) continue;
    const prefix24 = ((raw[0]! & 0xff) << 16) | ((raw[1]! & 0xff) << 8) | (raw[2]! & 0xfc);
    if (!seen.has(prefix24)) {
      seen.add(prefix24);
      prefixes.push(prefix24);
    }
  }

  return prefixes;
}

/**
 * Translate Fastly Anycast IPv4 addresses onto caller-supplied `/22` POP prefixes
 * (`prefix24 = (a << 16) | (b << 8) | (c & 0xfc)`) while preserving each address's
 * 10-bit `/22` certificate slot `(s = c & 3, y = d)`.
 */
export function translateFastlyPopPrefixes(
  ipBytesList: readonly (readonly number[] | Uint8Array)[],
  popPrefixes24: readonly number[],
  blockedCidrs?: CompiledCidrs,
): Uint8Array[] {
  const validPrefixes: number[] = [];
  for (let i = 0; i < popPrefixes24.length; i++) {
    const prefix = popPrefixes24[i]!;
    if (isValidPopPrefix24(prefix)) {
      validPrefixes.push(prefix);
    }
  }

  const slots: Array<{ s: number; y: number }> = [];
  const seenSlots = new Set<number>();
  const otherV4: Uint8Array[] = [];

  for (let i = 0; i < ipBytesList.length; i++) {
    const raw = ipBytesList[i]!;
    if (raw.length !== 4) continue;
    if (matchCompiledBytes(raw, FASTLY_CIDRS)) {
      const s = raw[2]! & 3;
      const y = raw[3]!;
      const slotKey = (s << 8) | y;
      if (!seenSlots.has(slotKey)) {
        seenSlots.add(slotKey);
        slots.push({ s, y });
      }
    } else if (blockedCidrs === undefined || !matchCompiledBytes(raw, blockedCidrs)) {
      otherV4.push(raw instanceof Uint8Array ? raw : Uint8Array.from(raw));
    }
  }

  const out: Uint8Array[] = [];
  const seenIps = new Set<string>();

  for (let i = 0; i < slots.length; i++) {
    const { s, y } = slots[i]!;
    for (let j = 0; j < validPrefixes.length; j++) {
      const prefix = validPrefixes[j]!;
      const candidate = new Uint8Array([
        (prefix >>> 16) & 0xff,
        (prefix >>> 8) & 0xff,
        (prefix & 0xfc) + s,
        y,
      ]);
      if (blockedCidrs !== undefined && matchCompiledBytes(candidate, blockedCidrs)) {
        continue;
      }
      const key = bytesToHex(candidate);
      if (!seenIps.has(key)) {
        seenIps.add(key);
        out.push(candidate);
      }
    }
  }

  for (let i = 0; i < otherV4.length; i++) {
    const bytes = otherV4[i]!;
    const key = bytesToHex(bytes);
    if (!seenIps.has(key)) {
      seenIps.add(key);
      out.push(bytes);
    }
  }

  return out;
}

/**
 * Translate Fastly Anycast IPv4 addresses (`146.75.0.0/16`, `151.101.0.0/16`, `199.232.0.0/16`)
 * onto static domestic POP prefixes (`167.82.<base + s>.<y>`) while preserving each address's
 * 10-bit `/22` certificate slot `(s = c & 3, y = d)`.
 */
export function translateFastlyIpv4Slots(
  ipBytesList: readonly (readonly number[] | Uint8Array)[],
  popBases: readonly number[] = DEFAULT_FASTLY_POP_BASES,
  blockedCidrs?: CompiledCidrs,
): Uint8Array[] {
  const validPrefixes: number[] = [];
  for (let i = 0; i < popBases.length; i++) {
    const base = popBases[i]!;
    if (Number.isInteger(base) && base >= 0 && base <= 252 && (base & 3) === 0) {
      validPrefixes.push((167 << 16) | (82 << 8) | base);
    }
  }
  return translateFastlyPopPrefixes(ipBytesList, validPrefixes, blockedCidrs);
}

function extractMinIpv4Ttl(
  ips: readonly ExtractedIp[] | undefined,
  groupCidrs: CompiledCidrs | null,
  blockedCidrs: CompiledCidrs,
): number | null {
  if (!ips || ips.length === 0) return null;
  let minTtl = Number.POSITIVE_INFINITY;
  for (let i = 0; i < ips.length; i++) {
    const item = ips[i]!;
    if (item.rtype !== TYPES.A || item.bytes.length !== 4) continue;
    if (matchCompiledBytes(item.bytes, blockedCidrs)) continue;
    if (groupCidrs !== null && !matchCompiledBytes(item.bytes, groupCidrs)) continue;
    if (item.ttl < minTtl) {
      minTtl = item.ttl;
    }
  }
  return Number.isFinite(minTtl) ? minTtl : null;
}

async function resolveDynamicFastlyPopPrefixes(
  preferredDomain: string,
  ctx: ProviderContext,
): Promise<FastlyPopPrefixEntry | null> {
  const { clientIP, clientEcsOptOut, config, env, execCtx } = ctx;
  const normalizedPreferred = normalizeDomainName(preferredDomain);
  const ecsKey = computeClientEcsKey(
    clientIP,
    clientEcsOptOut,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  const cacheKey = `fastly-pops:${normalizedPreferred}|ecs=${ecsKey}`;

  const cached = await getOrLoadCached<FastlyPopPrefixEntry>({
    namespace: OPT_CACHE_NAMESPACE,
    key: cacheKey,
    freshTtlMs: FASTLY_PREFERRED_DEFAULT_TTL_MS,
    staleTtlMs: FASTLY_PREFERRED_STALE_TTL_MS,
    execCtx,
    deserialize: deserializeFastlyPopPrefixes,
    loader: async () => {
      const qWire = buildClientEcsQuery(
        normalizedPreferred,
        TYPES.A,
        clientIP,
        clientEcsOptOut,
        config,
      );
      const res = await queryPrimaryFallback(qWire, config.upstreams, {
        timeoutMs: config.preferredTimeoutMs,
        primaryGraceMs: config.upstreams.primaryGraceMs,
        blockedCidrs: config.blockedCidrs,
        connectFn: env?.__DNS_CONNECT__,
      });

      if (!res.ok || res.classification !== 'positive') {
        return null;
      }

      const rawV4Bytes: Uint8Array[] = [];
      for (let i = 0; i < res.ips.length; i++) {
        const item = res.ips[i]!;
        if (item.rtype === TYPES.A && item.bytes.length === 4) {
          rawV4Bytes.push(item.bytes);
        }
      }

      const prefixes = extractFastlyPopPrefixes(rawV4Bytes, config.blockedCidrs);
      if (prefixes.length === 0) {
        return null;
      }

      const rawTtl = extractValidRecordTtl(
        res.wire,
        qWire,
        TYPES.A,
        FASTLY_POP_CIDRS,
        config.blockedCidrs,
        res.ips,
      );
      const ttl = clampSeconds(
        rawTtl ?? 300,
        FASTLY_PREFERRED_MIN_TTL_S,
        FASTLY_PREFERRED_MAX_TTL_S,
      );

      return {
        value: { prefixes, ttl },
        freshTtlMs: ttl * 1000,
      };
    },
  });

  return cached !== null ? cached.value : null;
}

function buildFastlyAddressSet(
  targetV4Bytes: readonly Uint8Array[],
  targetTtl: number,
  dynamicPops: FastlyPopPrefixEntry | null,
  popBases: readonly number[],
  blockedCidrs: CompiledCidrs,
): AddressSet | null {
  if (dynamicPops !== null && dynamicPops.prefixes.length > 0) {
    const v4 = translateFastlyPopPrefixes(targetV4Bytes, dynamicPops.prefixes, blockedCidrs);
    if (v4.length > 0) {
      return {
        v4,
        v6: [],
        ttl: Math.max(1, Math.min(targetTtl, dynamicPops.ttl)),
      };
    }
  }

  const v4 = translateFastlyIpv4Slots(targetV4Bytes, popBases, blockedCidrs);
  if (v4.length > 0) {
    return { v4, v6: [], ttl: targetTtl };
  }

  return null;
}

export const fastlyProvider: ProviderResolver = async (ctx) => {
  const { qname, clientIP, clientEcsOptOut, stage1Ips, config, env } = ctx;
  const popBases = config.fastlyPopBases ?? DEFAULT_FASTLY_POP_BASES;
  const preferredFastly =
    ctx.preferredDomainOverride?.trim() || config.preferredDomains.fastly?.trim() || '';

  const stage1V4Bytes: Uint8Array[] = [];
  let hasFastlyStage1V4 = false;

  if (stage1Ips && stage1Ips.length > 0) {
    for (let i = 0; i < stage1Ips.length; i++) {
      const item = stage1Ips[i]!;
      if (item.rtype !== TYPES.A || item.bytes.length !== 4) continue;
      stage1V4Bytes.push(item.bytes);
      if (matchCompiledBytes(item.bytes, FASTLY_CIDRS)) {
        hasFastlyStage1V4 = true;
      }
    }
  }

  const dynamicPopsPromise =
    preferredFastly.length > 0
      ? resolveDynamicFastlyPopPrefixes(preferredFastly, ctx)
      : Promise.resolve(null);

  if (hasFastlyStage1V4) {
    const dynamicPops = await dynamicPopsPromise;
    const targetTtl =
      extractMinIpv4Ttl(stage1Ips, FASTLY_CIDRS, config.blockedCidrs) ??
      extractMinIpv4Ttl(stage1Ips, null, config.blockedCidrs) ??
      300;
    const result = buildFastlyAddressSet(
      stage1V4Bytes,
      targetTtl,
      dynamicPops,
      popBases,
      config.blockedCidrs,
    );
    if (result !== null) {
      return result;
    }
  }

  const normalizedQname = normalizeDomainName(qname);
  const q4Wire = buildClientEcsQuery(normalizedQname, TYPES.A, clientIP, clientEcsOptOut, config);
  const [res4, dynamicPops] = await Promise.all([
    queryPrimaryFallback(q4Wire, config.upstreams, {
      timeoutMs: config.upstreams.hardTimeoutMs,
      primaryGraceMs: config.upstreams.primaryGraceMs,
      blockedCidrs: config.blockedCidrs,
      connectFn: env?.__DNS_CONNECT__,
    }),
    dynamicPopsPromise,
  ]);

  if (res4.ok && res4.classification === 'positive') {
    const fetchedV4Bytes: Uint8Array[] = [];
    for (let i = 0; i < res4.ips.length; i++) {
      const item = res4.ips[i]!;
      if (item.rtype === TYPES.A && item.bytes.length === 4) {
        fetchedV4Bytes.push(item.bytes);
      }
    }
    const targetTtl =
      extractValidRecordTtl(
        res4.wire,
        q4Wire,
        TYPES.A,
        FASTLY_CIDRS,
        config.blockedCidrs,
        res4.ips,
      ) ??
      extractValidRecordTtl(res4.wire, q4Wire, TYPES.A, null, config.blockedCidrs, res4.ips) ??
      300;
    const result = buildFastlyAddressSet(
      fetchedV4Bytes,
      targetTtl,
      dynamicPops,
      popBases,
      config.blockedCidrs,
    );
    if (result !== null) {
      return result;
    }
  }

  if (stage1V4Bytes.length > 0) {
    const targetTtl = extractMinIpv4Ttl(stage1Ips, null, config.blockedCidrs) ?? 300;
    return buildFastlyAddressSet(
      stage1V4Bytes,
      targetTtl,
      dynamicPops,
      popBases,
      config.blockedCidrs,
    );
  }

  return null;
};
