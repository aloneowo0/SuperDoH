/**
 * Shared rule-resolver contracts and common IP/cache/fallback helpers for CN optimization rules.
 */

import {
  TYPES,
  ip,
  normalizeDomainName,
  sanitizeDohResponseWire,
  type ExtractedIp,
} from '@superdoh/dns';
import { CF_CIDRS, CFT_CIDRS, FASTLY_CIDRS, META_CIDRS, VRC_CIDRS } from '../data/cidrs.js';
import {
  buildExplicitEcsQuery,
  buildNoEcsQuery,
  bytesToHex,
  clampSeconds,
  prepareQuery,
} from '../dns/edns.js';
import { matchCompiledBytes } from '../infra/cidr.js';
import type {
  AddressSet,
  CompiledCidrs,
  Env,
  ServiceGroup,
  WorkerConfig,
} from '../types.js';
import { queryPrimaryFallback } from '../upstream/index.js';

export { clampSeconds };

export type OptimizableGroup = Exclude<ServiceGroup, 'none'>;

export interface ProviderContext {
  readonly qname: string;
  readonly v4Only: boolean;
  readonly clientIP: string | null | undefined;
  readonly clientEcsOptOut: boolean;
  readonly stage1Ips?: readonly ExtractedIp[] | undefined;
  readonly config: WorkerConfig;
  readonly env?: Env | undefined;
  readonly execCtx?: ExecutionContext | undefined;
  readonly preferredDomainOverride?: string | undefined;
}

export interface ProviderLookupRequest extends ProviderContext {
  readonly group: OptimizableGroup;
}

export type ProviderResolver = (ctx: ProviderContext) => Promise<AddressSet | null>;

export const OPT_CACHE_NAMESPACE = 'opt';

interface SerializedAddressSet {
  readonly v4: number[][];
  readonly v6: number[][];
  readonly ttl: number;
}

export function serializeAddressSet(value: AddressSet): SerializedAddressSet {
  return {
    v4: value.v4.map((b) => Array.from(b)),
    v6: value.v6.map((b) => Array.from(b)),
    ttl: value.ttl,
  };
}

export function deserializeAddressSet(raw: unknown): AddressSet | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (
    !Array.isArray(obj.v4) ||
    !Array.isArray(obj.v6) ||
    typeof obj.ttl !== 'number' ||
    !Number.isFinite(obj.ttl) ||
    obj.ttl < 0
  ) {
    return null;
  }

  const v4: Uint8Array[] = [];
  for (let i = 0; i < obj.v4.length; i++) {
    const item = obj.v4[i];
    if (!Array.isArray(item) || item.length !== 4) return null;
    for (let j = 0; j < 4; j++) {
      const b = item[j];
      if (typeof b !== 'number' || !Number.isInteger(b) || b < 0 || b > 255) return null;
    }
    v4.push(Uint8Array.from(item as number[]));
  }

  const v6: Uint8Array[] = [];
  for (let i = 0; i < obj.v6.length; i++) {
    const item = obj.v6[i];
    if (!Array.isArray(item) || item.length !== 16) return null;
    for (let j = 0; j < 16; j++) {
      const b = item[j];
      if (typeof b !== 'number' || !Number.isInteger(b) || b < 0 || b > 255) return null;
    }
    v6.push(Uint8Array.from(item as number[]));
  }

  return { v4, v6, ttl: obj.ttl };
}

export function isValidAddressSet(addressSet: AddressSet, v4Only: boolean): boolean {
  if (v4Only) {
    return addressSet.v4.length > 0;
  }
  return addressSet.v4.length > 0 || addressSet.v6.length > 0;
}

export function buildClientEcsQuery(
  domain: string,
  rtype: number,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  config: WorkerConfig,
): Uint8Array {
  if (clientEcsOptOut) {
    return buildExplicitEcsQuery(domain, rtype, '0.0.0.0', 0);
  }
  const baseQuery = buildNoEcsQuery(domain, rtype);
  return prepareQuery(baseQuery, clientIP, config.ecsPrefix4, config.ecsPrefix6);
}

export function cidrsForGroup(group: Exclude<OptimizableGroup, 'google'>): CompiledCidrs {
  switch (group) {
    case 'cf':
      return CF_CIDRS;
    case 'cft':
      return CFT_CIDRS;
    case 'vrc':
      return VRC_CIDRS;
    case 'meta':
      return META_CIDRS;
    case 'fastly':
      return FASTLY_CIDRS;
  }
}

export function filterValidIpBytes(
  ips: readonly ExtractedIp[],
  expectedLen: 4 | 16,
  groupCidrs: CompiledCidrs | null,
  blockedCidrs: CompiledCidrs,
  seen: Set<string>,
  out: Uint8Array[],
): void {
  const expectedRtype = expectedLen === 4 ? TYPES.A : TYPES.AAAA;
  for (let i = 0; i < ips.length; i++) {
    const item = ips[i]!;
    if (item.rtype !== expectedRtype || item.bytes.length !== expectedLen) continue;
    const bytes = item.bytes;
    if (matchCompiledBytes(bytes, blockedCidrs)) continue;
    if (groupCidrs !== null && !matchCompiledBytes(bytes, groupCidrs)) continue;
    const key = bytesToHex(bytes);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(bytes);
    }
  }
}

export function extractValidRecordTtl(
  responseWire: Uint8Array,
  queryWire: Uint8Array,
  expectedRtype: number,
  groupCidrs: CompiledCidrs | null,
  blockedCidrs: CompiledCidrs,
  ips?: readonly ExtractedIp[],
): number | null {
  let minTtl = Number.POSITIVE_INFINITY;
  try {
    const extracted = ips ?? ip.extract(responseWire, expectedRtype);
    for (let i = 0; i < extracted.length; i++) {
      const item = extracted[i]!;
      if (item.rtype !== expectedRtype) continue;
      if (matchCompiledBytes(item.bytes, blockedCidrs)) continue;
      if (groupCidrs !== null && !matchCompiledBytes(item.bytes, groupCidrs)) continue;
      if (item.ttl < minTtl) {
        minTtl = item.ttl;
      }
    }
  } catch {
    // Fall back to sanitizeDohResponseWire below.
  }

  if (Number.isFinite(minTtl)) {
    return minTtl;
  }

  try {
    const sanitized = sanitizeDohResponseWire(responseWire, queryWire);
    return sanitized.cacheTtl;
  } catch {
    return null;
  }
}

export function fallbackFromStage1(
  group: Exclude<OptimizableGroup, 'google'>,
  v4Only: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  skipGroupCidrs: boolean = false,
): AddressSet | null {
  if (!stage1Ips || stage1Ips.length === 0) return null;

  const groupCidrs = skipGroupCidrs ? null : cidrsForGroup(group);
  const v4: Uint8Array[] = [];
  const v6: Uint8Array[] = [];
  const seen4 = new Set<string>();
  const seen6 = new Set<string>();

  filterValidIpBytes(stage1Ips, 4, groupCidrs, config.blockedCidrs, seen4, v4);
  if (!v4Only) {
    filterValidIpBytes(stage1Ips, 16, groupCidrs, config.blockedCidrs, seen6, v6);
  }

  const candidate: AddressSet = { v4, v6, ttl: 300 };
  return isValidAddressSet(candidate, v4Only) ? candidate : null;
}

export async function resolveStage1FallbackWithLazyA(
  group: Exclude<OptimizableGroup, 'google'>,
  ctx: ProviderContext,
  normalizedQname?: string,
  skipGroupCidrs: boolean = false,
): Promise<AddressSet | null> {
  let fallbackIps = ctx.stage1Ips;
  if (!fallbackIps || fallbackIps.length === 0) {
    const targetName = normalizedQname ?? normalizeDomainName(ctx.qname);
    if (targetName.length > 0 && targetName !== '.') {
      const aQueryWire = buildClientEcsQuery(
        targetName,
        TYPES.A,
        ctx.clientIP,
        ctx.clientEcsOptOut,
        ctx.config,
      );
      const aRes = await queryPrimaryFallback(aQueryWire, ctx.config.upstreams, {
        timeoutMs: ctx.config.upstreams.hardTimeoutMs,
        primaryGraceMs: ctx.config.upstreams.primaryGraceMs,
        blockedCidrs: ctx.config.blockedCidrs,
        connectFn: ctx.env?.__DNS_CONNECT__,
      });
      if (aRes.ok && aRes.rcode === 0 && aRes.ips.length > 0) {
        fallbackIps = aRes.ips;
      }
    }
  }

  return fallbackFromStage1(group, ctx.v4Only, fallbackIps, ctx.config, skipGroupCidrs);
}
