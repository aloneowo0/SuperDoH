/**
 * Stage-1 CIDR & ECH public-name classification, classify cache accessors,
 * and A-only in-flight classification lock helpers.
 */

import { TYPES, normalizeDomainName, type ExtractedIp } from '@superdoh/dns';
import { parseEchConfigList } from '@superdoh/dns/ech';
import { CF_CIDRS, CFT_CIDRS, CN_CIDRS, FASTLY_CIDRS, META_CIDRS, VRC_CIDRS } from '../data/cidrs.js';
import {
  ECH_CF_PUBLIC_NAME,
  ECH_META_PUBLIC_NAME,
  ECH_VRC_PUBLIC_NAME,
} from '../dns/ech.js';
import {
  buildExplicitEcsQuery,
  buildNoEcsQuery,
  computeClientEcsKey,
  formatIpv4,
  formatIpv6,
  prepareQuery,
} from '../dns/edns.js';
import { readCached, writeCached } from '../infra/cache.js';
import { matchCompiledBytes } from '../infra/cidr.js';
import type { Env, ParsedBinaryDohRequest, ServiceGroup, WorkerConfig } from '../types.js';
import { queryPrimaryFallback } from '../upstream/index.js';
import type { GoogleMode } from './matcher.js';

export const CLASSIFY_CACHE_NAMESPACE = 'classify';
export const CLASSIFY_TTL_MS = 60_000;

export type ClassifiedKind =
  | 'none'
  | 'cf'
  | 'cft'
  | 'vrc'
  | 'fastly'
  | 'meta'
  | 'google-ggc'
  | 'google-hybrid'
  | 'google-relay'
  | 'google-direct';

/**
 * In-flight A-record classification promises keyed by `${qname}|ecs=${ecsKey}`.
 * Strictly registered by `TYPES.A` queries so concurrent `HTTPS(65)` (or empty `AAAA`)
 * queries can share classification without coalescing ordinary client Stage-1 wires.
 */
const classificationInFlight = new Map<string, Promise<ClassifiedKind>>();

export function decodeClassifiedKind(kind: ClassifiedKind): {
  group: ServiceGroup;
  v4Only: boolean;
  googleMode: GoogleMode | null;
} {
  switch (kind) {
    case 'google-ggc':
      return { group: 'google', v4Only: false, googleMode: 'ggc' };
    case 'google-hybrid':
      return { group: 'google', v4Only: false, googleMode: 'hybrid' };
    case 'google-relay':
      return { group: 'google', v4Only: true, googleMode: 'relay' };
    case 'google-direct':
      return { group: 'google', v4Only: false, googleMode: 'direct' };
    case 'meta':
      return { group: 'meta', v4Only: true, googleMode: null };
    case 'fastly':
      return { group: 'fastly', v4Only: true, googleMode: null };
    case 'cf':
    case 'cft':
    case 'vrc':
    case 'none':
      return { group: kind, v4Only: false, googleMode: null };
  }
}

export function computeClassifyKey(
  qname: string,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  config: WorkerConfig,
): string {
  const ecsKey = computeClientEcsKey(
    clientIP,
    clientEcsOptOut,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  return `${qname}|ecs=${ecsKey}`;
}

export function hasCnIp(bytesList: readonly (readonly number[] | Uint8Array)[]): boolean {
  for (let i = 0; i < bytesList.length; i++) {
    if (matchCompiledBytes(bytesList[i]!, CN_CIDRS)) {
      return true;
    }
  }
  return false;
}

export function classifyIpBytes(
  bytesList: readonly (readonly number[] | Uint8Array)[],
): Exclude<ServiceGroup, 'google'> {
  for (let i = 0; i < bytesList.length; i++) {
    const b = bytesList[i]!;
    if (matchCompiledBytes(b, CF_CIDRS)) return 'cf';
    if (matchCompiledBytes(b, META_CIDRS)) return 'meta';
    if (matchCompiledBytes(b, CFT_CIDRS)) return 'cft';
    if (matchCompiledBytes(b, VRC_CIDRS)) return 'vrc';
    if (matchCompiledBytes(b, FASTLY_CIDRS)) return 'fastly';
  }
  return 'none';
}

export function classifyStage1(
  bytesList: readonly (readonly number[] | Uint8Array)[],
  googleMode: GoogleMode | null,
): ClassifiedKind {
  if (hasCnIp(bytesList)) {
    return 'none';
  }
  if (googleMode === 'ggc') return 'google-ggc';
  if (googleMode === 'hybrid') return 'google-hybrid';
  if (googleMode === 'relay') return 'google-relay';
  if (googleMode === 'direct') return 'google-direct';
  return classifyIpBytes(bytesList);
}

export function classifyHttpsEchPublicName(
  echConfigs: readonly string[],
): 'cf' | 'meta' | 'vrc' | 'none' {
  for (let i = 0; i < echConfigs.length; i++) {
    const rawBase64 = echConfigs[i]!;
    try {
      const parsed = parseEchConfigList(rawBase64);
      for (let j = 0; j < parsed.configs.length; j++) {
        const entry = parsed.configs[j]!;
        if (!entry.known) continue;
        const publicName = normalizeDomainName(entry.publicName).replace(/^\.+/, '');
        if (publicName === ECH_CF_PUBLIC_NAME) return 'cf';
        if (publicName === ECH_META_PUBLIC_NAME) return 'meta';
        if (publicName === ECH_VRC_PUBLIC_NAME) return 'vrc';
      }
    } catch {
      // Ignore malformed ECH config entries.
    }
  }
  return 'none';
}

export async function readCachedClassification(
  classifyKey: string,
): Promise<ClassifiedKind | null> {
  const hit = await readCached<ClassifiedKind>({
    namespace: CLASSIFY_CACHE_NAMESPACE,
    key: classifyKey,
    staleTtlMs: CLASSIFY_TTL_MS,
  });
  return hit !== null ? hit.value : null;
}

export function writeCachedClassification(
  classifyKey: string,
  kind: ClassifiedKind,
  execCtx?: ExecutionContext,
): void {
  writeCached({
    namespace: CLASSIFY_CACHE_NAMESPACE,
    key: classifyKey,
    value: kind,
    freshTtlMs: CLASSIFY_TTL_MS,
    staleTtlMs: CLASSIFY_TTL_MS,
    execCtx,
  });
}

export async function cacheDetectedKindIfAbsent(
  classifyKey: string,
  kind: ClassifiedKind,
  execCtx?: ExecutionContext,
): Promise<void> {
  const existing = await readCachedClassification(classifyKey);
  if (existing === null) {
    writeCachedClassification(classifyKey, kind, execCtx);
  }
}

export function getPendingClassification(
  classifyKey: string,
): Promise<ClassifiedKind> | undefined {
  return classificationInFlight.get(classifyKey);
}

/**
 * Execute an `A`-record classification task under the per-key in-flight lock,
 * ensuring the lock is always released and awaiting followers always resolve.
 */
export async function runWithAClassificationLock<T>(
  classifyKey: string,
  task: (setResolvedKind: (kind: ClassifiedKind) => void) => Promise<T>,
): Promise<T> {
  let resolveInFlight!: (kind: ClassifiedKind) => void;
  const inFlightPromise = new Promise<ClassifiedKind>((resolve) => {
    resolveInFlight = resolve;
  });
  const registered = !classificationInFlight.has(classifyKey);
  if (registered) {
    classificationInFlight.set(classifyKey, inFlightPromise);
  }

  let resolvedKind: ClassifiedKind = 'none';
  try {
    return await task((kind) => {
      resolvedKind = kind;
    });
  } finally {
    if (registered && classificationInFlight.get(classifyKey) === inFlightPromise) {
      classificationInFlight.delete(classifyKey);
    }
    resolveInFlight(resolvedKind);
  }
}

export async function runFallbackAClassification(
  qname: string,
  classifyKey: string,
  googleMode: GoogleMode | null,
  clientReq: ParsedBinaryDohRequest,
  clientIP: string | null | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<{ kind: ClassifiedKind; ips: readonly ExtractedIp[] }> {
  return runWithAClassificationLock(classifyKey, async (setResolvedKind) => {
    const baseA = buildNoEcsQuery(qname, TYPES.A);
    const aQueryWire = clientReq.clientEcsOptOut
      ? buildExplicitEcsQuery(qname, TYPES.A, '0.0.0.0', 0)
      : prepareQuery(baseA, clientIP, config.ecsPrefix4, config.ecsPrefix6);

    const aRes = await queryPrimaryFallback(aQueryWire, config.upstreams, {
      timeoutMs: config.upstreams.hardTimeoutMs,
      primaryGraceMs: config.upstreams.primaryGraceMs,
      blockedCidrs: config.blockedCidrs,
      connectFn: env?.__DNS_CONNECT__,
    });

    if (!aRes.ok || aRes.rcode !== 0 || aRes.ips.length === 0) {
      if (aRes.ok && aRes.rcode === 0 && aRes.ips.length === 0) {
        writeCachedClassification(classifyKey, 'none', execCtx);
      }
      return { kind: 'none', ips: [] };
    }

    const resolvedKind = classifyStage1(
      aRes.ips.map((item) => item.bytes),
      googleMode,
    );
    setResolvedKind(resolvedKind);
    writeCachedClassification(classifyKey, resolvedKind, execCtx);
    return { kind: resolvedKind, ips: aRes.ips };
  });
}

export function hintsToExtractedIps(
  qname: string,
  ipv4Hints: readonly Uint8Array[],
  ipv6Hints: readonly Uint8Array[],
): ExtractedIp[] {
  const out: ExtractedIp[] = [];
  for (let i = 0; i < ipv4Hints.length; i++) {
    const b = ipv4Hints[i]!;
    if (b.byteLength === 4) {
      out.push({
        name: qname,
        rtype: TYPES.A,
        address: formatIpv4(b),
        bytes: b,
        ttl: 300,
      });
    }
  }
  for (let i = 0; i < ipv6Hints.length; i++) {
    const b = ipv6Hints[i]!;
    if (b.byteLength === 16) {
      out.push({
        name: qname,
        rtype: TYPES.AAAA,
        address: formatIpv6(b),
        bytes: b,
        ttl: 300,
      });
    }
  }
  return out;
}
