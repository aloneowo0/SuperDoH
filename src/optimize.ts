/**
 * Unified `{ v4, v6 }` CN IP optimization (preferred domains, Meta nearest-first ECS,
 * Google Cealing-Host proxy rules) and synchronous 3-record (`A` / `AAAA` / `HTTPS`) replacement.
 */

import {
  TYPES,
  edit,
  ip,
  normalizeDomainName,
  reply,
  sanitizeDohResponseWire,
  type DnsEditor,
  type ExtractedIp,
} from '@superdoh/dns';
import { inspectHttps } from '@superdoh/dns/ech';
import { getOrLoadCached } from './cache.js';
import { matchCompiledBytes } from './cidr.js';
import { DEFAULT_FASTLY_POP_BASES, resolveMetaUpstream } from './config.js';
import { CF_CIDRS, CFT_CIDRS, FASTLY_CIDRS, META_CIDRS, VRC_CIDRS } from './data/cidrs.js';
import { GOOGLE_PROXY_RULES } from './data/google-proxy.js';
import {
  buildExplicitEcsQuery,
  buildIpResponseWire,
  buildNoEcsQuery,
  prepareQuery,
} from './edns.js';
import type {
  AddressSet,
  CachedEchConfig,
  CompiledCidrs,
  Env,
  MetaEcsGroup,
  ParsedBinaryDohRequest,
  ServiceGroup,
  WorkerConfig,
} from './types.js';
import { queryBatchUpstream, queryPrimaryFallback } from './upstream.js';

const OPT_CACHE_NAMESPACE = 'opt';

const PREFERRED_MIN_TTL_S = 180; // 3m
const PREFERRED_MAX_TTL_S = 1800; // 30m
const PREFERRED_STALE_TTL_MS = 14_400_000; // 4h

const META_FRESH_TTL_MS = 1_200_000; // 20m
const META_STALE_TTL_MS = 14_400_000; // 4h
const META_MAX_CONCURRENT = 6;

const GOOGLE_FRESH_TTL_MS = 600_000; // 10m
const GOOGLE_STALE_TTL_MS = 7_200_000; // 2h

interface SerializedAddressSet {
  readonly v4: number[][];
  readonly v6: number[][];
  readonly ttl: number;
}

function serializeAddressSet(value: AddressSet): SerializedAddressSet {
  return {
    v4: value.v4.map((b) => Array.from(b)),
    v6: value.v6.map((b) => Array.from(b)),
    ttl: value.ttl,
  };
}

function deserializeAddressSet(raw: unknown): AddressSet | null {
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

function clampSeconds(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  const rounded = Math.floor(value);
  if (rounded < min) return min;
  if (rounded > max) return max;
  return rounded;
}

function bytesKey(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    out += (b >>> 4).toString(16) + (b & 0xf).toString(16);
  }
  return out;
}

function formatIpv4(bytes: Uint8Array): string {
  return `${bytes[0]!}.${bytes[1]!}.${bytes[2]!}.${bytes[3]!}`;
}

function formatIpv6(bytes: Uint8Array): string {
  const groups = new Array<string>(8);
  for (let g = 0; g < 8; g++) {
    groups[g] = (((bytes[g * 2]! << 8) | bytes[g * 2 + 1]!) >>> 0).toString(16);
  }
  return groups.join(':');
}

function maskIpBytes(bytes: Uint8Array, prefixBits: number): Uint8Array {
  const out = new Uint8Array(bytes.length);
  const clamped = Math.max(0, Math.min(bytes.length * 8, prefixBits));
  const fullBytes = clamped >>> 3;
  const remBits = clamped & 7;
  for (let i = 0; i < fullBytes; i++) {
    out[i] = bytes[i]!;
  }
  if (remBits > 0 && fullBytes < bytes.length) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    out[fullBytes] = bytes[fullBytes]! & mask;
  }
  return out;
}

function computeClientEcsKey(
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  ecsPrefix4: number,
  ecsPrefix6: number,
): string {
  if (clientEcsOptOut) return 'optout';
  if (!clientIP || !ip.isPublic(clientIP)) return 'none';
  const raw = ip.parseBytes(clientIP);
  if (!raw) return 'none';
  const prefix = raw.byteLength === 4 ? ecsPrefix4 : ecsPrefix6;
  return `${bytesKey(maskIpBytes(raw, prefix))}/${prefix}`;
}

function buildClientEcsQuery(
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

function cidrsForGroup(group: Exclude<ServiceGroup, 'none' | 'google'>): CompiledCidrs {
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

function isValidAddressSet(addressSet: AddressSet, v4Only: boolean): boolean {
  if (v4Only) {
    return addressSet.v4.length > 0;
  }
  return addressSet.v4.length > 0 || addressSet.v6.length > 0;
}

function filterValidIpBytes(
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
    const key = bytesKey(bytes);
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

function fallbackFromStage1(
  group: Exclude<ServiceGroup, 'none' | 'google'>,
  v4Only: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  normalizedQname?: string,
): AddressSet | null {
  if (!stage1Ips || stage1Ips.length === 0) return null;

  const groupCidrs =
    group === 'meta' && normalizedQname !== undefined && isMetaFnaDomain(normalizedQname)
      ? null
      : cidrsForGroup(group);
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

async function resolveStage1FallbackWithLazyA(
  group: Exclude<ServiceGroup, 'none' | 'google'>,
  qname: string,
  v4Only: boolean,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  env?: Env,
  normalizedQname?: string,
): Promise<AddressSet | null> {
  let fallbackIps = stage1Ips;
  if (!fallbackIps || fallbackIps.length === 0) {
    const targetName = normalizedQname ?? normalizeDomainName(qname);
    if (targetName.length > 0 && targetName !== '.') {
      const aQueryWire = buildClientEcsQuery(targetName, TYPES.A, clientIP, clientEcsOptOut, config);
      const aRes = await queryPrimaryFallback(aQueryWire, config.upstreams, {
        timeoutMs: config.upstreams.hardTimeoutMs,
        primaryGraceMs: config.upstreams.primaryGraceMs,
        blockedCidrs: config.blockedCidrs,
        connectFn: env?.__DNS_CONNECT__,
      });
      if (aRes.ok && aRes.rcode === 0 && aRes.ips.length > 0) {
        fallbackIps = aRes.ips;
      }
    }
  }

  return fallbackFromStage1(group, v4Only, fallbackIps, config, normalizedQname);
}

async function resolvePreferredDomain(
  group: Exclude<ServiceGroup, 'none' | 'google'>,
  qname: string,
  preferredDomain: string,
  v4Only: boolean,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<AddressSet | null> {
  const effectiveV4Only = v4Only;
  const normalizedDomain = normalizeDomainName(preferredDomain);
  const ecsKey = computeClientEcsKey(
    clientIP,
    clientEcsOptOut,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  const cacheKey = `${group}:${normalizedDomain}:v4=${effectiveV4Only ? 1 : 0}:ecs=${ecsKey}`;
  const groupCidrs = cidrsForGroup(group);

  const cached = await getOrLoadCached<AddressSet>({
    namespace: OPT_CACHE_NAMESPACE,
    key: cacheKey,
    freshTtlMs: PREFERRED_MIN_TTL_S * 1000,
    staleTtlMs: PREFERRED_STALE_TTL_MS,
    execCtx,
    serialize: serializeAddressSet,
    deserialize: deserializeAddressSet,
    loader: async () => {
      const q4Wire = buildClientEcsQuery(
        normalizedDomain,
        TYPES.A,
        clientIP,
        clientEcsOptOut,
        config,
      );
      const q6Wire = effectiveV4Only
        ? null
        : buildClientEcsQuery(normalizedDomain, TYPES.AAAA, clientIP, clientEcsOptOut, config);

      const upstreamOpts = {
        timeoutMs: config.preferredTimeoutMs,
        primaryGraceMs: config.upstreams.primaryGraceMs,
        blockedCidrs: config.blockedCidrs,
        connectFn: env?.__DNS_CONNECT__,
      };

      const [res4, res6] = await Promise.all([
        queryPrimaryFallback(q4Wire, config.upstreams, upstreamOpts),
        q6Wire !== null
          ? queryPrimaryFallback(q6Wire, config.upstreams, upstreamOpts)
          : Promise.resolve(null),
      ]);

      const v4: Uint8Array[] = [];
      const v6: Uint8Array[] = [];
      const seen4 = new Set<string>();
      const seen6 = new Set<string>();
      let minTtl = Number.POSITIVE_INFINITY;

      if (res4.ok && res4.classification === 'positive') {
        filterValidIpBytes(res4.ips, 4, groupCidrs, config.blockedCidrs, seen4, v4);
        if (v4.length > 0) {
          const ttl4 = extractValidRecordTtl(
            res4.wire,
            q4Wire,
            TYPES.A,
            groupCidrs,
            config.blockedCidrs,
            res4.ips,
          );
          if (ttl4 !== null && ttl4 < minTtl) {
            minTtl = ttl4;
          }
        }
      }

      if (res6 !== null && q6Wire !== null && res6.ok && res6.classification === 'positive') {
        filterValidIpBytes(res6.ips, 16, groupCidrs, config.blockedCidrs, seen6, v6);
        if (v6.length > 0) {
          const ttl6 = extractValidRecordTtl(
            res6.wire,
            q6Wire,
            TYPES.AAAA,
            groupCidrs,
            config.blockedCidrs,
            res6.ips,
          );
          if (ttl6 !== null && ttl6 < minTtl) {
            minTtl = ttl6;
          }
        }
      }

      const ttl = clampSeconds(
        Number.isFinite(minTtl) ? minTtl : PREFERRED_MIN_TTL_S,
        PREFERRED_MIN_TTL_S,
        PREFERRED_MAX_TTL_S,
      );
      const value: AddressSet = {
        v4,
        v6: effectiveV4Only ? [] : v6,
        ttl,
      };

      if (!isValidAddressSet(value, effectiveV4Only)) {
        return null;
      }

      return {
        value,
        freshTtlMs: ttl * 1000,
      };
    },
  });

  if (cached !== null) {
    return cached.value;
  }

  return resolveStage1FallbackWithLazyA(
    group,
    qname,
    effectiveV4Only,
    clientIP,
    clientEcsOptOut,
    stage1Ips,
    config,
    env,
  );
}

const META_SHARD_WHATSAPP_RE = /^media-[^.]+\.cdn\.whatsapp\.net$/;
const META_FBCDN_USER_MEDIA_LABEL_RE =
  /^(?:scontent|video|external|z-m-scontent|z-p\d+-scontent)(?:-|$)/;
const META_ROLE1_IG_WEB_HOSTS = new Set(['instagram.com', 'www.instagram.com', 'm.instagram.com']);
const META_ROLE3_EXCLUDED_LABELS = new Set(['hk-hkt', 'us-sjc']);
const META_ROLE3_EXCLUDED_SUBNETS = new Set(['218.102.0.0', '208.67.222.0']);

interface MetaResolutionPlan {
  readonly lookupDomain: string;
  readonly groupCidrs: CompiledCidrs | null;
  readonly ecsGroups: readonly MetaEcsGroup[];
  readonly allowStage1Fallback: boolean;
}

function matchesDomainSuffix(normalizedQname: string, rootDomain: string): boolean {
  return normalizedQname === rootDomain || normalizedQname.endsWith(`.${rootDomain}`);
}

/**
 * FNA (Facebook Network Appliance) edge caches run inside third-party ISP networks
 * outside `META_CIDRS`, so only `blockedCidrs` bogon/private filtering applies to them.
 */
function isMetaFnaDomain(normalizedQname: string): boolean {
  return matchesDomainSuffix(normalizedQname, 'fna.fbcdn.net');
}

function isMetaFbcdnUserMediaDomain(normalizedQname: string): boolean {
  if (!normalizedQname.endsWith('.fbcdn.net') || isMetaFnaDomain(normalizedQname)) {
    return false;
  }
  const firstDot = normalizedQname.indexOf('.');
  if (firstDot <= 0) return false;
  return META_FBCDN_USER_MEDIA_LABEL_RE.test(normalizedQname.slice(0, firstDot));
}

/**
 * Map a Meta domain to its empirically verified anti-blocking healthy carrier & ECS region list:
 * - FNA ISP edge caches (`*.fna.fbcdn.net`): keep exact hostname, skip `META_CIDRS`, allow Stage-1 fallback.
 * - Role ④ WhatsApp (`whatsapp.com`, `whatsapp.net`, `wa.me`): canonicalize `media-*.cdn.whatsapp.net` to `mmx-ds.cdn.whatsapp.net`, allow Stage-1 fallback.
 * - Role ① IG Web / Threads / `cdninstagram.com`: `z-p42-instagram.c10r.instagram.com` (.34 VIP pool), no Stage-1 fallback.
 * - Role ③ FB user media (`scontent*`/`video*`/`external*`/`z-m-scontent*`/`z-pN-scontent*` under non-FNA `*.fbcdn.net`): `video.xx.fbcdn.net` (.129 VIP pool) with JP/KR ECS only (excluding `:443`-blackholed HK/US regions unless filtering leaves empty), no Stage-1 fallback.
 * - Role ② Default Meta (FB, Messenger, `static*.fbcdn.net`, FBSBX, IG API/auth/chat, Meta/Oculus, unlisted `META_CIDRS`): `star-mini.c10r.facebook.com` (.1 VIP pool), no Stage-1 fallback.
 */
function planMetaResolution(normalizedQname: string, config: WorkerConfig): MetaResolutionPlan {
  if (isMetaFnaDomain(normalizedQname)) {
    return {
      lookupDomain: normalizedQname,
      groupCidrs: null,
      ecsGroups: config.metaEcsGroups,
      allowStage1Fallback: true,
    };
  }

  if (
    matchesDomainSuffix(normalizedQname, 'whatsapp.com') ||
    matchesDomainSuffix(normalizedQname, 'whatsapp.net') ||
    matchesDomainSuffix(normalizedQname, 'wa.me')
  ) {
    return {
      lookupDomain: META_SHARD_WHATSAPP_RE.test(normalizedQname)
        ? 'mmx-ds.cdn.whatsapp.net'
        : normalizedQname,
      groupCidrs: META_CIDRS,
      ecsGroups: config.metaEcsGroups,
      allowStage1Fallback: true,
    };
  }

  if (
    META_ROLE1_IG_WEB_HOSTS.has(normalizedQname) ||
    matchesDomainSuffix(normalizedQname, 'instagr.am') ||
    matchesDomainSuffix(normalizedQname, 'ig.me') ||
    matchesDomainSuffix(normalizedQname, 'threads.com') ||
    matchesDomainSuffix(normalizedQname, 'threads.net') ||
    matchesDomainSuffix(normalizedQname, 'cdninstagram.com')
  ) {
    return {
      lookupDomain: 'z-p42-instagram.c10r.instagram.com',
      groupCidrs: META_CIDRS,
      ecsGroups: config.metaEcsGroups,
      allowStage1Fallback: false,
    };
  }

  if (isMetaFbcdnUserMediaDomain(normalizedQname)) {
    const filtered = config.metaEcsGroups.filter(
      (g) => !META_ROLE3_EXCLUDED_LABELS.has(g.label) && !META_ROLE3_EXCLUDED_SUBNETS.has(g.subnet),
    );
    return {
      lookupDomain: 'video.xx.fbcdn.net',
      groupCidrs: META_CIDRS,
      ecsGroups: filtered.length > 0 ? filtered : config.metaEcsGroups,
      allowStage1Fallback: false,
    };
  }

  return {
    lookupDomain: 'star-mini.c10r.facebook.com',
    groupCidrs: META_CIDRS,
    ecsGroups: config.metaEcsGroups,
    allowStage1Fallback: false,
  };
}

async function resolveMetaMultiRegion(
  qname: string,
  v4Only: boolean,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<AddressSet | null> {
  const normalizedQname = normalizeDomainName(qname);
  const plan = planMetaResolution(normalizedQname, config);
  const ecsSig = plan.ecsGroups
    .map((g) => `${g.subnet}:${g.v4 !== false ? '4' : ''}${g.v6 !== false ? '6' : ''}`)
    .join(',');
  const cacheKey = `meta4:${plan.lookupDomain}:v4=${v4Only ? 1 : 0}:ecs=${ecsSig}`;

  const cached = await getOrLoadCached<AddressSet>({
    namespace: OPT_CACHE_NAMESPACE,
    key: cacheKey,
    freshTtlMs: META_FRESH_TTL_MS,
    staleTtlMs: META_STALE_TTL_MS,
    execCtx,
    serialize: serializeAddressSet,
    deserialize: deserializeAddressSet,
    loader: async () => {
      const tasks: Array<{ subnet: string; rtype: number }> = [];
      for (const ecsGroup of plan.ecsGroups) {
        if (ecsGroup.v4 !== false) {
          tasks.push({ subnet: ecsGroup.subnet, rtype: TYPES.A });
        }
        if (!v4Only && ecsGroup.v6 !== false) {
          tasks.push({ subnet: ecsGroup.subnet, rtype: TYPES.AAAA });
        }
      }

      const v4: Uint8Array[] = [];
      const v6: Uint8Array[] = [];
      const seen4 = new Set<string>();
      const seen6 = new Set<string>();

      if (tasks.length > 0) {
        const { target: metaTarget, allowPrimaryFallback } = resolveMetaUpstream(config, env);
        const batchOpts = {
          timeoutMs: config.preferredTimeoutMs,
          blockedCidrs: config.blockedCidrs,
          connectFn: env?.__DNS_CONNECT__,
          maxConcurrent: META_MAX_CONCURRENT,
        };
        const queryWires = tasks.map((task) =>
          buildExplicitEcsQuery(plan.lookupDomain, task.rtype, task.subnet, 24),
        );

        let results = await queryBatchUpstream(queryWires, metaTarget, batchOpts);
        if (
          allowPrimaryFallback &&
          config.upstreams.primary.url !== metaTarget.url &&
          results.every((r) => !r.ok && !r.filtered)
        ) {
          results = await queryBatchUpstream(queryWires, config.upstreams.primary, batchOpts);
        }

        for (let i = 0; i < tasks.length; i++) {
          const task = tasks[i]!;
          const res = results[i]!;
          if (!res.ok || res.classification !== 'positive') continue;
          const isV4 = task.rtype === TYPES.A;
          filterValidIpBytes(
            res.ips,
            isV4 ? 4 : 16,
            plan.groupCidrs,
            config.blockedCidrs,
            isV4 ? seen4 : seen6,
            isV4 ? v4 : v6,
          );
        }
      }

      const value: AddressSet = {
        v4,
        v6: v4Only ? [] : v6,
        ttl: 1200,
      };
      if (!isValidAddressSet(value, v4Only)) {
        return null;
      }

      return {
        value,
        freshTtlMs: META_FRESH_TTL_MS,
      };
    },
  });

  if (cached !== null) {
    return cached.value;
  }

  if (!plan.allowStage1Fallback) {
    return null;
  }

  return resolveStage1FallbackWithLazyA(
    'meta',
    qname,
    v4Only,
    clientIP,
    clientEcsOptOut,
    stage1Ips,
    config,
    env,
    normalizedQname,
  );
}

function matchesRulePattern(normalizedQname: string, rawPattern: string): boolean {
  const trimmed = rawPattern.trim();
  if (trimmed.startsWith('=')) {
    const exact = normalizeDomainName(trimmed.slice(1)).replace(/^\.+/, '');
    return exact.length > 0 && exact !== '.' && normalizedQname === exact;
  }
  const clean = normalizeDomainName(trimmed).replace(/^\.+/, '');
  if (clean.length === 0 || clean === '.') return false;
  return normalizedQname === clean || normalizedQname.endsWith(`.${clean}`);
}

type GoogleHostnameMode = 'both' | 'v4' | 'v6';

async function resolveGoogleProxyHostname(
  hostname: string,
  mode: GoogleHostnameMode,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<{ readonly v4: readonly Uint8Array[]; readonly v6: readonly Uint8Array[] }> {
  const normalizedHost = normalizeDomainName(hostname);
  const ecsKey = computeClientEcsKey(
    clientIP,
    clientEcsOptOut,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  const cacheKey =
    mode === 'v6'
      ? `google:${normalizedHost}:v6only=1:ecs=${ecsKey}`
      : `google:${normalizedHost}:v4=${mode === 'v4' ? 1 : 0}:ecs=${ecsKey}`;

  const cached = await getOrLoadCached<AddressSet>({
    namespace: OPT_CACHE_NAMESPACE,
    key: cacheKey,
    freshTtlMs: GOOGLE_FRESH_TTL_MS,
    staleTtlMs: GOOGLE_STALE_TTL_MS,
    execCtx,
    serialize: serializeAddressSet,
    deserialize: deserializeAddressSet,
    loader: async () => {
      const q4Wire =
        mode === 'v6'
          ? null
          : buildClientEcsQuery(normalizedHost, TYPES.A, clientIP, clientEcsOptOut, config);
      const q6Wire =
        mode === 'v4'
          ? null
          : buildClientEcsQuery(normalizedHost, TYPES.AAAA, clientIP, clientEcsOptOut, config);

      const upstreamOpts = {
        timeoutMs: config.preferredTimeoutMs,
        primaryGraceMs: config.upstreams.primaryGraceMs,
        blockedCidrs: config.blockedCidrs,
        connectFn: env?.__DNS_CONNECT__,
      };

      const [res4, res6] = await Promise.all([
        q4Wire !== null
          ? queryPrimaryFallback(q4Wire, config.upstreams, upstreamOpts)
          : Promise.resolve(null),
        q6Wire !== null
          ? queryPrimaryFallback(q6Wire, config.upstreams, upstreamOpts)
          : Promise.resolve(null),
      ]);

      const v4: Uint8Array[] = [];
      const v6: Uint8Array[] = [];
      const seen4 = new Set<string>();
      const seen6 = new Set<string>();

      if (res4 !== null && q4Wire !== null && res4.ok && res4.classification === 'positive') {
        filterValidIpBytes(res4.ips, 4, null, config.blockedCidrs, seen4, v4);
      }
      if (res6 !== null && q6Wire !== null && res6.ok && res6.classification === 'positive') {
        filterValidIpBytes(res6.ips, 16, null, config.blockedCidrs, seen6, v6);
      }

      if (v4.length === 0 && v6.length === 0) {
        return null;
      }

      return {
        value: {
          v4: mode === 'v6' ? [] : v4,
          v6: mode === 'v4' ? [] : v6,
          ttl: 600,
        },
        freshTtlMs: GOOGLE_FRESH_TTL_MS,
      };
    },
  });

  return cached ? { v4: cached.value.v4, v6: cached.value.v6 } : { v4: [], v6: [] };
}

function pushUniqueBytes(bytes: Uint8Array, seen: Set<string>, out: Uint8Array[]): void {
  const key = bytesKey(bytes);
  if (!seen.has(key)) {
    seen.add(key);
    out.push(bytes);
  }
}

async function collectGoogleTargets(
  targets: readonly string[],
  mode: GoogleHostnameMode,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  config: WorkerConfig,
  seen4: Set<string>,
  v4: Uint8Array[],
  seen6: Set<string>,
  v6: Uint8Array[],
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<void> {
  const allowV4 = mode !== 'v6';
  const allowV6 = mode !== 'v4';

  for (let i = 0; i < targets.length; i++) {
    const target = targets[i]!;
    const literalBytes = ip.parseBytes(target);
    if (literalBytes !== null) {
      if (!matchCompiledBytes(literalBytes, config.blockedCidrs)) {
        if (allowV4 && literalBytes.byteLength === 4) {
          pushUniqueBytes(literalBytes, seen4, v4);
        } else if (allowV6 && literalBytes.byteLength === 16) {
          pushUniqueBytes(literalBytes, seen6, v6);
        }
      }
      continue;
    }

    const resolved = await resolveGoogleProxyHostname(
      target,
      mode,
      clientIP,
      clientEcsOptOut,
      config,
      env,
      execCtx,
    );
    if (allowV4) {
      for (let j = 0; j < resolved.v4.length; j++) {
        pushUniqueBytes(resolved.v4[j]!, seen4, v4);
      }
    }
    if (allowV6) {
      for (let j = 0; j < resolved.v6.length; j++) {
        pushUniqueBytes(resolved.v6[j]!, seen6, v6);
      }
    }
  }
}

async function resolveGoogleProxy(
  qname: string,
  v4Only: boolean,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<AddressSet | null> {
  const normalizedQname = normalizeDomainName(qname);
  const rule = GOOGLE_PROXY_RULES.find((entry) =>
    entry.domains.some((pattern) => matchesRulePattern(normalizedQname, pattern)),
  );
  if (!rule) return null;

  const effectiveV4Only = v4Only || rule.v4Only === true;
  const v4: Uint8Array[] = [];
  const v6: Uint8Array[] = [];
  const seen4 = new Set<string>();
  const seen6 = new Set<string>();

  if (rule.v6Ips && rule.v6Ips.length > 0) {
    await collectGoogleTargets(
      rule.ips,
      'v4',
      clientIP,
      clientEcsOptOut,
      config,
      seen4,
      v4,
      seen6,
      v6,
      env,
      execCtx,
    );
    if (!effectiveV4Only) {
      await collectGoogleTargets(
        rule.v6Ips,
        'v6',
        clientIP,
        clientEcsOptOut,
        config,
        seen4,
        v4,
        seen6,
        v6,
        env,
        execCtx,
      );
    }
  } else {
    await collectGoogleTargets(
      rule.ips,
      effectiveV4Only ? 'v4' : 'both',
      clientIP,
      clientEcsOptOut,
      config,
      seen4,
      v4,
      seen6,
      v6,
      env,
      execCtx,
    );
  }

  if (v4.length === 0 && v6.length === 0) {
    return null;
  }

  return { v4, v6: effectiveV4Only ? [] : v6, ttl: 600 };
}

/**
 * Translate Fastly Anycast IPv4 addresses (`146.75.0.0/16`, `151.101.0.0/16`, `199.232.0.0/16`)
 * onto domestic POP prefixes (`167.82.<base + s>.<y>`) while preserving each address's
 * 10-bit `/22` certificate slot `(s = c & 3, y = d)`.
 */
export function translateFastlyIpv4Slots(
  ipBytesList: readonly (readonly number[] | Uint8Array)[],
  popBases: readonly number[] = DEFAULT_FASTLY_POP_BASES,
  blockedCidrs?: CompiledCidrs,
): Uint8Array[] {
  const validBases: number[] = [];
  for (let i = 0; i < popBases.length; i++) {
    const base = popBases[i]!;
    if (Number.isInteger(base) && base >= 0 && base <= 252 && (base & 3) === 0) {
      validBases.push(base);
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
    for (let j = 0; j < validBases.length; j++) {
      const base = validBases[j]!;
      const candidate = new Uint8Array([167, 82, base + s, y]);
      if (blockedCidrs !== undefined && matchCompiledBytes(candidate, blockedCidrs)) {
        continue;
      }
      const key = bytesKey(candidate);
      if (!seenIps.has(key)) {
        seenIps.add(key);
        out.push(candidate);
      }
    }
  }

  for (let i = 0; i < otherV4.length; i++) {
    const bytes = otherV4[i]!;
    const key = bytesKey(bytes);
    if (!seenIps.has(key)) {
      seenIps.add(key);
      out.push(bytes);
    }
  }

  return out;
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

async function resolveFastlySlots(
  qname: string,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  env?: Env,
): Promise<AddressSet | null> {
  const popBases = config.fastlyPopBases ?? DEFAULT_FASTLY_POP_BASES;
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

  if (hasFastlyStage1V4) {
    const v4 = translateFastlyIpv4Slots(stage1V4Bytes, popBases, config.blockedCidrs);
    if (v4.length > 0) {
      const ttl =
        extractMinIpv4Ttl(stage1Ips, FASTLY_CIDRS, config.blockedCidrs) ??
        extractMinIpv4Ttl(stage1Ips, null, config.blockedCidrs) ??
        300;
      return { v4, v6: [], ttl };
    }
  }

  const normalizedQname = normalizeDomainName(qname);
  const q4Wire = buildClientEcsQuery(normalizedQname, TYPES.A, clientIP, clientEcsOptOut, config);
  const res4 = await queryPrimaryFallback(q4Wire, config.upstreams, {
    timeoutMs: config.upstreams.hardTimeoutMs,
    primaryGraceMs: config.upstreams.primaryGraceMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
  });

  if (res4.ok && res4.classification === 'positive') {
    const fetchedV4Bytes: Uint8Array[] = [];
    for (let i = 0; i < res4.ips.length; i++) {
      const item = res4.ips[i]!;
      if (item.rtype === TYPES.A && item.bytes.length === 4) {
        fetchedV4Bytes.push(item.bytes);
      }
    }
    const v4 = translateFastlyIpv4Slots(fetchedV4Bytes, popBases, config.blockedCidrs);
    if (v4.length > 0) {
      const ttl =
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
      return { v4, v6: [], ttl };
    }
  }

  if (stage1V4Bytes.length > 0) {
    const v4 = translateFastlyIpv4Slots(stage1V4Bytes, popBases, config.blockedCidrs);
    if (v4.length > 0) {
      const ttl = extractMinIpv4Ttl(stage1Ips, null, config.blockedCidrs) ?? 300;
      return { v4, v6: [], ttl };
    }
  }

  return null;
}

/**
 * Resolve unified `{ v4, v6, ttl }` optimized addresses for a classified `CN` service group.
 * Never caches empty address sets; returns `null` when optimization fails without fallback.
 */
export async function resolveAddressSet(
  group: Exclude<ServiceGroup, 'none'>,
  qname: string,
  v4Only: boolean,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
  preferredDomainOverride?: string | undefined,
): Promise<AddressSet | null> {
  if (group === 'google') {
    return resolveGoogleProxy(qname, v4Only, clientIP, clientEcsOptOut, config, env, execCtx);
  }

  if (group === 'fastly') {
    const preferredFastly =
      preferredDomainOverride && preferredDomainOverride.trim().length > 0
        ? preferredDomainOverride
        : config.preferredDomains.fastly;
    if (preferredFastly && preferredFastly.trim().length > 0) {
      return resolvePreferredDomain(
        'fastly',
        qname,
        preferredFastly,
        v4Only,
        clientIP,
        clientEcsOptOut,
        stage1Ips,
        config,
        env,
        execCtx,
      );
    }
    return resolveFastlySlots(qname, clientIP, clientEcsOptOut, stage1Ips, config, env);
  }

  if (group === 'meta') {
    const preferredMeta =
      preferredDomainOverride && preferredDomainOverride.trim().length > 0
        ? preferredDomainOverride
        : config.preferredDomains.meta;
    if (preferredMeta && preferredMeta.trim().length > 0) {
      return resolvePreferredDomain(
        'meta',
        qname,
        preferredMeta,
        v4Only,
        clientIP,
        clientEcsOptOut,
        stage1Ips,
        config,
        env,
        execCtx,
      );
    }
    return resolveMetaMultiRegion(
      qname,
      v4Only,
      clientIP,
      clientEcsOptOut,
      stage1Ips,
      config,
      env,
      execCtx,
    );
  }

  const preferredDomain =
    preferredDomainOverride && preferredDomainOverride.trim().length > 0
      ? preferredDomainOverride
      : config.preferredDomains[group];
  return resolvePreferredDomain(
    group,
    qname,
    preferredDomain,
    v4Only,
    clientIP,
    clientEcsOptOut,
    stage1Ips,
    config,
    env,
    execCtx,
  );
}

export interface HttpsEchOverride {
  readonly config: CachedEchConfig;
  readonly forceAlpn: boolean;
}

const EMPTY_IP_BYTES = new Uint8Array(0);

function concatIpBytes(list: readonly Uint8Array[], stride: 4 | 16): Uint8Array {
  if (list.length === 0) return EMPTY_IP_BYTES;
  const out = new Uint8Array(list.length * stride);
  for (let i = 0; i < list.length; i++) {
    out.set(list[i]!, i * stride);
  }
  return out;
}

/**
 * Synthesize a clean flattened ServiceMode `HTTPS(65)` record (`1 . alpn="h3,h2" ipv6hint=...`)
 * without ECH or `ipv4hint`. Returns a clean empty `NOERROR` `HTTPS` wire when `v6Bytes` is empty.
 */
export function buildH3Ipv6HttpsWire(
  clientWire: Uint8Array,
  qname: string,
  v6Bytes: readonly Uint8Array[],
  ttl: number = 300,
): Uint8Array {
  const emptyWire = reply.nodata(clientWire, { ttl });
  if (v6Bytes.length === 0) {
    return emptyWire;
  }
  let editor: DnsEditor | undefined;
  try {
    editor = edit(emptyWire);
    editor.https(qname, {
      priority: 1,
      target: '.',
      ttl,
      alpn: ['h3', 'h2'],
      ipv6Hint: v6Bytes.map(formatIpv6),
    });
    return editor.toResponseWire(clientWire) ?? emptyWire;
  } catch {
    return emptyWire;
  } finally {
    editor?.dispose();
  }
}

/**
 * Synchronously apply an `AddressSet` (and optional `HTTPS(65)` ECH config) across `A`, `AAAA`,
 * and `HTTPS(65)` responses in a single zero-JSON `WasmPacket` pass:
 * - `A`: flat `A` response with `addressSet.v4`.
 * - `AAAA`: flat `AAAA` response with `addressSet.v6` (empty `NOERROR` when `v6` is empty).
 * - `HTTPS(65)`: flattens CNAME/AliasMode to `qname`, injects optional ECH/ALPN, updates `ipv4hint`/`ipv6hint`
 *   (automatically pruning `mandatory` keys 2/4/6 in WASM), or strips CNAME/AliasMode to clean empty `NOERROR`.
 *   When `h3Ipv6OnlyHint` is true, synthesizes `1 . alpn="h3,h2" ipv6hint=<v6>` (or empty `NOERROR` if `v6` is empty).
 */
export function applyAddressSetToResponse(
  responseWire: Uint8Array | null,
  clientReq: ParsedBinaryDohRequest,
  addressSet: AddressSet,
  preserveEmptyV6 = false,
  h3Ipv6OnlyHint = false,
  echOverride: HttpsEchOverride | null = null,
): Uint8Array {
  if (clientReq.qtype === TYPES.A) {
    return buildIpResponseWire(clientReq.wire, TYPES.A, addressSet.v4, addressSet.ttl, 0);
  }

  if (clientReq.qtype === TYPES.AAAA) {
    return buildIpResponseWire(clientReq.wire, TYPES.AAAA, addressSet.v6, addressSet.ttl, 0);
  }

  if (clientReq.qtype !== TYPES.HTTPS) {
    return responseWire ?? reply.nodata(clientReq.wire, { ttl: addressSet.ttl });
  }

  if (h3Ipv6OnlyHint) {
    return buildH3Ipv6HttpsWire(clientReq.wire, clientReq.qname, addressSet.v6, addressSet.ttl);
  }

  const synthesizeWithEch = (): Uint8Array => {
    const emptyWire = reply.nodata(clientReq.wire, { ttl: addressSet.ttl });
    if (echOverride === null) {
      return emptyWire;
    }
    const alpn = echOverride.config.alpn.length > 0 ? echOverride.config.alpn : ['h2'];
    const v4Strings = addressSet.v4.length > 0 ? addressSet.v4.map(formatIpv4) : undefined;
    const v6Strings = addressSet.v6.length > 0 ? addressSet.v6.map(formatIpv6) : undefined;
    let synthEditor: DnsEditor | undefined;
    try {
      synthEditor = edit(emptyWire);
      synthEditor.https(clientReq.qname, {
        priority: 1,
        target: '.',
        ttl: addressSet.ttl,
        alpn,
        ech: echOverride.config.base64,
        ...(v4Strings !== undefined ? { ipv4Hint: v4Strings } : {}),
        ...(v6Strings !== undefined ? { ipv6Hint: v6Strings } : {}),
      });
      return synthEditor.toResponseWire(clientReq.wire) ?? emptyWire;
    } catch {
      return emptyWire;
    } finally {
      synthEditor?.dispose();
    }
  };

  if (responseWire === null) {
    return synthesizeWithEch();
  }

  let editor: DnsEditor | undefined;
  try {
    const summary = inspectHttps(responseWire);
    if (summary.rcode !== 0) {
      return responseWire;
    }

    if (summary.serviceModeCount === 0) {
      if (echOverride !== null) {
        return synthesizeWithEch();
      }
      editor = edit(responseWire);
      editor.alignToQuery(clientReq.wire).flattenHttps(clientReq.qname);
      return (
        editor.toResponseWire(clientReq.wire) ??
        reply.nodata(clientReq.wire, { ttl: addressSet.ttl })
      );
    }

    editor = edit(responseWire);
    editor.alignToQuery(clientReq.wire).flattenHttps(clientReq.qname);

    if (echOverride !== null) {
      const fallbackAlpn = echOverride.config.alpn.length > 0 ? echOverride.config.alpn : ['h2'];
      const effectiveAlpn =
        echOverride.forceAlpn || summary.alpn.length === 0 ? fallbackAlpn : summary.alpn;
      editor.ech(echOverride.config.base64, {
        alpn: effectiveAlpn,
        overrideAlpn: true,
      });
    }

    const v4Packed = concatIpBytes(addressSet.v4, 4);
    const v6Packed = concatIpBytes(addressSet.v6, 16);
    editor.httpsHints({
      ipv4: v4Packed.byteLength > 0 ? v4Packed : null,
      ipv6: v6Packed.byteLength > 0 ? v6Packed : preserveEmptyV6 ? undefined : null,
    });

    return editor.toResponseWire(clientReq.wire) ?? responseWire;
  } catch {
    return responseWire;
  } finally {
    editor?.dispose();
  }
}
