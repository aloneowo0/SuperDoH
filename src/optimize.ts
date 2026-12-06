/**
 * Unified `{ v4, v6 }` CN IP optimization (preferred domains, Meta nearest-first ECS,
 * Google Cealing-Host proxy rules) and synchronous 3-record (`A` / `AAAA` / `HTTPS`) replacement.
 */

import {
  SVC_PARAMS,
  TYPES,
  edns,
  edit,
  ip,
  normalizeDomainName,
  parse,
  sanitizeDohResponseWire,
  svcb,
  type DnsRecord,
  type ExtractedIp,
} from '@superdoh/dns';
import { getOrLoadCached } from './cache.js';
import { matchCompiledBytes } from './cidr.js';
import { CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS } from './data/cidrs.js';
import { GOOGLE_PROXY_RULES } from './data/google-proxy.js';
import {
  buildExplicitEcsQuery,
  buildIpResponseWire,
  buildNoEcsQuery,
  prepareQuery,
} from './edns.js';
import type {
  AddressSet,
  CompiledCidrs,
  EndpointProfile,
  Env,
  ParsedBinaryDohRequest,
  ServiceGroup,
  WorkerConfig,
} from './types.js';
import { queryPrimaryFallback, querySingleUpstream } from './upstream.js';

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
    const bytes = Uint8Array.from(item.bytes);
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
): number | null {
  let minTtl = Number.POSITIVE_INFINITY;
  try {
    const parsed = parse(responseWire);
    for (let i = 0; i < parsed.answers.length; i++) {
      const rr = parsed.answers[i]!;
      if (rr.rtype !== expectedRtype) continue;
      let addrStr: string | undefined;
      if (expectedRtype === TYPES.A && 'A' in rr.rdata) {
        addrStr = rr.rdata.A.addr;
      } else if (expectedRtype === TYPES.AAAA && 'Aaaa' in rr.rdata) {
        addrStr = rr.rdata.Aaaa.addr;
      }
      if (!addrStr) continue;
      const bytes = ip.parseBytes(addrStr);
      if (!bytes) continue;
      if (matchCompiledBytes(bytes, blockedCidrs)) continue;
      if (groupCidrs !== null && !matchCompiledBytes(bytes, groupCidrs)) continue;
      if (rr.ttl < minTtl) {
        minTtl = rr.ttl;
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

async function resolvePreferredDomain(
  group: Exclude<ServiceGroup, 'none' | 'google'>,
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

  return fallbackFromStage1(group, effectiveV4Only, stage1Ips, config);
}

const META_SHARD_CDNINSTAGRAM_RE = /^(scontent|video|external|z-p4-scontent)-[^.]+\.cdninstagram\.com$/;
const META_SHARD_REGION_FBCDN_RE =
  /^(scontent|video|external|static|z-m-scontent|z-p\d+-scontent|z-m-static)-[^.]+\.(xx|xy|xz)\.fbcdn\.net$/;
const META_SHARD_WHATSAPP_RE = /^media-[^.]+\.cdn\.whatsapp\.net$/;

/**
 * Canonicalize empirically verified same-suffix, same-VIP Meta CDN shard hostnames
 * (`cdninstagram.com`, `(xx|xy|xz).fbcdn.net`, `media-*.cdn.whatsapp.net -> mmx-ds.cdn.whatsapp.net`)
 * for multi-region ECS lookups and caching while keeping DNS answer owner names untouched and
 * avoiding unsupported prefixes or cross-root-domain VIP mixing.
 */
function canonicalizeMetaLookupDomain(normalizedQname: string): string {
  const igMatch = META_SHARD_CDNINSTAGRAM_RE.exec(normalizedQname);
  if (igMatch) {
    return `${igMatch[1]}.cdninstagram.com`;
  }
  const fbcdnMatch = META_SHARD_REGION_FBCDN_RE.exec(normalizedQname);
  if (fbcdnMatch) {
    return `${fbcdnMatch[1]}.${fbcdnMatch[2]}.fbcdn.net`;
  }
  if (META_SHARD_WHATSAPP_RE.test(normalizedQname)) {
    return 'mmx-ds.cdn.whatsapp.net';
  }
  return normalizedQname;
}

/**
 * FNA (Facebook Network Appliance) edge caches run inside third-party ISP networks
 * outside `META_CIDRS`, so only `blockedCidrs` bogon/private filtering applies to them.
 */
function isMetaFnaDomain(normalizedQname: string): boolean {
  return normalizedQname === 'fna.fbcdn.net' || normalizedQname.endsWith('.fna.fbcdn.net');
}

async function resolveMetaMultiRegion(
  qname: string,
  v4Only: boolean,
  stage1Ips: readonly ExtractedIp[] | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<AddressSet | null> {
  const normalizedQname = normalizeDomainName(qname);
  const lookupDomain = canonicalizeMetaLookupDomain(normalizedQname);
  const groupCidrs = isMetaFnaDomain(normalizedQname) ? null : META_CIDRS;
  const ecsSig = config.metaEcsGroups
    .map((g) => `${g.subnet}:${g.v4 !== false ? '4' : ''}${g.v6 !== false ? '6' : ''}`)
    .join(',');
  const cacheKey = `meta4:${lookupDomain}:v4=${v4Only ? 1 : 0}:ecs=${ecsSig}`;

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
      for (const ecsGroup of config.metaEcsGroups) {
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

      for (let start = 0; start < tasks.length; start += META_MAX_CONCURRENT) {
        const batch = tasks.slice(start, start + META_MAX_CONCURRENT);
        const results = await Promise.all(
          batch.map((task) => {
            const queryWire = buildExplicitEcsQuery(lookupDomain, task.rtype, task.subnet, 24);
            return querySingleUpstream(queryWire, config.upstreams.primary, {
              timeoutMs: config.preferredTimeoutMs,
              blockedCidrs: config.blockedCidrs,
              connectFn: env?.__DNS_CONNECT__,
            });
          }),
        );

        for (let i = 0; i < batch.length; i++) {
          const task = batch[i]!;
          const res = results[i]!;
          if (!res.ok || res.classification !== 'positive') continue;
          const isV4 = task.rtype === TYPES.A;
          filterValidIpBytes(
            res.ips,
            isV4 ? 4 : 16,
            groupCidrs,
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

  return fallbackFromStage1('meta', v4Only, stage1Ips, config, normalizedQname);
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
  profile: EndpointProfile = 'main',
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
    if (profile === 'ytb') {
      await collectGoogleTargets(
        rule.v6Ips,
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
    } else {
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
  profile: EndpointProfile = 'main',
): Promise<AddressSet | null> {
  if (group === 'google') {
    return resolveGoogleProxy(qname, v4Only, clientIP, clientEcsOptOut, config, env, execCtx, profile);
  }

  if (group === 'meta') {
    const preferredMeta =
      preferredDomainOverride && preferredDomainOverride.trim().length > 0
        ? preferredDomainOverride
        : config.preferredDomains.meta;
    if (preferredMeta && preferredMeta.trim().length > 0) {
      return resolvePreferredDomain(
        'meta',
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
    return resolveMetaMultiRegion(qname, v4Only, stage1Ips, config, env, execCtx);
  }

  const preferredDomain =
    preferredDomainOverride && preferredDomainOverride.trim().length > 0
      ? preferredDomainOverride
      : config.preferredDomains[group];
  return resolvePreferredDomain(
    group,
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

function isServiceModeHttps(record: DnsRecord): record is DnsRecord & {
  rdata: { Https: { priority: number; target: string; params: Array<{ key: number; data: number[] | Uint8Array }> } };
} {
  return record.rtype === TYPES.HTTPS && 'Https' in record.rdata && record.rdata.Https.priority > 0;
}

function pruneMandatoryHints(record: DnsRecord, keepV4Hint: boolean, keepV6Hint: boolean): void {
  const mandatory = svcb.getParam(record, SVC_PARAMS.MANDATORY);
  if (!Array.isArray(mandatory)) return;

  const filtered = mandatory.filter((key) => {
    if (key === SVC_PARAMS.IPV4HINT && !keepV4Hint) return false;
    if (key === SVC_PARAMS.IPV6HINT && !keepV6Hint) return false;
    return true;
  });

  if (filtered.length === mandatory.length) return;
  if (filtered.length === 0) {
    svcb.removeParam(record, SVC_PARAMS.MANDATORY);
  } else {
    svcb.setParam(record, SVC_PARAMS.MANDATORY, filtered);
  }
}

/**
 * Synthesize a clean flattened ServiceMode `HTTPS(65)` record (`1 . alpn="h3,h2"`)
 * with optional `ipv4hint` and/or `ipv6hint` (omitting empty hint lists) and without ECH.
 * Returns a clean empty `NOERROR` `HTTPS` wire when both `v4Bytes` and `v6Bytes` are empty.
 */
export function buildH3DualStackHttpsWire(
  clientWire: Uint8Array,
  qname: string,
  v4Bytes: readonly Uint8Array[],
  v6Bytes: readonly Uint8Array[],
  ttl: number = 300,
): Uint8Array {
  const emptyWire = buildIpResponseWire(clientWire, TYPES.HTTPS, [], ttl, 0);
  if (v4Bytes.length === 0 && v6Bytes.length === 0) {
    return emptyWire;
  }
  const v4Strings = v4Bytes.map(formatIpv4);
  const v6Strings = v6Bytes.map(formatIpv6);
  try {
    const editor = edit(emptyWire);
    editor.https(qname, {
      priority: 1,
      target: '.',
      ttl,
      alpn: ['h3', 'h2'],
      ...(v4Strings.length > 0 ? { ipv4Hint: v4Strings } : {}),
      ...(v6Strings.length > 0 ? { ipv6Hint: v6Strings } : {}),
    });
    return editor.toResponseWire(clientWire) ?? emptyWire;
  } catch {
    return emptyWire;
  }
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
  return buildH3DualStackHttpsWire(clientWire, qname, [], v6Bytes, ttl);
}

/**
 * Synchronously apply an `AddressSet` across `A`, `AAAA`, and `HTTPS(65)` responses:
 * - `A`: flat `A` response with `addressSet.v4`.
 * - `AAAA`: flat `AAAA` response with `addressSet.v6` (empty `NOERROR` when `v6` is empty).
 * - `HTTPS(65)`: updates `ipv4hint`/`ipv6hint` on ServiceMode records, flattens CNAMEs to `qname`,
 *   prunes `mandatory` keys 4/6 when absent, or strips CNAME/AliasMode to clean empty `NOERROR`.
 *   When `h3HintMode` is `'ipv6'`, synthesizes `1 . alpn="h3,h2" ipv6hint=<v6>`.
 *   When `h3HintMode` is `'dual'`, synthesizes `1 . alpn="h3,h2" ipv4hint=<v4> ipv6hint=<v6>`.
 */
export function applyAddressSetToResponse(
  responseWire: Uint8Array | null,
  clientReq: ParsedBinaryDohRequest,
  addressSet: AddressSet,
  preserveEmptyV6 = false,
  h3HintMode: 'none' | 'ipv6' | 'dual' = 'none',
): Uint8Array {
  if (clientReq.qtype === TYPES.A) {
    return buildIpResponseWire(clientReq.query, TYPES.A, addressSet.v4, addressSet.ttl, 0);
  }

  if (clientReq.qtype === TYPES.AAAA) {
    return buildIpResponseWire(clientReq.query, TYPES.AAAA, addressSet.v6, addressSet.ttl, 0);
  }

  if (clientReq.qtype !== TYPES.HTTPS) {
    return responseWire ?? buildIpResponseWire(clientReq.wire, clientReq.qtype, [], addressSet.ttl, 0);
  }

  if (h3HintMode === 'dual') {
    return buildH3DualStackHttpsWire(
      clientReq.wire,
      clientReq.qname,
      addressSet.v4,
      addressSet.v6,
      addressSet.ttl,
    );
  }

  if (h3HintMode === 'ipv6') {
    return buildH3Ipv6HttpsWire(clientReq.wire, clientReq.qname, addressSet.v6, addressSet.ttl);
  }

  if (responseWire === null) {
    return buildIpResponseWire(clientReq.wire, TYPES.HTTPS, [], addressSet.ttl, 0);
  }

  try {
    const editor = edit(responseWire);
    if (edns.getRcode(editor.message) !== 0) {
      return responseWire;
    }

    editor.message.id = clientReq.query.id;
    const hasServiceMode = editor.message.answers.some((rr) => isServiceModeHttps(rr));

    if (!hasServiceMode) {
      editor.remove({ section: 'answers', rtype: TYPES.CNAME });
      editor.remove({
        section: 'answers',
        rtype: TYPES.HTTPS,
        predicate: (rr) => 'Https' in rr.rdata && rr.rdata.Https.priority === 0,
      });
      const cleanEmpty = editor.toResponseWire(clientReq.wire);
      return cleanEmpty ?? buildIpResponseWire(clientReq.wire, TYPES.HTTPS, [], addressSet.ttl, 0);
    }

    const v4Strings = addressSet.v4.map(formatIpv4);
    const v6Strings = addressSet.v6.map(formatIpv6);
    const hasV4 = v4Strings.length > 0;
    const hasV6 = v6Strings.length > 0;

    editor.remove({ section: 'answers', rtype: TYPES.CNAME });
    editor.remove({
      section: 'answers',
      rtype: TYPES.HTTPS,
      predicate: (rr) => 'Https' in rr.rdata && rr.rdata.Https.priority === 0,
    });
    editor.rename(clientReq.qname, { section: 'answers', rtype: TYPES.HTTPS });

    editor.mutate((msg) => {
      const invalidated = [];
      for (let i = 0; i < msg.answers.length; i++) {
        const rr = msg.answers[i]!;
        if (!isServiceModeHttps(rr)) continue;
        if (rr.rdata.Https.target !== '.') {
          rr.rdata.Https.target = '.';
        }
        if (hasV4) {
          svcb.setParam(rr, SVC_PARAMS.IPV4HINT, v4Strings);
        } else {
          svcb.removeParam(rr, SVC_PARAMS.IPV4HINT);
        }
        const hadV6Hint = svcb.getParam(rr, SVC_PARAMS.IPV6HINT) !== undefined;
        if (hasV6) {
          svcb.setParam(rr, SVC_PARAMS.IPV6HINT, v6Strings);
        } else if (!preserveEmptyV6) {
          svcb.removeParam(rr, SVC_PARAMS.IPV6HINT);
        }
        pruneMandatoryHints(rr, hasV4, hasV6 || (preserveEmptyV6 && hadV6Hint));
        invalidated.push({ name: rr.name, rtype: rr.rtype, class: rr.class });
      }
      return invalidated;
    });

    const encoded = editor.toResponseWire(clientReq.wire);
    return encoded ?? responseWire;
  } catch {
    return responseWire;
  }
}
