/**
 * Declarative ServiceProfile matcher, cached domain IP probe, and two-stage DNS resolver.
 */

import {
  TYPES,
  ip,
  query,
  type ExtractedIp,
} from '@superdoh/dns';
import { inspectHttps } from '@superdoh/dns/ech';
import { matchCompiledBytes } from './cidr.js';
import { getEchConfig, injectHttpsEch, syncColdEchForAddress } from './ech.js';
import { buildIpResponseWire, buildServfailWire, prepareQuery } from './edns.js';
import { queryDualPath, type DualPathResult } from './upstream.js';
import type {
  AddressPolicy,
  DnsFlowResult,
  EchPolicy,
  Env,
  ParsedClientDohRequest,
  ServiceProfile,
  WorkerConfig,
} from './types.js';

const PROBE_MAX_ENTRIES = 256;
const PROBE_POS_TTL_MS = 3_600_000;
const PROBE_NEG_TTL_MS = 15_000;

interface ProbeCacheEntry {
  readonly ts: number;
  readonly ttlMs: number;
  readonly ips: readonly ExtractedIp[];
}

const probeCache = new Map<string, ProbeCacheEntry>();
const probeInFlight = new Map<string, Promise<readonly ExtractedIp[]>>();
const preferredInFlight = new Map<string, Promise<DualPathResult>>();
let probeGeneration = 0;

function randomQueryId(): number {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  return arr[0]!;
}

/** Normalize a domain name to lowercase with trailing dots stripped. */
export function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

/**
 * Match a hostname against a domain pattern:
 * - Wildcard pattern (`*`): matches any non-empty hostname.
 * - Leading-dot pattern (`.example.com`): suffix match (`host.endsWith(pattern)`).
 * - Plain pattern (`example.com`): exact or subdomain match (`host === pattern || host.endsWith('.' + pattern)`).
 */
export function matchesDomainPattern(host: string, pattern: string): boolean {
  const h = normalizeDomain(host);
  const p = normalizeDomain(pattern);
  if (h.length === 0 || p.length === 0) return false;
  if (p === '*') return h.length > 0;
  if (p.startsWith('.')) {
    return h.endsWith(p);
  }
  return h === p || h.endsWith(`.${p}`);
}

/** Filter profiles active for the given client ISO country code. */
export function getActiveProfiles(
  profiles: readonly ServiceProfile[],
  clientCountry: string,
): readonly ServiceProfile[] {
  return profiles.filter(
    (p) => p.regions.includes('*') || (clientCountry !== '' && p.regions.includes(clientCountry)),
  );
}

/** Return the first profile whose `match.domains` matches `qname`, or `null`. */
export function matchDomainProfiles<T extends ServiceProfile>(
  qname: string,
  profiles: readonly T[],
): T | null {
  for (let i = 0; i < profiles.length; i++) {
    const profile = profiles[i]!;
    const domains = profile.match.domains;
    if (!domains || domains.length === 0) continue;
    for (let j = 0; j < domains.length; j++) {
      if (matchesDomainPattern(qname, domains[j]!)) {
        return profile;
      }
    }
  }
  return null;
}

/** Return the first profile whose `match.cidrs` matches any IP in `ips`, or `null`. */
export function matchIpProfiles<T extends ServiceProfile>(
  ips: readonly ExtractedIp[],
  profiles: readonly T[],
): T | null {
  if (ips.length === 0) return null;
  for (let i = 0; i < profiles.length; i++) {
    const profile = profiles[i]!;
    const cidrs = profile.match.cidrs;
    if (!cidrs) continue;
    for (let j = 0; j < ips.length; j++) {
      if (matchCompiledBytes(ips[j]!.bytes, cidrs)) {
        return profile;
      }
    }
  }
  return null;
}

function setProbeCacheEntry(key: string, entry: ProbeCacheEntry): void {
  if (probeCache.has(key)) {
    probeCache.delete(key);
  } else if (probeCache.size >= PROBE_MAX_ENTRIES) {
    const oldest = probeCache.keys().next();
    if (!oldest.done) {
      probeCache.delete(oldest.value);
    }
  }
  probeCache.set(key, entry);
}

function getFreshProbeCacheEntry(key: string): ProbeCacheEntry | null {
  const cached = probeCache.get(key);
  if (!cached) return null;
  if (Date.now() - cached.ts < cached.ttlMs) {
    probeCache.delete(key);
    probeCache.set(key, cached);
    return cached;
  }
  probeCache.delete(key);
  return null;
}

function getSharedCache(): Cache | null {
  try {
    const storage = (globalThis as unknown as { caches?: { default?: Cache } }).caches;
    return storage?.default ?? null;
  } catch {
    return null;
  }
}

function probeSharedCacheUrl(key: string, gen: number): string {
  return `https://ip-cache.superdoh.internal/v1-g${gen}/${encodeURIComponent(key)}`;
}

async function readSharedProbeCache(
  key: string,
  gen: number,
): Promise<readonly ExtractedIp[] | null> {
  const cfCache = getSharedCache();
  if (!cfCache) return null;
  try {
    const matched = await cfCache.match(probeSharedCacheUrl(key, gen));
    if (!matched) return null;
    const payload = (await matched.json()) as {
      ts?: unknown;
      ttlMs?: unknown;
      ips?: unknown;
    };
    if (
      !payload ||
      typeof payload !== 'object' ||
      typeof payload.ts !== 'number' ||
      !Number.isFinite(payload.ts) ||
      typeof payload.ttlMs !== 'number' ||
      !Number.isFinite(payload.ttlMs) ||
      payload.ttlMs <= 0 ||
      !Array.isArray(payload.ips) ||
      payload.ips.length === 0
    ) {
      return null;
    }
    if (Date.now() - payload.ts >= payload.ttlMs) {
      return null;
    }

    const ips: ExtractedIp[] = [];
    for (let i = 0; i < payload.ips.length; i++) {
      const raw = payload.ips[i] as {
        name?: unknown;
        rtype?: unknown;
        address?: unknown;
        bytes?: unknown;
      };
      if (
        !raw ||
        typeof raw !== 'object' ||
        typeof raw.rtype !== 'number' ||
        !Array.isArray(raw.bytes)
      ) {
        return null;
      }
      const expectedLen = raw.rtype === TYPES.A ? 4 : raw.rtype === TYPES.AAAA ? 16 : 0;
      if (expectedLen === 0 || raw.bytes.length !== expectedLen) {
        return null;
      }
      const bytes: number[] = new Array<number>(expectedLen);
      for (let b = 0; b < expectedLen; b++) {
        const val = raw.bytes[b];
        if (typeof val !== 'number' || !Number.isInteger(val) || val < 0 || val > 255) {
          return null;
        }
        bytes[b] = val;
      }
      ips.push({
        name: typeof raw.name === 'string' ? raw.name : key,
        rtype: raw.rtype,
        address: typeof raw.address === 'string' ? raw.address : '',
        bytes,
      });
    }

    if (gen === probeGeneration) {
      const existing = probeCache.get(key);
      if (!existing || existing.ts < payload.ts) {
        setProbeCacheEntry(key, {
          ts: payload.ts,
          ttlMs: payload.ttlMs,
          ips,
        });
      }
    }
    return ips;
  } catch {
    return null;
  }
}

function writeSharedProbeCache(
  key: string,
  gen: number,
  entry: ProbeCacheEntry,
  execCtx?: ExecutionContext,
): void {
  if (entry.ips.length === 0) return;
  const cfCache = getSharedCache();
  if (!cfCache) return;
  try {
    const res = new Response(
      JSON.stringify({
        ts: entry.ts,
        ttlMs: entry.ttlMs,
        ips: entry.ips.map((item) => ({
          rtype: item.rtype,
          bytes: Array.from(item.bytes),
        })),
      }),
      {
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'public, max-age=3600',
        },
      },
    );
    const p = cfCache.put(probeSharedCacheUrl(key, gen), res).catch(() => {});
    if (execCtx !== undefined) {
      execCtx.waitUntil(p);
    }
  } catch {
    // Ignore Cache API errors.
  }
}

/**
 * Look up known domain IPs from L1 isolate cache, concurrent in-flight `A` query,
 * or L2 `caches.default` PoP-shared cache without initiating a new upstream query.
 */
export async function lookupCachedOrInFlightDomainIps(
  domain: string,
): Promise<readonly ExtractedIp[] | null> {
  const key = normalizeDomain(domain);
  if (key.length === 0) return null;

  const cached = getFreshProbeCacheEntry(key);
  if (cached) {
    return cached.ips;
  }

  const existing = probeInFlight.get(key);
  if (existing) {
    return await existing;
  }

  await Promise.resolve();
  const existingAfterYield = probeInFlight.get(key);
  if (existingAfterYield) {
    return await existingAfterYield;
  }

  if (getSharedCache() !== null) {
    const sharedIps = await readSharedProbeCache(key, probeGeneration);
    if (sharedIps) {
      return sharedIps;
    }
    const existingAfterL2 = probeInFlight.get(key);
    if (existingAfterL2) {
      return await existingAfterL2;
    }
  }

  return null;
}

/**
 * Lightweight cached A-record probe with 256-entry L1 LRU, L2 `caches.default` PoP sharing,
 * and single-flight deduplication.
 */
export async function probeDomainIps(
  domain: string,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
  requireIpv4 = false,
): Promise<readonly ExtractedIp[]> {
  const key = normalizeDomain(domain);
  if (key.length === 0) return [];

  const cached = getFreshProbeCacheEntry(key);
  if (
    cached &&
    (!requireIpv4 || cached.ips.length === 0 || cached.ips.some((item) => item.rtype === TYPES.A))
  ) {
    return cached.ips;
  }

  const existing = probeInFlight.get(key);
  if (existing) {
    return existing;
  }

  if (getSharedCache() !== null) {
    const sharedIps = await readSharedProbeCache(key, probeGeneration);
    if (sharedIps && (!requireIpv4 || sharedIps.some((item) => item.rtype === TYPES.A))) {
      return sharedIps;
    }
    const existingAfterL2 = probeInFlight.get(key);
    if (existingAfterL2) {
      return existingAfterL2;
    }
  }

  const gen = probeGeneration;
  const promise = (async (): Promise<readonly ExtractedIp[]> => {
    try {
      const wire = query(key, TYPES.A, { id: randomQueryId(), edns: true });
      const res = await queryDualPath(wire, config.upstreams, {
        timeoutMs: config.hardTimeoutMs,
        ecsProtectMs: config.ecsProtectMs,
        blockedCidrs: config.blockedCidrs,
        connectFn: env?.__DNS_CONNECT__,
      });

      const ips =
        res.ok && res.classification === 'positive' && res.ips.length > 0 ? res.ips : [];
      if (gen === probeGeneration) {
        const entry: ProbeCacheEntry = {
          ts: Date.now(),
          ttlMs: ips.length > 0 ? PROBE_POS_TTL_MS : PROBE_NEG_TTL_MS,
          ips,
        };
        setProbeCacheEntry(key, entry);
        if (ips.length > 0) {
          writeSharedProbeCache(key, gen, entry, execCtx);
        }
      }
      return ips;
    } catch {
      if (gen === probeGeneration) {
        setProbeCacheEntry(key, {
          ts: Date.now(),
          ttlMs: PROBE_NEG_TTL_MS,
          ips: [],
        });
      }
      return [];
    }
  })().finally(() => {
    if (probeInFlight.get(key) === promise) {
      probeInFlight.delete(key);
    }
  });

  probeInFlight.set(key, promise);
  return promise;
}

function ipBytesKey(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function deduplicateBytes(list: readonly Uint8Array[]): Uint8Array[] {
  const seen = new Set<string>();
  const out: Uint8Array[] = [];
  for (let i = 0; i < list.length; i++) {
    const b = list[i]!;
    const key = ipBytesKey(b);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(b);
    }
  }
  return out;
}

function parseIpToBytes(ipStr: string, expectedFamily: 4 | 6): Uint8Array | null {
  const bytes = ip.parseBytes(ipStr);
  const expectedLen = expectedFamily === 4 ? 4 : 16;
  return bytes !== null && bytes.byteLength === expectedLen ? bytes : null;
}

function ecsSubnetKey(
  clientIP: string | null | undefined,
  ecsPrefix4: number,
  ecsPrefix6: number,
): string {
  if (!clientIP || !ip.isPublic(clientIP)) {
    return 'noecs';
  }
  const bytes = ip.parseBytes(clientIP);
  if (!bytes || (bytes.byteLength !== 4 && bytes.byteLength !== 16)) {
    return 'noecs';
  }
  const maxBits = bytes.byteLength === 4 ? 32 : 128;
  const rawPrefix = bytes.byteLength === 4 ? ecsPrefix4 : ecsPrefix6;
  const prefix = Math.min(Math.max(Math.trunc(rawPrefix), 0), maxBits);
  const fullBytes = prefix >>> 3;
  const remBits = prefix & 7;
  let out = `${bytes.byteLength === 4 ? 'v4' : 'v6'}/${prefix}:`;
  for (let i = 0; i < fullBytes; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    out += (bytes[fullBytes]! & mask).toString(16).padStart(2, '0');
  }
  return out;
}

function lookupStaticIpTargets(
  qname: string,
  address: Extract<AddressPolicy, { kind: 'static' }>,
): readonly string[] {
  if (address.exactRules && Object.prototype.hasOwnProperty.call(address.exactRules, qname)) {
    return address.exactRules[qname] ?? [];
  }
  for (let i = 0; i < address.rules.length; i++) {
    const rule = address.rules[i]!;
    for (let j = 0; j < rule.domains.length; j++) {
      if (matchesDomainPattern(qname, rule.domains[j]!)) {
        return rule.ips;
      }
    }
  }
  return [];
}

function matchBytesAgainstEchProfiles<T extends ServiceProfile>(
  bytes: readonly number[] | Uint8Array,
  echProfiles: readonly T[],
): T | null {
  for (let i = 0; i < echProfiles.length; i++) {
    const profile = echProfiles[i]!;
    if (profile.match.cidrs && matchCompiledBytes(bytes, profile.match.cidrs)) {
      return profile;
    }
  }
  return null;
}

/**
 * Classify an HTTPS(65) response against active ECH profiles (domain rule -> ipv4hint/ipv6hint -> A probe)
 * and inject or synthesize ECH config when matched.
 */
export async function applyHttpsEchPolicy(
  flow: DnsFlowResult,
  clientReq: ParsedClientDohRequest,
  activeProfiles: readonly ServiceProfile[],
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<DnsFlowResult> {
  const echProfiles = activeProfiles.filter(
    (p): p is ServiceProfile & { readonly ech: EchPolicy } => p.ech !== undefined,
  );
  if (echProfiles.length === 0) {
    return flow;
  }

  // Step 1: Domain rule match (zero extra queries).
  let matchedProfile = matchDomainProfiles(clientReq.qname, echProfiles);

  if (!matchedProfile) {
    // Step 2: Single-pass WASM inspection of ipv4hint / ipv6hint SvcParams (zero JSON AST, zero extra queries).
    let summary;
    try {
      summary = inspectHttps(flow.wire);
    } catch {
      return flow;
    }

    if (summary.rcode !== 0) {
      return flow;
    }

    const hasAddressHints = summary.ipv4Hints.length > 0 || summary.ipv6Hints.length > 0;
    for (let i = 0; i < summary.ipv4Hints.length && !matchedProfile; i++) {
      matchedProfile = matchBytesAgainstEchProfiles(summary.ipv4Hints[i]!, echProfiles);
    }
    for (let i = 0; i < summary.ipv6Hints.length && !matchedProfile; i++) {
      matchedProfile = matchBytesAgainstEchProfiles(summary.ipv6Hints[i]!, echProfiles);
    }

    if (!matchedProfile && hasAddressHints) {
      return flow;
    }

    // Step 3: Lightweight cached A-record probe fallback when no hints were present.
    if (!matchedProfile) {
      const probedIps = await probeDomainIps(clientReq.qname, config, env, execCtx);
      matchedProfile = matchIpProfiles(probedIps, echProfiles);
    }
  }

  if (!matchedProfile) {
    return flow;
  }

  const echConfig = await getEchConfig(matchedProfile.ech, config, env, execCtx);
  if (!echConfig) {
    return flow;
  }

  const forceStripHints =
    matchedProfile.ech.stripHints !== false &&
    (matchedProfile.address !== undefined || matchedProfile.blockIpv6 === true);
  const forceStripCname =
    matchedProfile.ech.stripCname === undefined && matchedProfile.address !== undefined;
  const injected = injectHttpsEch(
    flow.wire,
    clientReq.query,
    clientReq.wire,
    matchedProfile.ech,
    echConfig,
    forceStripHints,
    forceStripCname,
  );
  if (!injected.changed) {
    return flow;
  }

  return {
    ...flow,
    wire: injected.wire,
    answerCount: injected.status === 'built' ? 1 : flow.answerCount,
  };
}

/**
 * Two-stage declarative ServiceProfile resolver.
 */
export async function resolveWithProfiles(
  clientReq: ParsedClientDohRequest,
  clientIP: string | null | undefined,
  clientCountry: string,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<DnsFlowResult> {
  const activeProfiles = getActiveProfiles(config.profiles, clientCountry);

  // Pre-Stage-1: fast AAAA block for domain-matched profiles with blockIpv6.
  if (clientReq.qtype === TYPES.AAAA && activeProfiles.length > 0) {
    const domainProfile = matchDomainProfiles(clientReq.qname, activeProfiles);
    if (domainProfile?.blockIpv6) {
      return {
        wire: buildIpResponseWire(clientReq.wire, TYPES.AAAA, [], 60, 0),
        rcode: 0,
        answerCount: 0,
        syntheticTtl: 60,
      };
    }
  }

  // Pre-Stage-1: fast HTTPS(65) synthesis for domain-matched or cached/concurrent IP-matched profiles
  // that strip CNAMEs (0 Stage-1 HTTPS upstream queries; keeps HTTPS synchronized with A/AAAA).
  if (clientReq.qtype === TYPES.HTTPS && activeProfiles.length > 0) {
    let matched = matchDomainProfiles(clientReq.qname, activeProfiles);
    if (matched === null) {
      const knownIps = await lookupCachedOrInFlightDomainIps(clientReq.qname);
      if (knownIps && knownIps.length > 0) {
        matched = matchIpProfiles(knownIps, activeProfiles);
      }
    }
    if (matched?.ech) {
      const willStripCname =
        matched.ech.stripCname === true ||
        (matched.ech.stripCname === undefined && matched.address !== undefined);
      if (willStripCname) {
        const echConfig = await getEchConfig(matched.ech, config, env, execCtx);
        if (echConfig) {
          const emptyWire = buildIpResponseWire(clientReq.wire, TYPES.HTTPS, [], 300, 0);
          const injected = injectHttpsEch(
            emptyWire,
            clientReq.query,
            clientReq.wire,
            matched.ech,
            echConfig,
            true,
            true,
          );
          if (injected.changed) {
            return {
              wire: injected.wire,
              rcode: 0,
              answerCount: 1,
            };
          }
        }
      }
    }
  }

  // Pre-Stage-1: fast pure-IP static replace for domain-matched profiles (0 upstream calls).
  if ((clientReq.qtype === TYPES.A || clientReq.qtype === TYPES.AAAA) && activeProfiles.length > 0) {
    const domainProfile = matchDomainProfiles(clientReq.qname, activeProfiles);
    if (domainProfile?.address?.kind === 'static' && domainProfile.address.mode === 'replace') {
      const qname = normalizeDomain(clientReq.qname);
      const expectedFamily: 4 | 6 = clientReq.qtype === TYPES.A ? 4 : 6;
      const matchedIpStrings = lookupStaticIpTargets(qname, domainProfile.address);
      if (matchedIpStrings.length > 0) {
        const directBytes: Uint8Array[] = [];
        let allDirect = true;
        for (let i = 0; i < matchedIpStrings.length; i++) {
          const parsedBytes = parseIpToBytes(matchedIpStrings[i]!, expectedFamily);
          if (parsedBytes === null) {
            allDirect = false;
            break;
          }
          directBytes.push(parsedBytes);
        }
        if (allDirect && directBytes.length > 0) {
          if (clientReq.qtype === TYPES.A && domainProfile.ech) {
            // Yield microtask so a concurrent HTTPS(65) query registers its cold ECH fetch first,
            // then synchronize cold ECH to stay inside Chromium's 50ms HttpsSvcbExtraTime window.
            await Promise.resolve();
            await syncColdEchForAddress(domainProfile.ech, config, env, execCtx);
          }
          const deduped = deduplicateBytes(directBytes);
          return {
            wire: buildIpResponseWire(
              clientReq.wire,
              clientReq.qtype,
              deduped,
              domainProfile.address.ttl ?? 300,
              0,
            ),
            rcode: 0,
            answerCount: deduped.length,
          };
        }
      }
    }
  }

  // Stage 1: EDNS0 + public ECS preparation and dual-path upstream query.
  const effectiveClientIp = clientReq.clientEcsOptOut === true ? null : clientIP;
  const preparedWire = prepareQuery(
    clientReq.query,
    clientReq.wire,
    effectiveClientIp,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );

  const stage1QnameKey = normalizeDomain(clientReq.qname);
  const stage1Gen = probeGeneration;
  let resolveStage1Probe: ((ips: readonly ExtractedIp[]) => void) | undefined;
  let registeredStage1Probe: Promise<readonly ExtractedIp[]> | undefined;
  if (
    clientReq.qtype === TYPES.A &&
    stage1QnameKey.length > 0 &&
    !probeInFlight.has(stage1QnameKey)
  ) {
    registeredStage1Probe = new Promise<readonly ExtractedIp[]>((resolve) => {
      resolveStage1Probe = resolve;
    });
    probeInFlight.set(stage1QnameKey, registeredStage1Probe);
  }

  let stage1Res: DualPathResult;
  try {
    stage1Res = await queryDualPath(preparedWire, config.upstreams, {
      timeoutMs: config.hardTimeoutMs,
      ecsProtectMs: config.ecsProtectMs,
      blockedCidrs: config.blockedCidrs,
      connectFn: env?.__DNS_CONNECT__,
    });

    if (
      stage1QnameKey.length > 0 &&
      stage1Res.ok &&
      stage1Res.classification === 'positive' &&
      stage1Res.ips.length > 0 &&
      stage1Gen === probeGeneration
    ) {
      if (clientReq.qtype === TYPES.A) {
        const entry: ProbeCacheEntry = {
          ts: Date.now(),
          ttlMs: PROBE_POS_TTL_MS,
          ips: stage1Res.ips,
        };
        setProbeCacheEntry(stage1QnameKey, entry);
        writeSharedProbeCache(stage1QnameKey, stage1Gen, entry, execCtx);
      } else if (clientReq.qtype === TYPES.AAAA) {
        const existingEntry = getFreshProbeCacheEntry(stage1QnameKey);
        if (!existingEntry || existingEntry.ips.length === 0) {
          const entry: ProbeCacheEntry = {
            ts: Date.now(),
            ttlMs: PROBE_POS_TTL_MS,
            ips: stage1Res.ips,
          };
          setProbeCacheEntry(stage1QnameKey, entry);
          writeSharedProbeCache(stage1QnameKey, stage1Gen, entry, execCtx);
        }
      }
    }

    if (resolveStage1Probe !== undefined) {
      const resolvedIps =
        stage1Res.ok && stage1Res.classification === 'positive' && stage1Res.ips.length > 0
          ? stage1Res.ips
          : [];
      resolveStage1Probe(resolvedIps);
      resolveStage1Probe = undefined;
    }
  } finally {
    if (resolveStage1Probe !== undefined) {
      resolveStage1Probe([]);
    }
    if (
      registeredStage1Probe !== undefined &&
      probeInFlight.get(stage1QnameKey) === registeredStage1Probe
    ) {
      probeInFlight.delete(stage1QnameKey);
    }
  }

  if (!stage1Res.ok) {
    const sfWire = buildServfailWire(
      clientReq.query,
      clientReq.wire,
      stage1Res.filtered ? 17 : 22,
      stage1Res.filtered ? 'Filtered' : 'No reachable upstream',
      clientReq.clientHadOpt,
    );
    return {
      wire: sfWire,
      upstreamTime: stage1Res.time,
      rcode: 2,
      answerCount: 0,
    };
  }

  const stage1: DnsFlowResult = {
    wire: stage1Res.wire,
    upstreamTime: stage1Res.time,
    rcode: stage1Res.rcode,
    answerCount: stage1Res.answerCount,
    ips: stage1Res.ips,
  };

  // Non-A/AAAA queries (including HTTPS(65) ECH policy).
  if (clientReq.qtype !== TYPES.A && clientReq.qtype !== TYPES.AAAA) {
    if (clientReq.qtype === TYPES.HTTPS && stage1.rcode === 0) {
      return applyHttpsEchPolicy(stage1, clientReq, activeProfiles, config, env, execCtx);
    }
    return stage1;
  }

  // Stage 2: A / AAAA declarative profile routing.
  if (stage1.rcode !== 0 || activeProfiles.length === 0) {
    return stage1;
  }

  const profile =
    matchDomainProfiles(clientReq.qname, activeProfiles) ??
    matchIpProfiles(stage1Res.ips, activeProfiles);

  if (!profile) {
    return stage1;
  }

  if (clientReq.qtype === TYPES.AAAA && profile.blockIpv6) {
    return {
      wire: buildIpResponseWire(clientReq.wire, TYPES.AAAA, [], 60, 0),
      upstreamTime: stage1.upstreamTime,
      rcode: 0,
      answerCount: 0,
      syntheticTtl: 60,
    };
  }

  const syncStage2Ech = async (): Promise<void> => {
    if (clientReq.qtype === TYPES.A && profile.ech !== undefined) {
      await Promise.resolve();
      await syncColdEchForAddress(profile.ech, config, env, execCtx);
    }
  };

  const address = profile.address;
  if (!address) {
    await syncStage2Ech();
    return stage1;
  }

  if (address.kind === 'preferred') {
    const verifyCidrs = address.verifyCidrs;
    const optOut = clientReq.clientEcsOptOut === true;
    const ecsKey = optOut ? 'optout' : ecsSubnetKey(clientIP, config.ecsPrefix4, config.ecsPrefix6);
    const prefKey = `${config.upstreams[0]?.url ?? ''}:${normalizeDomain(address.domain)}:${clientReq.qtype}:${ecsKey}`;
    let prefTask = preferredInFlight.get(prefKey);
    if (!prefTask) {
      const rawPrefWire = optOut
        ? query(address.domain, clientReq.qtype, {
            id: randomQueryId(),
            edns: true,
            ecs: { address: '0.0.0.0', sourcePrefix: 0 },
          })
        : query(address.domain, clientReq.qtype, {
            id: randomQueryId(),
            edns: true,
          });
      const prefQueryWire = prepareQuery(
        null,
        rawPrefWire,
        optOut ? null : clientIP,
        config.ecsPrefix4,
        config.ecsPrefix6,
      );

      const promise = queryDualPath(prefQueryWire, config.upstreams, {
        timeoutMs: address.timeoutMs ?? config.preferredTimeoutMs,
        ecsProtectMs: config.ecsProtectMs,
        blockedCidrs: config.blockedCidrs,
        foreignOnly: true,
        connectFn: env?.__DNS_CONNECT__,
        accept: (evalRes) =>
          evalRes.ips.some(
            (entry) =>
              entry.rtype === clientReq.qtype &&
              (!verifyCidrs || matchCompiledBytes(entry.bytes, verifyCidrs)),
          ),
      }).finally(() => {
        if (preferredInFlight.get(prefKey) === promise) {
          preferredInFlight.delete(prefKey);
        }
      });
      preferredInFlight.set(prefKey, promise);
      prefTask = promise;
    }

    const prefRes = await prefTask;
    await syncStage2Ech();

    if (prefRes.ok && prefRes.classification === 'positive') {
      const validBytes: Uint8Array[] = [];
      for (let i = 0; i < prefRes.ips.length; i++) {
        const ip = prefRes.ips[i]!;
        if (ip.rtype !== clientReq.qtype) continue;
        if (verifyCidrs && !matchCompiledBytes(ip.bytes, verifyCidrs)) continue;
        validBytes.push(Uint8Array.from(ip.bytes));
      }
      const deduped = deduplicateBytes(validBytes);
      if (deduped.length > 0) {
        return {
          wire: buildIpResponseWire(
            clientReq.wire,
            clientReq.qtype,
            deduped,
            address.ttl ?? 60,
            0,
          ),
          upstreamTime: stage1.upstreamTime,
          rcode: 0,
          answerCount: deduped.length,
        };
      }
    }

    console.warn(
      `[profile] preferred address fallback for profile=${profile.id} domain=${address.domain}`,
    );
    return stage1;
  }

  // Static address policy (`prepend` | `replace` | `merge-cidr`).
  const qname = normalizeDomain(clientReq.qname);
  const expectedFamily: 4 | 6 = clientReq.qtype === TYPES.A ? 4 : 6;
  const matchedIpStrings = lookupStaticIpTargets(qname, address);

  const staticBytes: Uint8Array[] = [];
  for (let i = 0; i < matchedIpStrings.length; i++) {
    const target = matchedIpStrings[i]!;
    const parsedBytes = parseIpToBytes(target, expectedFamily);
    if (parsedBytes !== null) {
      staticBytes.push(parsedBytes);
    } else if (expectedFamily === 4 && target.includes('.') && !target.includes(':')) {
      const resolved = await probeDomainIps(target, config, env, execCtx, true);
      for (let r = 0; r < resolved.length; r++) {
        const ip = resolved[r]!;
        if (ip.rtype === TYPES.A && ip.bytes.length === 4) {
          staticBytes.push(Uint8Array.from(ip.bytes));
        }
      }
    }
  }

  const stage1Bytes: Uint8Array[] = [];
  for (let i = 0; i < stage1Res.ips.length; i++) {
    const ip = stage1Res.ips[i]!;
    if (ip.rtype === clientReq.qtype) {
      stage1Bytes.push(Uint8Array.from(ip.bytes));
    }
  }

  const ttl = address.ttl ?? 300;

  if (address.mode === 'prepend') {
    await syncStage2Ech();
    if (staticBytes.length === 0) {
      return stage1;
    }
    const combined = deduplicateBytes([...staticBytes, ...stage1Bytes]);
    return {
      wire: buildIpResponseWire(clientReq.wire, clientReq.qtype, combined, ttl, 0),
      upstreamTime: stage1.upstreamTime,
      rcode: 0,
      answerCount: combined.length,
    };
  }

  if (address.mode === 'replace') {
    await syncStage2Ech();
    if (staticBytes.length === 0) {
      return stage1;
    }
    const deduped = deduplicateBytes(staticBytes);
    return {
      wire: buildIpResponseWire(clientReq.wire, clientReq.qtype, deduped, ttl, 0),
      upstreamTime: stage1.upstreamTime,
      rcode: 0,
      answerCount: deduped.length,
    };
  }

  // `mode === 'merge-cidr'`
  const allowedCidrs = address.allowedCidrs;
  const filteredStage1 = allowedCidrs
    ? stage1Bytes.filter((b) => matchCompiledBytes(b, allowedCidrs))
    : stage1Bytes;
  let combined = deduplicateBytes([...staticBytes, ...filteredStage1]);
  if (address.maxIps !== undefined && address.maxIps > 0 && combined.length > address.maxIps) {
    combined = combined.slice(0, address.maxIps);
  }

  if (combined.length > 0) {
    await syncStage2Ech();
    return {
      wire: buildIpResponseWire(clientReq.wire, clientReq.qtype, combined, ttl, 0),
      upstreamTime: stage1.upstreamTime,
      rcode: 0,
      answerCount: combined.length,
    };
  }

  console.warn(`[profile] merge-cidr produced 0 IPs for profile=${profile.id} qname=${qname}`);
  return {
    wire: buildServfailWire(
      clientReq.query,
      clientReq.wire,
      22,
      'No reachable IP',
      clientReq.clientHadOpt,
    ),
    upstreamTime: stage1.upstreamTime,
    rcode: 2,
    answerCount: 0,
  };
}

/** Clear probe LRU cache and in-flight promises (test-only helper). */
export function __resetProbeCacheForTests(clearL1Only = false): void {
  if (!clearL1Only) {
    probeGeneration++;
  }
  probeCache.clear();
  probeInFlight.clear();
  preferredInFlight.clear();
}
