/**
 * Core DNS resolution pipeline:
 * protocol errors -> local reserved NXDOMAIN -> non-CN passthrough ->
 * CN 4-step pipeline (special domains / CIDR classification -> ECH enrichment ->
 * unified {v4, v6} IP optimization -> raw passthrough).
 */

import {
  TYPES,
  edit,
  ip,
  normalizeDomainName,
  reply,
  type DnsEditor,
  type ExtractedIp,
} from '@superdoh/dns';
import { inspectHttps, parseEchConfigList } from '@superdoh/dns/ech';
import { readCached, writeCached } from './cache.js';
import { matchCompiledBytes } from './cidr.js';
import { CF_CIDRS, CFT_CIDRS, CN_CIDRS, FASTLY_CIDRS, META_CIDRS, VRC_CIDRS } from './data/cidrs.js';
import {
  ECH_CF_PUBLIC_NAME,
  ECH_META_PUBLIC_NAME,
  ECH_VRC_PUBLIC_NAME,
  getEchConfig,
  syncColdEch,
} from './ech.js';
import {
  buildExplicitEcsQuery,
  buildIpResponseWire,
  buildNoEcsQuery,
  buildServfailWire,
  prepareQuery,
} from './edns.js';
import { isLocalReservedDomain } from './entrance.js';
import {
  applyAddressSetToResponse,
  buildH3Ipv6HttpsWire,
  extractValidRecordTtl,
  resolveAddressSet,
  type HttpsEchOverride,
} from './optimize.js';
import type {
  DnsFlowResult,
  Env,
  ParsedBinaryDohRequest,
  ServiceGroup,
  SpecialDomainRule,
  UpstreamChoice,
  WorkerConfig,
} from './types.js';
import { queryPrimaryFallback, type PrimaryFallbackResult } from './upstream.js';

const CLASSIFY_CACHE_NAMESPACE = 'classify';
const CLASSIFY_TTL_MS = 60_000;

type GoogleMode = 'ggc' | 'hybrid' | 'relay' | 'direct';
type ClassifiedKind =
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

function decodeClassifiedKind(kind: ClassifiedKind): {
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

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    out += (b >>> 4).toString(16) + (b & 0xf).toString(16);
  }
  return out;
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

function computeClassifyKey(
  qname: string,
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  config: WorkerConfig,
): string {
  let ecsKey: string;
  if (clientEcsOptOut) {
    ecsKey = 'optout';
  } else if (!clientIP || !ip.isPublic(clientIP)) {
    ecsKey = 'none';
  } else {
    const raw = ip.parseBytes(clientIP);
    if (!raw) {
      ecsKey = 'none';
    } else {
      const prefix = raw.byteLength === 4 ? config.ecsPrefix4 : config.ecsPrefix6;
      ecsKey = `${bytesToHex(maskIpBytes(raw, prefix))}/${prefix}`;
    }
  }
  return `${qname}|ecs=${ecsKey}`;
}

export interface MatchedSpecialDomain {
  readonly group: Exclude<ServiceGroup, 'none'>;
  readonly v4Only: boolean;
  readonly googleMode?: GoogleMode | undefined;
  readonly preferredDomain?: string | undefined;
  readonly alpn?: readonly string[] | undefined;
}

interface CompiledSpecialEntry {
  readonly order: number;
  readonly match: MatchedSpecialDomain;
}

interface CompiledSpecialMatcher {
  readonly exactMap: Map<string, CompiledSpecialEntry>;
  readonly suffixMap: Map<string, CompiledSpecialEntry>;
}

const compiledSpecialMatcherCache = new WeakMap<
  readonly SpecialDomainRule[],
  CompiledSpecialMatcher
>();

function compileSpecialMatcher(rules: readonly SpecialDomainRule[]): CompiledSpecialMatcher {
  const cached = compiledSpecialMatcherCache.get(rules);
  if (cached !== undefined) {
    return cached;
  }

  const exactMap = new Map<string, CompiledSpecialEntry>();
  const suffixMap = new Map<string, CompiledSpecialEntry>();
  let order = 0;

  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]!;
    const match: MatchedSpecialDomain = {
      group: rule.group,
      v4Only: rule.v4Only,
      googleMode: rule.googleMode,
      preferredDomain: rule.preferredDomain,
      alpn: rule.alpn,
    };

    for (let j = 0; j < rule.domains.length; j++) {
      const trimmed = rule.domains[j]!.trim();
      const isExact = trimmed.startsWith('=');
      const rawName = isExact ? trimmed.slice(1) : trimmed;
      const clean = normalizeDomainName(rawName).replace(/^\.+/, '');
      if (clean.length === 0 || clean === '.') {
        order++;
        continue;
      }

      const targetMap = isExact ? exactMap : suffixMap;
      if (!targetMap.has(clean)) {
        targetMap.set(clean, { order, match });
      }
      order++;
    }
  }

  const compiled: CompiledSpecialMatcher = { exactMap, suffixMap };
  compiledSpecialMatcherCache.set(rules, compiled);
  return compiled;
}

/**
 * O(1) label-walk lookup over precompiled exact and suffix maps, preserving
 * first-match `(ruleIdx, domainIdx)` priority semantics of `rules`.
 */
export function matchSpecialDomain(
  normalizedQname: string,
  rules: readonly SpecialDomainRule[],
): MatchedSpecialDomain | null {
  if (normalizedQname.length === 0 || normalizedQname === '.') {
    return null;
  }

  const { exactMap, suffixMap } = compileSpecialMatcher(rules);
  let best: CompiledSpecialEntry | undefined = exactMap.get(normalizedQname);

  let suffix = normalizedQname;
  for (;;) {
    const candidate = suffixMap.get(suffix);
    if (candidate !== undefined && (best === undefined || candidate.order < best.order)) {
      best = candidate;
    }
    const dotIdx = suffix.indexOf('.');
    if (dotIdx === -1) {
      break;
    }
    suffix = suffix.slice(dotIdx + 1);
  }

  return best !== undefined ? best.match : null;
}

function classifyIpBytes(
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

function hasCnIp(bytesList: readonly (readonly number[] | Uint8Array)[]): boolean {
  for (let i = 0; i < bytesList.length; i++) {
    if (matchCompiledBytes(bytesList[i]!, CN_CIDRS)) {
      return true;
    }
  }
  return false;
}

function classifyStage1(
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

function classifyHttpsEchPublicName(echConfigs: readonly string[]): 'cf' | 'meta' | 'vrc' | 'none' {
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

async function cacheDetectedKindIfAbsent(
  classifyKey: string,
  kind: ClassifiedKind,
  execCtx?: ExecutionContext,
): Promise<void> {
  const existing = await readCached<ClassifiedKind>({
    namespace: CLASSIFY_CACHE_NAMESPACE,
    key: classifyKey,
    staleTtlMs: CLASSIFY_TTL_MS,
  });
  if (existing === null) {
    writeCached({
      namespace: CLASSIFY_CACHE_NAMESPACE,
      key: classifyKey,
      value: kind,
      freshTtlMs: CLASSIFY_TTL_MS,
      staleTtlMs: CLASSIFY_TTL_MS,
      execCtx,
    });
  }
}

function hintsToExtractedIps(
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
        address: `${b[0]!}.${b[1]!}.${b[2]!}.${b[3]!}`,
        bytes: b,
        ttl: 300,
      });
    }
  }
  for (let i = 0; i < ipv6Hints.length; i++) {
    const b = ipv6Hints[i]!;
    if (b.byteLength === 16) {
      const groups = new Array<string>(8);
      for (let g = 0; g < 8; g++) {
        groups[g] = (((b[g * 2]! << 8) | b[g * 2 + 1]!) >>> 0).toString(16);
      }
      out.push({
        name: qname,
        rtype: TYPES.AAAA,
        address: groups.join(':'),
        bytes: b,
        ttl: 300,
      });
    }
  }
  return out;
}

function safeHttpsAnswerCount(wire: Uint8Array): number {
  try {
    return inspectHttps(wire).answerCount;
  } catch {
    return 0;
  }
}

function hasServiceModeHttpsRecord(wire: Uint8Array | null): boolean {
  if (wire === null) return false;
  try {
    return inspectHttps(wire).serviceModeCount > 0;
  } catch {
    return false;
  }
}

function buildUpstreamFailureResult(
  clientReq: ParsedBinaryDohRequest,
  filtered: boolean,
): DnsFlowResult {
  const edeCode = filtered ? 17 : 22;
  const edeText = filtered ? 'Filtered' : 'No reachable upstream';
  return {
    wire: buildServfailWire(
      clientReq.wire,
      edeCode,
      edeText,
      clientReq.clientHadOpt,
    ),
    rcode: 2,
    answerCount: 0,
    stage: 'error',
    group: 'none',
    upstream: 'none',
  };
}

async function runStage1Query(
  clientReq: ParsedBinaryDohRequest,
  clientIP: string | null | undefined,
  config: WorkerConfig,
  env?: Env,
): Promise<PrimaryFallbackResult> {
  const upstreamQueryWire = prepareQuery(
    clientReq.wire,
    clientReq.clientEcsOptOut ? null : clientIP,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  return queryPrimaryFallback(upstreamQueryWire, config.upstreams, {
    timeoutMs: config.upstreams.hardTimeoutMs,
    primaryGraceMs: config.upstreams.primaryGraceMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
  });
}

async function runFallbackAClassification(
  qname: string,
  classifyKey: string,
  googleMode: GoogleMode | null,
  clientReq: ParsedBinaryDohRequest,
  clientIP: string | null | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<{ kind: ClassifiedKind; ips: readonly ExtractedIp[] }> {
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
        writeCached({
          namespace: CLASSIFY_CACHE_NAMESPACE,
          key: classifyKey,
          value: 'none' satisfies ClassifiedKind,
          freshTtlMs: CLASSIFY_TTL_MS,
          staleTtlMs: CLASSIFY_TTL_MS,
          execCtx,
        });
      }
      return { kind: 'none', ips: [] };
    }

    resolvedKind = classifyStage1(
      aRes.ips.map((item) => item.bytes),
      googleMode,
    );
    writeCached({
      namespace: CLASSIFY_CACHE_NAMESPACE,
      key: classifyKey,
      value: resolvedKind,
      freshTtlMs: CLASSIFY_TTL_MS,
      staleTtlMs: CLASSIFY_TTL_MS,
      execCtx,
    });
    return { kind: resolvedKind, ips: aRes.ips };
  } finally {
    if (registered && classificationInFlight.get(classifyKey) === inFlightPromise) {
      classificationInFlight.delete(classifyKey);
    }
    resolveInFlight(resolvedKind);
  }
}

function alignPassthroughWire(
  responseWire: Uint8Array,
  clientReq: ParsedBinaryDohRequest,
  rcode: number,
): Uint8Array {
  let editor: DnsEditor | undefined;
  try {
    editor = edit(responseWire);
    editor.id(clientReq.id);
    const aligned = editor.toResponseWire(clientReq.wire);
    if (aligned !== null) {
      return aligned;
    }
  } catch {
    // Fall back to empty rcode wire below if alignment fails.
  } finally {
    editor?.dispose();
  }
  return buildIpResponseWire(clientReq.wire, clientReq.qtype, [], 300, rcode);
}

/**
 * Resolve YouTube GGC domains (`googlevideo.com`, `c.youtube.com`) over IPv6 + HTTP/3 (`h3`):
 * - `A`: empty `NOERROR` (0 upstream queries) to avoid GFW-blackholed GGC IPv4s.
 * - `AAAA` / `HTTPS`: upstream `AAAA` without ECS (`buildNoEcsQuery`) so CN ECS never steers
 *   to domestic non-YouTube GGC edges, flattening CNAMEs onto `qname` and synthesizing `h3,h2` `ipv6hint`.
 */
async function resolveYoutubeGgcFlow(
  clientReq: ParsedBinaryDohRequest,
  config: WorkerConfig,
  env?: Env,
): Promise<DnsFlowResult> {
  if (clientReq.qtype === TYPES.A) {
    return {
      wire: buildIpResponseWire(clientReq.wire, TYPES.A, [], 300, 0),
      rcode: 0,
      answerCount: 0,
      syntheticTtl: 300,
      stage: 'special',
      group: 'google',
      upstream: 'none',
    };
  }

  const aaaaQueryWire = buildNoEcsQuery(clientReq.qname, TYPES.AAAA);
  const res = await queryPrimaryFallback(aaaaQueryWire, config.upstreams, {
    timeoutMs: config.upstreams.hardTimeoutMs,
    primaryGraceMs: config.upstreams.primaryGraceMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
  });

  if (!res.ok) {
    return buildUpstreamFailureResult(clientReq, res.filtered);
  }

  if (res.rcode !== 0) {
    if (clientReq.qtype === TYPES.AAAA) {
      return {
        wire: alignPassthroughWire(res.wire, clientReq, res.rcode),
        rcode: res.rcode,
        answerCount: res.answerCount,
        stage: 'passthrough',
        group: 'google',
        upstream: res.upstream,
      };
    }
    return {
      wire: buildIpResponseWire(clientReq.wire, TYPES.HTTPS, [], 300, res.rcode),
      rcode: res.rcode,
      answerCount: 0,
      syntheticTtl: 300,
      stage: 'passthrough',
      group: 'google',
      upstream: res.upstream,
    };
  }

  const v6Bytes: Uint8Array[] = [];
  const seen6 = new Set<string>();
  for (let i = 0; i < res.ips.length; i++) {
    const item = res.ips[i]!;
    if (item.rtype !== TYPES.AAAA || item.bytes.length !== 16) continue;
    const bytes = item.bytes;
    if (matchCompiledBytes(bytes, config.blockedCidrs)) continue;
    const key = bytesToHex(bytes);
    if (!seen6.has(key)) {
      seen6.add(key);
      v6Bytes.push(bytes);
    }
  }

  const ttl =
    extractValidRecordTtl(res.wire, aaaaQueryWire, TYPES.AAAA, null, config.blockedCidrs, res.ips) ??
    300;

  if (clientReq.qtype === TYPES.AAAA) {
    const wire = buildIpResponseWire(clientReq.wire, TYPES.AAAA, v6Bytes, ttl, 0);
    return {
      wire,
      rcode: 0,
      answerCount: v6Bytes.length,
      ...(v6Bytes.length === 0 ? { syntheticTtl: ttl } : {}),
      stage: 'special',
      group: 'google',
      upstream: res.upstream,
    };
  }

  const wire = buildH3Ipv6HttpsWire(clientReq.wire, clientReq.qname, v6Bytes, ttl);
  const answerCount = safeHttpsAnswerCount(wire);
  return {
    wire,
    rcode: 0,
    answerCount,
    ...(answerCount === 0 ? { syntheticTtl: ttl } : {}),
    stage: 'special',
    group: 'google',
    upstream: res.upstream,
  };
}

export async function resolveDohFlow(
  clientReq: ParsedBinaryDohRequest,
  clientIP: string | null | undefined,
  clientCountry: string,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<DnsFlowResult> {
  if (clientReq.protocolErrorRcode !== null) {
    const rcode = clientReq.protocolErrorRcode;
    const wire = reply.error(
      clientReq.wire,
      rcode,
      rcode === 16 ? { udpPayloadSize: 4096 } : undefined,
    );
    return {
      wire,
      rcode,
      answerCount: 0,
      stage: 'error',
      group: 'none',
      upstream: 'none',
    };
  }

  if (isLocalReservedDomain(clientReq.qname)) {
    const wire = buildIpResponseWire(clientReq.wire, clientReq.qtype, [], 300, 3);
    return {
      wire,
      rcode: 3,
      answerCount: 0,
      syntheticTtl: 300,
      stage: 'local',
      group: 'reserved',
      upstream: 'none',
    };
  }

  const isCn = clientCountry.trim().toUpperCase() === 'CN';
  if (!isCn) {
    const res = await runStage1Query(clientReq, clientIP, config, env);
    if (!res.ok) {
      return buildUpstreamFailureResult(clientReq, res.filtered);
    }
    return {
      wire: res.wire,
      rcode: res.rcode,
      answerCount: res.answerCount,
      stage: 'passthrough',
      group: 'none',
      upstream: res.upstream,
    };
  }

  const qtype = clientReq.qtype;
  const qname = clientReq.qname;
  const isOptimizableQtype =
    qtype === TYPES.A || qtype === TYPES.AAAA || qtype === TYPES.HTTPS;
  const specialHit = matchSpecialDomain(qname, config.specialDomains);

  if (!isOptimizableQtype) {
    const res = await runStage1Query(clientReq, clientIP, config, env);
    if (!res.ok) {
      return buildUpstreamFailureResult(clientReq, res.filtered);
    }
    return {
      wire: res.wire,
      rcode: res.rcode,
      answerCount: res.answerCount,
      stage: 'passthrough',
      group: specialHit?.group ?? 'none',
      upstream: res.upstream,
    };
  }

  let group: ServiceGroup = 'none';
  let v4Only = false;
  let resolvedGoogleMode: GoogleMode | null = null;
  let preferredDomainOverride: string | undefined;
  let alpnOverride: readonly string[] | undefined;
  let isSpecial = false;
  let workingWire: Uint8Array | null = null;
  let stage1Ips: readonly ExtractedIp[] | undefined;
  let stage1Rcode = 0;
  let stage1AnswerCount = 0;
  let upstreamChoice: UpstreamChoice = 'none';

  const googleMode: GoogleMode | null =
    specialHit?.group === 'google'
      ? (specialHit.googleMode ?? (specialHit.v4Only ? 'relay' : 'direct'))
      : null;
  if (googleMode === 'ggc') {
    return resolveYoutubeGgcFlow(clientReq, config, env);
  }
  const classifyKey = computeClassifyKey(qname, clientIP, clientReq.clientEcsOptOut, config);

  // Step 1: Non-Google special domains (0 Stage-1 queries) or Stage-1 upstream query + classification
  if (specialHit !== null && specialHit.group !== 'google') {
    group = specialHit.group;
    v4Only = specialHit.v4Only;
    preferredDomainOverride = specialHit.preferredDomain;
    alpnOverride = specialHit.alpn;
    isSpecial = true;
  } else if (qtype === TYPES.A) {
    let resolveInFlight!: (resolved: ClassifiedKind) => void;
    const inFlightPromise = new Promise<ClassifiedKind>((resolve) => {
      resolveInFlight = resolve;
    });
    const registered = !classificationInFlight.has(classifyKey);
    if (registered) {
      classificationInFlight.set(classifyKey, inFlightPromise);
    }

    let resolvedKind: ClassifiedKind = 'none';
    try {
      const res = await runStage1Query(clientReq, clientIP, config, env);
      if (!res.ok) {
        return buildUpstreamFailureResult(clientReq, res.filtered);
      }

      upstreamChoice = res.upstream;
      workingWire = res.wire;
      stage1Ips = res.ips;
      stage1Rcode = res.rcode;
      stage1AnswerCount = res.answerCount;

      if (res.rcode !== 0) {
        return {
          wire: res.wire,
          rcode: res.rcode,
          answerCount: res.answerCount,
          stage: 'passthrough',
          group: 'none',
          upstream: res.upstream,
        };
      }

      resolvedKind =
        res.ips.length === 0
          ? 'none'
          : classifyStage1(
              res.ips.map((item) => item.bytes),
              googleMode,
            );
      ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(resolvedKind));
      writeCached({
        namespace: CLASSIFY_CACHE_NAMESPACE,
        key: classifyKey,
        value: resolvedKind,
        freshTtlMs: CLASSIFY_TTL_MS,
        staleTtlMs: CLASSIFY_TTL_MS,
        execCtx,
      });
    } finally {
      if (registered && classificationInFlight.get(classifyKey) === inFlightPromise) {
        classificationInFlight.delete(classifyKey);
      }
      resolveInFlight(resolvedKind);
    }
  } else if (qtype === TYPES.AAAA) {
    const res = await runStage1Query(clientReq, clientIP, config, env);
    if (!res.ok) {
      return buildUpstreamFailureResult(clientReq, res.filtered);
    }

    upstreamChoice = res.upstream;
    workingWire = res.wire;
    stage1Ips = res.ips;
    stage1Rcode = res.rcode;
    stage1AnswerCount = res.answerCount;

    if (res.rcode !== 0) {
      return {
        wire: res.wire,
        rcode: res.rcode,
        answerCount: res.answerCount,
        stage: 'passthrough',
        group: 'none',
        upstream: res.upstream,
      };
    }

    if (res.ips.length > 0) {
      const ipBytes = res.ips.map((item) => item.bytes);
      if (!hasCnIp(ipBytes)) {
        const detectedKind = classifyStage1(ipBytes, googleMode);
        if (detectedKind !== 'none') {
          await cacheDetectedKindIfAbsent(classifyKey, detectedKind, execCtx);
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(detectedKind));
        } else {
          const existing = await readCached<ClassifiedKind>({
            namespace: CLASSIFY_CACHE_NAMESPACE,
            key: classifyKey,
            staleTtlMs: CLASSIFY_TTL_MS,
          });
          if (existing !== null) {
            ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(existing.value));
          }
        }
      }
    } else if (googleMode !== null) {
      let existing = await readCached<ClassifiedKind>({
        namespace: CLASSIFY_CACHE_NAMESPACE,
        key: classifyKey,
        staleTtlMs: CLASSIFY_TTL_MS,
      });
      if (existing === null) {
        await Promise.resolve();
        existing = await readCached<ClassifiedKind>({
          namespace: CLASSIFY_CACHE_NAMESPACE,
          key: classifyKey,
          staleTtlMs: CLASSIFY_TTL_MS,
        });
      }

      if (existing !== null) {
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(existing.value));
      } else {
        const pending = classificationInFlight.get(classifyKey);
        if (pending !== undefined) {
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(await pending));
        } else if (googleMode === 'direct' || googleMode === 'hybrid') {
          const fallbackA = await runFallbackAClassification(
            qname,
            classifyKey,
            googleMode,
            clientReq,
            clientIP,
            config,
            env,
            execCtx,
          );
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(fallbackA.kind));
        } else if (googleMode === 'relay') {
          group = 'google';
          v4Only = true;
          resolvedGoogleMode = 'relay';
        }
      }
    }
  } else {
    // qtype === TYPES.HTTPS
    const res = await runStage1Query(clientReq, clientIP, config, env);
    if (!res.ok) {
      return buildUpstreamFailureResult(clientReq, res.filtered);
    }

    upstreamChoice = res.upstream;
    workingWire = res.wire;
    stage1Rcode = res.rcode;
    stage1AnswerCount = res.answerCount;

    if (res.rcode !== 0) {
      return {
        wire: res.wire,
        rcode: res.rcode,
        answerCount: res.answerCount,
        stage: 'passthrough',
        group: 'none',
        upstream: res.upstream,
      };
    }

    let ipv4Hints: Uint8Array[] = [];
    let ipv6Hints: Uint8Array[] = [];
    let echConfigs: string[] = [];
    try {
      const summary = inspectHttps(res.wire);
      ipv4Hints = summary.ipv4Hints;
      ipv6Hints = summary.ipv6Hints;
      echConfigs = summary.echConfigs;
    } catch {
      // Treat uninspectable HTTPS response as lacking hints.
    }

    const hasHints = ipv4Hints.length > 0 || ipv6Hints.length > 0;
    if (hasHints) {
      const detectedKind = classifyStage1([...ipv4Hints, ...ipv6Hints], googleMode);
      if (detectedKind !== 'none') {
        await cacheDetectedKindIfAbsent(classifyKey, detectedKind, execCtx);
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(detectedKind));
        if (googleMode === null && ipv4Hints.length > 0 && ipv6Hints.length === 0) {
          v4Only = true;
        }
        stage1Ips = hintsToExtractedIps(qname, ipv4Hints, ipv6Hints);
      }
    } else {
      const echKind = googleMode === null ? classifyHttpsEchPublicName(echConfigs) : 'none';
      if (echKind !== 'none') {
        await cacheDetectedKindIfAbsent(classifyKey, echKind, execCtx);
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(echKind));
      } else {
        let cached = await readCached<ClassifiedKind>({
          namespace: CLASSIFY_CACHE_NAMESPACE,
          key: classifyKey,
          staleTtlMs: CLASSIFY_TTL_MS,
        });
        if (cached === null) {
          await Promise.resolve();
          cached = await readCached<ClassifiedKind>({
            namespace: CLASSIFY_CACHE_NAMESPACE,
            key: classifyKey,
            staleTtlMs: CLASSIFY_TTL_MS,
          });
        }

        if (cached !== null) {
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(cached.value));
        } else {
          const pending = classificationInFlight.get(classifyKey);
          if (pending !== undefined) {
            ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(await pending));
          } else {
            const fallbackA = await runFallbackAClassification(
              qname,
              classifyKey,
              googleMode,
              clientReq,
              clientIP,
              config,
              env,
              execCtx,
            );
            ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeClassifiedKind(fallbackA.kind));
            if (fallbackA.ips.length > 0) {
              stage1Ips = fallbackA.ips;
            }
          }
        }
      }
    }
  }

  // Step 2: ECH Discovery & Synchronization (for cf / meta / vrc; HTTPS injection fuses into Step 3 single-pass editor)
  let echOverride: HttpsEchOverride | null = null;
  if (group === 'cf' || group === 'meta' || group === 'vrc') {
    if (qtype === TYPES.A || (qtype === TYPES.AAAA && !v4Only)) {
      await syncColdEch(group, config, env, execCtx);
    } else if (qtype === TYPES.HTTPS) {
      const echConfig = await getEchConfig(group, config, env, execCtx);
      if (echConfig === null) {
        if (!config.allowPlaintextFallback) {
          return {
            wire: buildServfailWire(
              clientReq.wire,
              22,
              'ECH config unavailable',
              clientReq.clientHadOpt,
            ),
            rcode: 2,
            answerCount: 0,
            stage: 'ech',
            group,
            upstream: upstreamChoice,
          };
        }
      } else {
        const effectiveAlpn =
          alpnOverride && alpnOverride.length > 0 ? alpnOverride : undefined;
        const effectiveEchConfig =
          effectiveAlpn !== undefined ? { ...echConfig, alpn: effectiveAlpn } : echConfig;
        const forceAlpn = group === 'meta' || group === 'vrc' || effectiveAlpn !== undefined;
        echOverride = { config: effectiveEchConfig, forceAlpn };
      }
    }
  }

  // Step 3: IP Optimization (for group !== 'none')
  if (group !== 'none') {
    if (qtype === TYPES.AAAA && v4Only) {
      const wire = buildIpResponseWire(clientReq.wire, TYPES.AAAA, [], 300, 0);
      return {
        wire,
        rcode: 0,
        answerCount: 0,
        syntheticTtl: 300,
        stage: isSpecial ? 'special' : 'optimize',
        group,
        upstream: upstreamChoice,
      };
    }

    if (qtype === TYPES.HTTPS && group === 'fastly' && !hasServiceModeHttpsRecord(workingWire)) {
      const optimizedWire = applyAddressSetToResponse(
        workingWire,
        clientReq,
        { v4: [], v6: [], ttl: 300 },
        false,
        false,
        null,
      );
      const answerCount = safeHttpsAnswerCount(optimizedWire);
      return {
        wire: optimizedWire,
        rcode: 0,
        answerCount,
        ...(answerCount === 0 ? { syntheticTtl: 300 } : {}),
        stage: isSpecial ? 'special' : 'optimize',
        group,
        upstream: upstreamChoice,
      };
    }

    const addressSet = await resolveAddressSet(
      group,
      qname,
      v4Only,
      clientIP,
      clientReq.clientEcsOptOut,
      stage1Ips,
      config,
      env,
      execCtx,
      preferredDomainOverride,
    );
    if (addressSet === null) {
      return {
        wire: buildServfailWire(
          clientReq.wire,
          22,
          'No optimized upstream address',
          clientReq.clientHadOpt,
        ),
        rcode: 2,
        answerCount: 0,
        stage: 'optimize',
        group,
        upstream: upstreamChoice,
      };
    }

    const preserveGoogleAaaa = group === 'google' && !v4Only;
    if (preserveGoogleAaaa && qtype === TYPES.AAAA && addressSet.v6.length === 0) {
      if (workingWire === null) {
        const res = await runStage1Query(clientReq, clientIP, config, env);
        if (!res.ok) {
          return buildUpstreamFailureResult(clientReq, res.filtered);
        }
        return {
          wire: res.wire,
          rcode: res.rcode,
          answerCount: res.answerCount,
          stage: 'passthrough',
          group,
          upstream: res.upstream,
        };
      }
      return {
        wire: workingWire,
        rcode: stage1Rcode,
        answerCount: stage1AnswerCount,
        stage: 'passthrough',
        group,
        upstream: upstreamChoice,
      };
    }

    const h3Ipv6OnlyHint = group === 'google' && resolvedGoogleMode === 'hybrid';
    const optimizedWire = applyAddressSetToResponse(
      group === 'google' ? null : workingWire,
      clientReq,
      addressSet,
      preserveGoogleAaaa,
      h3Ipv6OnlyHint,
      echOverride,
    );
    const answerCount =
      qtype === TYPES.A
        ? addressSet.v4.length
        : qtype === TYPES.AAAA
          ? addressSet.v6.length
          : safeHttpsAnswerCount(optimizedWire);

    return {
      wire: optimizedWire,
      rcode: 0,
      answerCount,
      ...(answerCount === 0 ? { syntheticTtl: addressSet.ttl } : {}),
      stage: 'optimize',
      group,
      upstream: upstreamChoice,
    };
  }

  // Step 4: Raw Passthrough
  return {
    wire: workingWire!,
    rcode: stage1Rcode,
    answerCount: stage1AnswerCount,
    stage: 'passthrough',
    group: 'none',
    upstream: upstreamChoice,
  };
}
