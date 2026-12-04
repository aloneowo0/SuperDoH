/**
 * Declarative ServiceProfile matcher, cached domain IP probe, and two-stage DNS resolver.
 */

import {
  SVC_PARAMS,
  TYPES,
  buildQuery,
  parseMessage,
  type ExtractedIp,
  type ParsedMessage,
} from '@superdoh/dns';
import {
  matchCompiledBytes,
  parseIpv4ToUint32,
  parseIpv6ToBigInt,
} from './cidr.js';
import { getEchConfig, injectHttpsEch } from './ech.js';
import { buildIpResponseWire, buildServfailWire, prepareQuery } from './edns.js';
import { queryDualPath } from './upstream.js';
import type {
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
 * - Leading-dot pattern (`.example.com`): suffix match (`host.endsWith(pattern)`).
 * - Plain pattern (`example.com`): exact or subdomain match (`host === pattern || host.endsWith('.' + pattern)`).
 */
export function matchesDomainPattern(host: string, pattern: string): boolean {
  const h = normalizeDomain(host);
  const p = normalizeDomain(pattern);
  if (h.length === 0 || p.length === 0) return false;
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

/**
 * Lightweight cached A-record probe with 256-entry LRU and single-flight deduplication.
 */
export async function probeDomainIps(
  domain: string,
  config: WorkerConfig,
  env?: Env,
): Promise<readonly ExtractedIp[]> {
  const key = normalizeDomain(domain);
  if (key.length === 0) return [];

  const cached = probeCache.get(key);
  if (cached) {
    if (Date.now() - cached.ts < cached.ttlMs) {
      probeCache.delete(key);
      probeCache.set(key, cached);
      return cached.ips;
    }
    probeCache.delete(key);
  }

  const existing = probeInFlight.get(key);
  if (existing) {
    return existing;
  }

  const gen = probeGeneration;
  const promise = (async (): Promise<readonly ExtractedIp[]> => {
    try {
      const wire = buildQuery(key, TYPES.A, randomQueryId());
      const res = await queryDualPath(wire, config.upstreams, {
        timeoutMs: config.hardTimeoutMs,
        ecsProtectMs: config.ecsProtectMs,
        blockedCidrs: config.blockedCidrs,
        connectFn: env?.__DNS_CONNECT__,
      });

      const ips =
        res.ok && res.classification === 'positive' && res.ips.length > 0 ? res.ips : [];
      if (gen === probeGeneration) {
        setProbeCacheEntry(key, {
          ts: Date.now(),
          ttlMs: ips.length > 0 ? PROBE_POS_TTL_MS : PROBE_NEG_TTL_MS,
          ips,
        });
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

function parseIpToBytes(ip: string, expectedFamily: 4 | 6): Uint8Array | null {
  if (expectedFamily === 4) {
    const n = parseIpv4ToUint32(ip);
    if (n === null) return null;
    return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  }
  const bn = parseIpv6ToBigInt(ip);
  if (bn === null) return null;
  const out = new Uint8Array(16);
  let rem = bn;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  return out;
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
): Promise<DnsFlowResult> {
  const echProfiles = activeProfiles.filter(
    (p): p is ServiceProfile & { readonly ech: EchPolicy } => p.ech !== undefined,
  );
  if (echProfiles.length === 0) {
    return flow;
  }

  // Step 1: Domain rule match (zero extra queries).
  let matchedProfile = matchDomainProfiles(clientReq.qname, echProfiles);
  let parsedMsg: ParsedMessage | undefined;

  if (!matchedProfile) {
    // Step 2: Inspect ipv4hint / ipv6hint SvcParams on ServiceMode HTTPS records (zero extra queries).
    try {
      parsedMsg = parseMessage(flow.wire);
    } catch {
      return flow;
    }

    if (parsedMsg.rcode !== 0) {
      return flow;
    }

    let hasAddressHints = false;
    for (let i = 0; i < parsedMsg.answers.length && !matchedProfile; i++) {
      const rec = parsedMsg.answers[i]!;
      if (rec.rtype !== TYPES.HTTPS || !('Https' in rec.rdata)) continue;
      if (rec.rdata.Https.priority === 0) continue;

      const params = rec.rdata.Https.params;
      for (let j = 0; j < params.length && !matchedProfile; j++) {
        const param = params[j]!;
        const data = param.data;
        if (param.key === SVC_PARAMS.IPV4HINT && data.length >= 4) {
          hasAddressHints = true;
          for (let off = 0; off + 4 <= data.length; off += 4) {
            const slice = data.slice(off, off + 4);
            const hit = matchBytesAgainstEchProfiles(slice, echProfiles);
            if (hit) {
              matchedProfile = hit;
              break;
            }
          }
        } else if (param.key === SVC_PARAMS.IPV6HINT && data.length >= 16) {
          hasAddressHints = true;
          for (let off = 0; off + 16 <= data.length; off += 16) {
            const slice = data.slice(off, off + 16);
            const hit = matchBytesAgainstEchProfiles(slice, echProfiles);
            if (hit) {
              matchedProfile = hit;
              break;
            }
          }
        }
      }
    }

    if (!matchedProfile && hasAddressHints) {
      return flow;
    }

    // Step 3: Lightweight cached A-record probe fallback when no hints were present.
    if (!matchedProfile) {
      const probedIps = await probeDomainIps(clientReq.qname, config, env);
      matchedProfile = matchIpProfiles(probedIps, echProfiles);
    }
  }

  if (!matchedProfile) {
    return flow;
  }

  const echConfig = await getEchConfig(matchedProfile.ech, config, env);
  if (!echConfig) {
    return flow;
  }

  const injected = injectHttpsEch(
    flow.wire,
    clientReq.query,
    clientReq.wire,
    matchedProfile.ech,
    echConfig,
    parsedMsg,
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
): Promise<DnsFlowResult> {
  const activeProfiles = getActiveProfiles(config.profiles, clientCountry);

  // Pre-Stage-1: fast AAAA block for domain-matched profiles with blockIpv6.
  if (clientReq.qtype === TYPES.AAAA && activeProfiles.length > 0) {
    const domainProfile = matchDomainProfiles(clientReq.qname, activeProfiles);
    if (domainProfile?.blockIpv6) {
      return {
        wire: buildIpResponseWire(clientReq.query, TYPES.AAAA, [], 60, 0),
        rcode: 0,
        answerCount: 0,
      };
    }
  }

  // Stage 1: EDNS0 + public ECS preparation and dual-path upstream query.
  const preparedWire = prepareQuery(
    clientReq.query,
    clientReq.wire,
    clientIP,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  const stage1Res = await queryDualPath(preparedWire, config.upstreams, {
    timeoutMs: config.hardTimeoutMs,
    ecsProtectMs: config.ecsProtectMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
  });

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
      return applyHttpsEchPolicy(stage1, clientReq, activeProfiles, config, env);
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
      wire: buildIpResponseWire(clientReq.query, TYPES.AAAA, [], 60, 0),
      upstreamTime: stage1.upstreamTime,
      rcode: 0,
      answerCount: 0,
    };
  }

  const address = profile.address;
  if (!address) {
    return stage1;
  }

  if (address.kind === 'preferred') {
    const verifyCidrs = address.verifyCidrs;
    const rawPrefWire = buildQuery(address.domain, clientReq.qtype, randomQueryId());
    let prefQueryWire = rawPrefWire;
    try {
      prefQueryWire = prepareQuery(
        parseMessage(rawPrefWire),
        rawPrefWire,
        clientIP,
        config.ecsPrefix4,
        config.ecsPrefix6,
      );
    } catch {
      prefQueryWire = rawPrefWire;
    }

    const prefRes = await queryDualPath(prefQueryWire, config.upstreams, {
      timeoutMs: address.timeoutMs ?? config.preferredTimeoutMs,
      ecsProtectMs: config.ecsProtectMs,
      blockedCidrs: config.blockedCidrs,
      foreignOnly: true,
      connectFn: env?.__DNS_CONNECT__,
      accept: verifyCidrs
        ? (evalRes) =>
            evalRes.ips.some(
              (ip) => ip.rtype === clientReq.qtype && matchCompiledBytes(ip.bytes, verifyCidrs),
            )
        : undefined,
    });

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
            clientReq.query,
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

  let matchedIpStrings: readonly string[] = [];
  if (address.exactRules && Object.prototype.hasOwnProperty.call(address.exactRules, qname)) {
    matchedIpStrings = address.exactRules[qname] ?? [];
  } else {
    for (let i = 0; i < address.rules.length; i++) {
      const rule = address.rules[i]!;
      let ruleMatched = false;
      for (let j = 0; j < rule.domains.length; j++) {
        if (matchesDomainPattern(qname, rule.domains[j]!)) {
          ruleMatched = true;
          break;
        }
      }
      if (ruleMatched) {
        matchedIpStrings = rule.ips;
        break;
      }
    }
  }

  const staticBytes: Uint8Array[] = [];
  for (let i = 0; i < matchedIpStrings.length; i++) {
    const target = matchedIpStrings[i]!;
    const parsedBytes = parseIpToBytes(target, expectedFamily);
    if (parsedBytes !== null) {
      staticBytes.push(parsedBytes);
    } else if (expectedFamily === 4 && target.includes('.') && !target.includes(':')) {
      const resolved = await probeDomainIps(target, config, env);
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
    if (staticBytes.length === 0) {
      return stage1;
    }
    const combined = deduplicateBytes([...staticBytes, ...stage1Bytes]);
    return {
      wire: buildIpResponseWire(clientReq.query, clientReq.qtype, combined, ttl, 0),
      upstreamTime: stage1.upstreamTime,
      rcode: 0,
      answerCount: combined.length,
    };
  }

  if (address.mode === 'replace') {
    if (staticBytes.length === 0) {
      return stage1;
    }
    const deduped = deduplicateBytes(staticBytes);
    return {
      wire: buildIpResponseWire(clientReq.query, clientReq.qtype, deduped, ttl, 0),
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
    return {
      wire: buildIpResponseWire(clientReq.query, clientReq.qtype, combined, ttl, 0),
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
export function __resetProbeCacheForTests(): void {
  probeGeneration++;
  probeCache.clear();
  probeInFlight.clear();
}
