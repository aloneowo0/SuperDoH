/**
 * Core DNS resolution pipeline:
 * protocol errors -> local reserved NXDOMAIN -> non-CN passthrough ->
 * CN 4-step pipeline (special domains / CIDR classification -> ECH enrichment ->
 * unified {v4, v6} IP optimization -> raw passthrough).
 */

import {
  TYPES,
  normalizeDomainName,
  reply,
  type ExtractedIp,
} from '@superdoh/dns';
import { inspectHttps } from '@superdoh/dns/ech';
import { readCached, writeCached } from './cache.js';
import { matchCompiledBytes } from './cidr.js';
import { CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS } from './data/cidrs.js';
import { applyEchToHttpsResponse, getEchConfig, syncColdEch } from './ech.js';
import {
  buildExplicitEcsQuery,
  buildIpResponseWire,
  buildNoEcsQuery,
  buildServfailWire,
  prepareQuery,
} from './edns.js';
import { isLocalReservedDomain } from './entrance.js';
import { applyAddressSetToResponse, resolveAddressSet } from './optimize.js';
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

/**
 * In-flight A-record classification promises keyed by normalized `qname`.
 * Strictly registered by `TYPES.A` queries so concurrent `HTTPS(65)` (or empty `AAAA`)
 * queries can share classification without coalescing ordinary client Stage-1 wires.
 */
const classificationInFlight = new Map<string, Promise<ServiceGroup>>();

function matchesDomainPattern(normalizedQname: string, rawPattern: string): boolean {
  const trimmed = rawPattern.trim();
  if (trimmed.startsWith('=')) {
    const exact = normalizeDomainName(trimmed.slice(1)).replace(/^\.+/, '');
    return exact.length > 0 && exact !== '.' && normalizedQname === exact;
  }
  const clean = normalizeDomainName(trimmed).replace(/^\.+/, '');
  if (clean.length === 0 || clean === '.') return false;
  return normalizedQname === clean || normalizedQname.endsWith(`.${clean}`);
}

function matchSpecialDomain(
  normalizedQname: string,
  rules: readonly SpecialDomainRule[],
): { group: Exclude<ServiceGroup, 'none'>; v4Only: boolean } | null {
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]!;
    for (let j = 0; j < rule.domains.length; j++) {
      if (matchesDomainPattern(normalizedQname, rule.domains[j]!)) {
        return { group: rule.group, v4Only: rule.v4Only };
      }
    }
  }
  return null;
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
  }
  return 'none';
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
        bytes: Array.from(b),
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
        bytes: Array.from(b),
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

function buildUpstreamFailureResult(
  clientReq: ParsedBinaryDohRequest,
  filtered: boolean,
): DnsFlowResult {
  const edeCode = filtered ? 17 : 22;
  const edeText = filtered ? 'Filtered' : 'No reachable upstream';
  return {
    wire: buildServfailWire(
      clientReq.query,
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
  clientReq: ParsedBinaryDohRequest,
  clientIP: string | null | undefined,
  config: WorkerConfig,
  env?: Env,
  execCtx?: ExecutionContext,
): Promise<{ group: ServiceGroup; ips: readonly ExtractedIp[] }> {
  let resolveInFlight!: (group: ServiceGroup) => void;
  const inFlightPromise = new Promise<ServiceGroup>((resolve) => {
    resolveInFlight = resolve;
  });
  const registered = !classificationInFlight.has(qname);
  if (registered) {
    classificationInFlight.set(qname, inFlightPromise);
  }

  let resolvedGroup: ServiceGroup = 'none';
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

    if (!aRes.ok || aRes.rcode !== 0) {
      return { group: 'none', ips: [] };
    }

    resolvedGroup = classifyIpBytes(aRes.ips.map((item) => item.bytes));
    writeCached({
      namespace: CLASSIFY_CACHE_NAMESPACE,
      key: qname,
      value: resolvedGroup,
      freshTtlMs: CLASSIFY_TTL_MS,
      staleTtlMs: CLASSIFY_TTL_MS,
      execCtx,
    });
    return { group: resolvedGroup, ips: aRes.ips };
  } finally {
    if (registered && classificationInFlight.get(qname) === inFlightPromise) {
      classificationInFlight.delete(qname);
    }
    resolveInFlight(resolvedGroup);
  }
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
  let isSpecial = false;
  let workingWire: Uint8Array | null = null;
  let stage1Ips: readonly ExtractedIp[] | undefined;
  let stage1Rcode = 0;
  let stage1AnswerCount = 0;
  let upstreamChoice: UpstreamChoice = 'none';

  // Step 1: Special domains (0 Stage-1 queries) or Stage-1 upstream query + classification
  if (specialHit !== null) {
    group = specialHit.group;
    v4Only = specialHit.v4Only;
    isSpecial = true;
  } else if (qtype === TYPES.A) {
    let resolveInFlight!: (resolved: ServiceGroup) => void;
    const inFlightPromise = new Promise<ServiceGroup>((resolve) => {
      resolveInFlight = resolve;
    });
    const registered = !classificationInFlight.has(qname);
    if (registered) {
      classificationInFlight.set(qname, inFlightPromise);
    }

    let resolvedGroup: ServiceGroup = 'none';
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

      resolvedGroup = classifyIpBytes(res.ips.map((item) => item.bytes));
      group = resolvedGroup;
      v4Only = group === 'meta';
      writeCached({
        namespace: CLASSIFY_CACHE_NAMESPACE,
        key: qname,
        value: resolvedGroup,
        freshTtlMs: CLASSIFY_TTL_MS,
        staleTtlMs: CLASSIFY_TTL_MS,
        execCtx,
      });
    } finally {
      if (registered && classificationInFlight.get(qname) === inFlightPromise) {
        classificationInFlight.delete(qname);
      }
      resolveInFlight(resolvedGroup);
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

    const detected: ServiceGroup =
      res.ips.length > 0 ? classifyIpBytes(res.ips.map((item) => item.bytes)) : 'none';
    if (detected !== 'none') {
      const existing = await readCached<ServiceGroup>({
        namespace: CLASSIFY_CACHE_NAMESPACE,
        key: qname,
        staleTtlMs: CLASSIFY_TTL_MS,
      });
      if (existing === null) {
        writeCached({
          namespace: CLASSIFY_CACHE_NAMESPACE,
          key: qname,
          value: detected,
          freshTtlMs: CLASSIFY_TTL_MS,
          staleTtlMs: CLASSIFY_TTL_MS,
          execCtx,
        });
      }
      group = detected;
      v4Only = group === 'meta';
    } else {
      const existing = await readCached<ServiceGroup>({
        namespace: CLASSIFY_CACHE_NAMESPACE,
        key: qname,
        staleTtlMs: CLASSIFY_TTL_MS,
      });
      if (existing !== null) {
        group = existing.value;
        v4Only = group === 'meta';
      } else if (res.ips.length === 0) {
        const pending = classificationInFlight.get(qname);
        if (pending !== undefined) {
          group = await pending;
          v4Only = group === 'meta';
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
    try {
      const summary = inspectHttps(res.wire);
      ipv4Hints = summary.ipv4Hints;
      ipv6Hints = summary.ipv6Hints;
    } catch {
      // Treat uninspectable HTTPS response as lacking hints.
    }

    const hasHints = ipv4Hints.length > 0 || ipv6Hints.length > 0;
    if (hasHints) {
      const detected = classifyIpBytes([...ipv4Hints, ...ipv6Hints]);
      if (detected !== 'none') {
        const existing = await readCached<ServiceGroup>({
          namespace: CLASSIFY_CACHE_NAMESPACE,
          key: qname,
          staleTtlMs: CLASSIFY_TTL_MS,
        });
        if (existing === null) {
          writeCached({
            namespace: CLASSIFY_CACHE_NAMESPACE,
            key: qname,
            value: detected,
            freshTtlMs: CLASSIFY_TTL_MS,
            staleTtlMs: CLASSIFY_TTL_MS,
            execCtx,
          });
        }
        group = detected;
        v4Only = group === 'meta';
        stage1Ips = hintsToExtractedIps(qname, ipv4Hints, ipv6Hints);
      }
    } else {
      let cached = await readCached<ServiceGroup>({
        namespace: CLASSIFY_CACHE_NAMESPACE,
        key: qname,
        staleTtlMs: CLASSIFY_TTL_MS,
      });
      if (cached === null) {
        await Promise.resolve();
        cached = await readCached<ServiceGroup>({
          namespace: CLASSIFY_CACHE_NAMESPACE,
          key: qname,
          staleTtlMs: CLASSIFY_TTL_MS,
        });
      }

      if (cached !== null) {
        group = cached.value;
        v4Only = group === 'meta';
      } else {
        const pending = classificationInFlight.get(qname);
        if (pending !== undefined) {
          group = await pending;
          v4Only = group === 'meta';
        } else {
          const fallbackA = await runFallbackAClassification(
            qname,
            clientReq,
            clientIP,
            config,
            env,
            execCtx,
          );
          group = fallbackA.group;
          v4Only = group === 'meta';
          if (fallbackA.ips.length > 0) {
            stage1Ips = fallbackA.ips;
          }
        }
      }
    }
  }

  // Step 2: ECH Enrichment (for cf / meta)
  if (group === 'cf' || group === 'meta') {
    if (qtype === TYPES.A) {
      await syncColdEch(group, config, env, execCtx);
    } else if (qtype === TYPES.HTTPS) {
      const echConfig = await getEchConfig(group, config, env, execCtx);
      if (echConfig === null) {
        if (!config.allowPlaintextFallback) {
          return {
            wire: buildServfailWire(
              clientReq.query,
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
        workingWire = applyEchToHttpsResponse(workingWire, clientReq.wire, echConfig).wire;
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
    );
    if (addressSet === null) {
      return {
        wire: buildServfailWire(
          clientReq.query,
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

    const optimizedWire = applyAddressSetToResponse(
      workingWire,
      clientReq,
      addressSet,
      preserveGoogleAaaa,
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
