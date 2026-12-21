/**
 * Core DNS resolution pipeline:
 * protocol errors -> local reserved NXDOMAIN -> non-CN passthrough ->
 * CN 4-step pipeline (special domains / CIDR classification -> ECH enrichment ->
 * unified {v4, v6} IP optimization -> raw passthrough).
 */

import { TYPES, reply, type ExtractedIp } from '@superdoh/dns';
import { encodeDnsBase64Url } from '@superdoh/dns/doh';
import { inspectHttps } from '@superdoh/dns/ech';
import { getEchConfig, syncColdEch } from '../dns/ech.js';
import { buildIpResponseWire, buildServfailWire, prepareQuery } from '../dns/edns.js';
import {
  applyAddressSetToResponse,
  buildUpstreamFailureResult,
  hasServiceModeHttpsRecord,
  safeHttpsAnswerCount,
  type HttpsEchOverride,
} from '../dns/rewrite.js';
import { resolveDns302Target } from '../rules/dns302.js';
import { resolveYoutubeGgcFlow } from '../rules/google.js';
import { ALL_OPTIMIZABLE_GROUPS, resolveAddressSet } from '../rules/index.js';
import { isLocalReservedDomain } from '../rules/local-reserved.js';
import { isPassthroughDomain } from '../rules/passthrough.js';
import type {
  DnsFlowResult,
  Env,
  ParsedBinaryDohRequest,
  ServiceGroup,
  UpstreamChoice,
  WorkerConfig,
} from '../types.js';
import { queryPrimaryFallback, type PrimaryFallbackResult } from '../upstream/index.js';
import {
  cacheDetectedKindIfAbsent,
  classifyHttpsEchPublicName,
  classifyStage1,
  computeClassifyKey,
  decodeClassifiedKind,
  getPendingClassification,
  hasCnIp,
  hintsToExtractedIps,
  readCachedClassification,
  runFallbackAClassification,
  runWithAClassificationLock,
  writeCachedClassification,
  type ClassifiedKind,
} from './classify.js';
import { matchSpecialDomain, type GoogleMode, type MatchedSpecialDomain } from './matcher.js';

export { matchSpecialDomain, type MatchedSpecialDomain };

function isGroupDisabled(group: ServiceGroup, config: WorkerConfig): boolean {
  return group !== 'none' && (config.disabledGroups?.has(group) ?? false);
}

function isSpecialHitDisabled(hit: MatchedSpecialDomain, config: WorkerConfig): boolean {
  return (
    isGroupDisabled(hit.group, config) ||
    (hit.forced === true && (config.disabledGroups?.has('forced') ?? false))
  );
}

function areAllGroupsDisabled(config: WorkerConfig): boolean {
  const disabled = config.disabledGroups;
  if (disabled === undefined || disabled.size < ALL_OPTIMIZABLE_GROUPS.length) {
    return false;
  }
  for (let i = 0; i < ALL_OPTIMIZABLE_GROUPS.length; i++) {
    if (!disabled.has(ALL_OPTIMIZABLE_GROUPS[i]!)) {
      return false;
    }
  }
  return true;
}

function decodeEffectiveKind(
  kind: ClassifiedKind,
  config: WorkerConfig,
): {
  group: ServiceGroup;
  v4Only: boolean;
  googleMode: GoogleMode | null;
} {
  const decoded = decodeClassifiedKind(kind);
  if (isGroupDisabled(decoded.group, config)) {
    return { group: 'none', v4Only: false, googleMode: null };
  }
  return decoded;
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

  const qname = clientReq.qname;
  if (
    !(config.disabledGroups?.has('dns302') ?? false) &&
    clientReq.wire.byteLength <= 512
  ) {
    const targetBase = resolveDns302Target(qname, clientCountry, config);
    if (
      targetBase !== null &&
      !isPassthroughDomain(qname, config.passthroughDomains) &&
      matchSpecialDomain(qname, config.specialDomains) === null
    ) {
      const encoded = encodeDnsBase64Url(clientReq.wire);
      const redirectUrl = `${targetBase}${targetBase.includes('?') ? '&' : '?'}dns=${encoded}`;
      return {
        wire: clientReq.wire,
        rcode: 0,
        answerCount: 0,
        stage: 'redirect',
        group: 'none',
        upstream: 'none',
        redirectUrl,
      };
    }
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
  if (isPassthroughDomain(qname, config.passthroughDomains)) {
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

  const rawSpecialHit = matchSpecialDomain(qname, config.specialDomains);

  if (areAllGroupsDisabled(config)) {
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

  const isOptimizableQtype =
    qtype === TYPES.A || qtype === TYPES.AAAA || qtype === TYPES.HTTPS;
  if (rawSpecialHit !== null && isSpecialHitDisabled(rawSpecialHit, config)) {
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
  const specialHit = rawSpecialHit;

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
    const earlyResult = await runWithAClassificationLock<DnsFlowResult | null>(
      classifyKey,
      async (setResolvedKind) => {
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

        const resolvedKind =
          res.ips.length === 0
            ? 'none'
            : classifyStage1(
                res.ips.map((item) => item.bytes),
                googleMode,
              );
        setResolvedKind(resolvedKind);
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(resolvedKind, config));
        writeCachedClassification(classifyKey, resolvedKind, execCtx);
        return null;
      },
    );
    if (earlyResult !== null) {
      return earlyResult;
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
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(detectedKind, config));
        } else {
          const existing = await readCachedClassification(classifyKey);
          if (existing !== null) {
            ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(existing, config));
          }
        }
      }
    } else if (googleMode !== null) {
      let existing = await readCachedClassification(classifyKey);
      if (existing === null) {
        await Promise.resolve();
        existing = await readCachedClassification(classifyKey);
      }

      if (existing !== null) {
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(existing, config));
      } else {
        const pending = getPendingClassification(classifyKey);
        if (pending !== undefined) {
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(await pending, config));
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
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(fallbackA.kind, config));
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
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(detectedKind, config));
        if (group !== 'none' && googleMode === null && ipv4Hints.length > 0 && ipv6Hints.length === 0) {
          v4Only = true;
        }
        stage1Ips = hintsToExtractedIps(qname, ipv4Hints, ipv6Hints);
      }
    } else {
      const echKind = googleMode === null ? classifyHttpsEchPublicName(echConfigs) : 'none';
      if (echKind !== 'none') {
        await cacheDetectedKindIfAbsent(classifyKey, echKind, execCtx);
        ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(echKind, config));
      } else {
        let cached = await readCachedClassification(classifyKey);
        if (cached === null) {
          await Promise.resolve();
          cached = await readCachedClassification(classifyKey);
        }

        if (cached !== null) {
          ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(cached, config));
        } else {
          const pending = getPendingClassification(classifyKey);
          if (pending !== undefined) {
            ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(await pending, config));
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
            ({ group, v4Only, googleMode: resolvedGoogleMode } = decodeEffectiveKind(fallbackA.kind, config));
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
        { preserveEmptyV6: false, h3Ipv6OnlyHint: false, echOverride: null },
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

    const addressSet = await resolveAddressSet({
      group,
      qname,
      v4Only,
      clientIP,
      clientEcsOptOut: clientReq.clientEcsOptOut,
      stage1Ips,
      config,
      env,
      execCtx,
      preferredDomainOverride,
    });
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
      {
        preserveEmptyV6: preserveGoogleAaaa,
        h3Ipv6OnlyHint,
        echOverride,
      },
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
