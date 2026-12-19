/**
 * Google Cealing-Host proxy optimization provider and YouTube GGC IPv6/H3 flow.
 */

import { TYPES, ip, normalizeDomainName } from '@superdoh/dns';
import { GOOGLE_PROXY_RULES } from '../data/google-proxy.js';
import {
  buildIpResponseWire,
  buildNoEcsQuery,
  bytesToHex,
  computeClientEcsKey,
} from '../dns/edns.js';
import {
  alignPassthroughWire,
  buildH3Ipv6HttpsWire,
  buildUpstreamFailureResult,
  safeHttpsAnswerCount,
} from '../dns/rewrite.js';
import { getOrLoadCached } from '../infra/cache.js';
import { matchCompiledBytes } from '../infra/cidr.js';
import type {
  AddressSet,
  DnsFlowResult,
  Env,
  ParsedBinaryDohRequest,
  WorkerConfig,
} from '../types.js';
import { queryPrimaryFallback } from '../upstream/index.js';
import {
  OPT_CACHE_NAMESPACE,
  buildClientEcsQuery,
  deserializeAddressSet,
  extractValidRecordTtl,
  filterValidIpBytes,
  serializeAddressSet,
  type ProviderContext,
  type ProviderResolver,
} from './types.js';

const GOOGLE_FRESH_TTL_MS = 600_000; // 10m
const GOOGLE_STALE_TTL_MS = 7_200_000; // 2h

type GoogleHostnameMode = 'both' | 'v4' | 'v6';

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

async function resolveGoogleProxyHostname(
  hostname: string,
  mode: GoogleHostnameMode,
  ctx: ProviderContext,
): Promise<{ readonly v4: readonly Uint8Array[]; readonly v6: readonly Uint8Array[] }> {
  const { clientIP, clientEcsOptOut, config, env, execCtx } = ctx;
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
  const key = bytesToHex(bytes);
  if (!seen.has(key)) {
    seen.add(key);
    out.push(bytes);
  }
}

async function collectGoogleTargets(
  targets: readonly string[],
  mode: GoogleHostnameMode,
  ctx: ProviderContext,
  seen4: Set<string>,
  v4: Uint8Array[],
  seen6: Set<string>,
  v6: Uint8Array[],
): Promise<void> {
  const allowV4 = mode !== 'v6';
  const allowV6 = mode !== 'v4';

  for (let i = 0; i < targets.length; i++) {
    const target = targets[i]!;
    const literalBytes = ip.parseBytes(target);
    if (literalBytes !== null) {
      if (!matchCompiledBytes(literalBytes, ctx.config.blockedCidrs)) {
        if (allowV4 && literalBytes.byteLength === 4) {
          pushUniqueBytes(literalBytes, seen4, v4);
        } else if (allowV6 && literalBytes.byteLength === 16) {
          pushUniqueBytes(literalBytes, seen6, v6);
        }
      }
      continue;
    }

    const resolved = await resolveGoogleProxyHostname(target, mode, ctx);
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

export const googleProvider: ProviderResolver = async (ctx) => {
  const normalizedQname = normalizeDomainName(ctx.qname);
  const rule = GOOGLE_PROXY_RULES.find((entry) =>
    entry.domains.some((pattern) => matchesRulePattern(normalizedQname, pattern)),
  );
  if (!rule) return null;

  const effectiveV4Only = ctx.v4Only || rule.v4Only === true;
  const v4: Uint8Array[] = [];
  const v6: Uint8Array[] = [];
  const seen4 = new Set<string>();
  const seen6 = new Set<string>();

  if (rule.v6Ips && rule.v6Ips.length > 0) {
    await collectGoogleTargets(rule.ips, 'v4', ctx, seen4, v4, seen6, v6);
    if (!effectiveV4Only) {
      await collectGoogleTargets(rule.v6Ips, 'v6', ctx, seen4, v4, seen6, v6);
    }
  } else {
    await collectGoogleTargets(
      rule.ips,
      effectiveV4Only ? 'v4' : 'both',
      ctx,
      seen4,
      v4,
      seen6,
      v6,
    );
  }

  if (v4.length === 0 && v6.length === 0) {
    return null;
  }

  return { v4, v6: effectiveV4Only ? [] : v6, ttl: 600 };
};

/**
 * Resolve YouTube GGC domains (`googlevideo.com`, `c.youtube.com`) over IPv6 + HTTP/3 (`h3`):
 * - `A`: empty `NOERROR` (0 upstream queries) to avoid GFW-blackholed GGC IPv4s.
 * - `AAAA` / `HTTPS`: upstream `AAAA` without ECS (`buildNoEcsQuery`) so CN ECS never steers
 *   to domestic non-YouTube GGC edges, flattening CNAMEs onto `qname` and synthesizing `h3,h2` `ipv6hint`.
 */
export async function resolveYoutubeGgcFlow(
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
