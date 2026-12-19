/**
 * Preferred-domain IP optimization provider (`cf`, `cft`, `vrc`, and optional overrides).
 */

import { TYPES, normalizeDomainName } from '@superdoh/dns';
import { computeClientEcsKey } from '../dns/edns.js';
import { getOrLoadCached } from '../infra/cache.js';
import type { AddressSet } from '../types.js';
import { queryPrimaryFallback } from '../upstream/index.js';
import {
  OPT_CACHE_NAMESPACE,
  buildClientEcsQuery,
  cidrsForGroup,
  clampSeconds,
  deserializeAddressSet,
  extractValidRecordTtl,
  filterValidIpBytes,
  isValidAddressSet,
  resolveStage1FallbackWithLazyA,
  serializeAddressSet,
  type OptimizableGroup,
  type ProviderContext,
  type ProviderResolver,
} from './types.js';

const PREFERRED_MIN_TTL_S = 180; // 3m
const PREFERRED_MAX_TTL_S = 1800; // 30m
const PREFERRED_STALE_TTL_MS = 14_400_000; // 4h

export async function resolvePreferredDomain(
  group: Exclude<OptimizableGroup, 'google'>,
  preferredDomain: string,
  ctx: ProviderContext,
): Promise<AddressSet | null> {
  const { v4Only, clientIP, clientEcsOptOut, config, env, execCtx } = ctx;
  const normalizedDomain = normalizeDomainName(preferredDomain);
  const ecsKey = computeClientEcsKey(
    clientIP,
    clientEcsOptOut,
    config.ecsPrefix4,
    config.ecsPrefix6,
  );
  const cacheKey = `${group}:${normalizedDomain}:v4=${v4Only ? 1 : 0}:ecs=${ecsKey}`;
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
      const q6Wire = v4Only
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
        v6: v4Only ? [] : v6,
        ttl,
      };

      if (!isValidAddressSet(value, v4Only)) {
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

  return resolveStage1FallbackWithLazyA(group, ctx);
}

export function createPreferredProvider(group: 'cf' | 'cft' | 'vrc'): ProviderResolver {
  return (ctx) => {
    const preferredDomain =
      ctx.preferredDomainOverride && ctx.preferredDomainOverride.trim().length > 0
        ? ctx.preferredDomainOverride
        : ctx.config.preferredDomains[group];
    return resolvePreferredDomain(group, preferredDomain, ctx);
  };
}
