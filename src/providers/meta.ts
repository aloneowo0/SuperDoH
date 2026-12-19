/**
 * Meta multi-region ECS batch optimization provider (with optional preferred-domain override).
 */

import { TYPES, normalizeDomainName } from '@superdoh/dns';
import { resolveMetaUpstream } from '../config.js';
import { META_CIDRS } from '../data/cidrs.js';
import { buildExplicitEcsQuery } from '../dns/edns.js';
import { getOrLoadCached } from '../infra/cache.js';
import { planMetaResolution } from '../rules/meta.js';
import type { AddressSet } from '../types.js';
import { queryBatchUpstream } from '../upstream/index.js';
import { resolvePreferredDomain } from './preferred.js';
import {
  OPT_CACHE_NAMESPACE,
  deserializeAddressSet,
  filterValidIpBytes,
  isValidAddressSet,
  resolveStage1FallbackWithLazyA,
  serializeAddressSet,
  type ProviderContext,
  type ProviderResolver,
} from './types.js';

const META_FRESH_TTL_MS = 1_200_000; // 20m
const META_STALE_TTL_MS = 14_400_000; // 4h
const META_MAX_CONCURRENT = 6;

async function resolveMetaMultiRegion(ctx: ProviderContext): Promise<AddressSet | null> {
  const { qname, v4Only, config, env, execCtx } = ctx;
  const normalizedQname = normalizeDomainName(qname);
  const plan = planMetaResolution(normalizedQname, config.metaEcsGroups, META_CIDRS);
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

  return resolveStage1FallbackWithLazyA('meta', ctx, normalizedQname, plan.groupCidrs === null);
}

export const metaProvider: ProviderResolver = (ctx) => {
  const preferredMeta =
    ctx.preferredDomainOverride && ctx.preferredDomainOverride.trim().length > 0
      ? ctx.preferredDomainOverride
      : ctx.config.preferredDomains.meta;
  if (preferredMeta && preferredMeta.trim().length > 0) {
    return resolvePreferredDomain('meta', preferredMeta, ctx);
  }
  return resolveMetaMultiRegion(ctx);
};
