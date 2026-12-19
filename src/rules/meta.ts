/**
 * 手写二开 Meta 域名表、多区 ECS 组、四类角色承载/CDN 分片策略、上游解析与多区并发优化规则（不会被 `npm run sync-data` 覆盖）。
 */

import { TYPES, normalizeDomainName } from '@superdoh/dns';
import { META_CIDRS } from '../data/cidrs.js';
import { buildExplicitEcsQuery } from '../dns/edns.js';
import { getOrLoadCached } from '../infra/cache.js';
import type {
  AddressSet,
  CompiledCidrs,
  Env,
  MetaEcsGroup,
  UpstreamTarget,
  WorkerConfig,
} from '../types.js';
import { UPSTREAMS, queryBatchUpstream } from '../upstream/index.js';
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

export const META_DOMAINS: readonly string[] = [
  'facebook.com',
  'fbcdn.net',
  'instagram.com',
  'cdninstagram.com',
  'instagr.am',
  'ig.me',
  'messenger.com',
  'whatsapp.com',
  'whatsapp.net',
  'threads.net',
  'threads.com',
  'meta.com',
  'oculus.com',
  'fbsbx.com',
  'thefacebook.com',
  'connect.facebook.net',
  'fb.com',
  'fb.me',
  'm.me',
  'wa.me',
  'fb.gg',
  'fb.watch',
  'meta.ai',
  'oculuscdn.com',
  'metacareers.com',
  'workplace.com',
];

export const META_ECS_GROUPS: readonly MetaEcsGroup[] = [
  { label: 'jp-iij', subnet: '210.130.1.0', v4: true, v6: true },
  { label: 'kr-kt', subnet: '168.126.63.0', v4: true, v6: true },
  { label: 'hk-hkt', subnet: '218.102.0.0', v4: true, v6: true },
  { label: 'us-sjc', subnet: '208.67.222.0', v4: true, v6: true },
];

const META_SHARD_WHATSAPP_RE = /^media-[^.]+\.cdn\.whatsapp\.net$/;
const META_FBCDN_USER_MEDIA_LABEL_RE =
  /^(?:scontent|video|external|z-m-scontent|z-p\d+-scontent)(?:-|$)/;
const META_ROLE1_IG_WEB_HOSTS = new Set(['instagram.com', 'www.instagram.com', 'm.instagram.com']);
const META_ROLE3_EXCLUDED_LABELS = new Set(['hk-hkt', 'us-sjc']);
const META_ROLE3_EXCLUDED_SUBNETS = new Set(['218.102.0.0', '208.67.222.0']);

const META_FRESH_TTL_MS = 1_200_000; // 20m
const META_STALE_TTL_MS = 14_400_000; // 4h
const META_MAX_CONCURRENT = 6;

export interface MetaResolutionPlan {
  readonly lookupDomain: string;
  readonly groupCidrs: CompiledCidrs | null;
  readonly ecsGroups: readonly MetaEcsGroup[];
  readonly allowStage1Fallback: boolean;
}

export interface ResolvedMetaUpstream {
  readonly target: UpstreamTarget;
  readonly allowPrimaryFallback: boolean;
}

export function parseEnvUpstreamUrl(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  try {
    const proto = new URL(trimmed).protocol.toLowerCase();
    if (proto === 'https:' || proto === 'tcp:' || proto === 'tls:' || proto === 'dot:') {
      return trimmed;
    }
  } catch {
    // Ignore malformed environment upstream URLs.
  }
  return null;
}

/**
 * Resolve the effective upstream target for Meta multi-region ECS lookups:
 * 1. Explicit `env.META_UPSTREAM`
 * 2. Explicit `env.PRIMARY_UPSTREAM` (keeps custom DoH or Socket primary without bypassing)
 * 3. Custom programmatic `config.upstreams.primary` when `meta` wasn't separately customized
 * 4. Default `config.upstreams.meta` (`tls://8.8.8.8:853`) with HTTP primary fallback on socket failure
 */
export function resolveMetaUpstream(config: WorkerConfig, env?: Env): ResolvedMetaUpstream {
  const envMetaUrl = parseEnvUpstreamUrl(env?.META_UPSTREAM);
  if (envMetaUrl !== null) {
    return {
      target: { name: 'meta-env', url: envMetaUrl },
      allowPrimaryFallback: false,
    };
  }

  const envPrimaryUrl = parseEnvUpstreamUrl(env?.PRIMARY_UPSTREAM);
  if (envPrimaryUrl !== null) {
    return {
      target: { name: 'primary-env', url: envPrimaryUrl },
      allowPrimaryFallback: false,
    };
  }

  const defaultMetaUrl = UPSTREAMS.meta?.url;
  const metaTarget = config.upstreams.meta;

  if (
    config.upstreams.primary.url !== UPSTREAMS.primary.url &&
    (metaTarget === undefined || metaTarget.url === defaultMetaUrl)
  ) {
    return {
      target: config.upstreams.primary,
      allowPrimaryFallback: false,
    };
  }

  if (metaTarget !== undefined) {
    return {
      target: metaTarget,
      allowPrimaryFallback: metaTarget.url === defaultMetaUrl,
    };
  }

  return {
    target: config.upstreams.primary,
    allowPrimaryFallback: false,
  };
}

function matchesDomainSuffix(normalizedQname: string, rootDomain: string): boolean {
  return normalizedQname === rootDomain || normalizedQname.endsWith(`.${rootDomain}`);
}

/**
 * FNA (Facebook Network Appliance) edge caches run inside third-party ISP networks
 * outside `META_CIDRS`, so only `blockedCidrs` bogon/private filtering applies to them.
 */
export function isMetaFnaDomain(normalizedQname: string): boolean {
  return matchesDomainSuffix(normalizedQname, 'fna.fbcdn.net');
}

export function isMetaFbcdnUserMediaDomain(normalizedQname: string): boolean {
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
export function planMetaResolution(
  normalizedQname: string,
  metaEcsGroups: readonly MetaEcsGroup[],
  metaCidrs: CompiledCidrs,
): MetaResolutionPlan {
  if (isMetaFnaDomain(normalizedQname)) {
    return {
      lookupDomain: normalizedQname,
      groupCidrs: null,
      ecsGroups: metaEcsGroups,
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
      groupCidrs: metaCidrs,
      ecsGroups: metaEcsGroups,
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
      groupCidrs: metaCidrs,
      ecsGroups: metaEcsGroups,
      allowStage1Fallback: false,
    };
  }

  if (isMetaFbcdnUserMediaDomain(normalizedQname)) {
    const filtered = metaEcsGroups.filter(
      (g) => !META_ROLE3_EXCLUDED_LABELS.has(g.label) && !META_ROLE3_EXCLUDED_SUBNETS.has(g.subnet),
    );
    return {
      lookupDomain: 'video.xx.fbcdn.net',
      groupCidrs: metaCidrs,
      ecsGroups: filtered.length > 0 ? filtered : metaEcsGroups,
      allowStage1Fallback: false,
    };
  }

  return {
    lookupDomain: 'star-mini.c10r.facebook.com',
    groupCidrs: metaCidrs,
    ecsGroups: metaEcsGroups,
    allowStage1Fallback: false,
  };
}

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
