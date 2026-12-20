/**
 * 二开总配置入口：统一汇总与 re-export 上游端点、超时、ECS 掩码、优选域名、Fastly POP 槽位与功能开关。
 *
 * - 底层默认值下沉至所属模块（`src/dns/edns.ts`、`src/upstream/race.ts`、`src/rules/fastly.ts`、`src/rules/meta.ts`），
 *   确保模块依赖严格保持无环 DAG（`config.ts` 只向上汇总，不被底层模块反向导入）。
 * - 全部手写域名与渠道优化规则集中位于 `src/rules/*`（不会被 `npm run sync-data` 覆盖）。
 * - 自动同步数据位于 `src/data/*`（`cidrs.ts`、`google-proxy.ts`）。
 */

import {
  GOOGLE_DIRECT_DOMAINS,
  GOOGLE_RELAY_DOMAINS,
  YOUTUBE_GGC_DOMAINS,
  YOUTUBE_HYBRID_DOMAINS,
} from './data/google-proxy.js';
import {
  CN_CARRIER_ECS_TABLE,
  parseEcsOverride,
  resolveEffectiveClientIp,
  type CarrierEcsTable,
  type CnCarrier,
} from './dns/ecs-override.js';
import { BLOCKED_CIDRS, ECS_PREFIX4, ECS_PREFIX6 } from './dns/edns.js';
import {
  DEFAULT_CN_REDIRECT_URL,
  isCnRedirectDomain,
  parseDns302,
} from './rules/cn-redirect.js';
import {
  DEFAULT_FASTLY_POP_BASES,
  DEFAULT_FASTLY_PREFERRED_DOMAIN,
  FASTLY_POP_CIDRS,
} from './rules/fastly.js';
import {
  FORCED_CF_DOMAINS,
  FORCED_CF_EXACT_DOMAINS,
  FORCED_CF_SUFFIX_DOMAINS,
  FORCED_ECH_RULES,
  FORCED_VRC_DOMAINS,
  PIXIV_DOMAINS,
  TWITTER_MEDIA_DOMAINS,
  VERCEL_DOMAINS,
  X_DOMAINS,
} from './rules/forced-ech.js';
import { ALL_OPTIMIZABLE_GROUPS } from './rules/index.js';
import {
  META_DOMAINS,
  META_ECS_GROUPS,
  parseEnvUpstreamUrl,
  resolveMetaUpstream,
  type ResolvedMetaUpstream,
} from './rules/meta.js';
import {
  CF_PASSTHROUGH_DOMAINS,
  isPassthroughDomain,
} from './rules/passthrough.js';
import type {
  DisableableGroup,
  EcsOverrideConfig,
  Env,
  PreferredDomainsConfig,
  SpecialDomainRule,
  WorkerConfig,
} from './types.js';
import { DEFAULT_HARD_TIMEOUT_MS, UPSTREAMS } from './upstream/index.js';

export const PREFERRED_TIMEOUT_MS = 1500;
export const PROBE_TIMEOUT_MS = DEFAULT_HARD_TIMEOUT_MS;

// Re-export defaults and hand-maintained rule tables for backward compatibility.
export {
  ALL_OPTIMIZABLE_GROUPS,
  BLOCKED_CIDRS,
  CF_PASSTHROUGH_DOMAINS,
  CN_CARRIER_ECS_TABLE,
  DEFAULT_CN_REDIRECT_URL,
  DEFAULT_FASTLY_POP_BASES,
  DEFAULT_FASTLY_PREFERRED_DOMAIN,
  ECS_PREFIX4,
  ECS_PREFIX6,
  FASTLY_POP_CIDRS,
  FORCED_CF_DOMAINS,
  FORCED_CF_EXACT_DOMAINS,
  FORCED_CF_SUFFIX_DOMAINS,
  FORCED_ECH_RULES,
  FORCED_VRC_DOMAINS,
  META_DOMAINS,
  META_ECS_GROUPS,
  PIXIV_DOMAINS,
  TWITTER_MEDIA_DOMAINS,
  UPSTREAMS,
  VERCEL_DOMAINS,
  X_DOMAINS,
  isCnRedirectDomain,
  isPassthroughDomain,
  parseDns302,
  parseEcsOverride,
  resolveEffectiveClientIp,
  resolveMetaUpstream,
  type CarrierEcsTable,
  type CnCarrier,
  type ResolvedMetaUpstream,
};

export const SPECIAL_DOMAINS: readonly SpecialDomainRule[] = [
  ...FORCED_ECH_RULES,
  { domains: META_DOMAINS, group: 'meta', v4Only: true },
  ...(YOUTUBE_GGC_DOMAINS.length > 0
    ? [
        {
          domains: YOUTUBE_GGC_DOMAINS,
          group: 'google' as const,
          v4Only: false,
          googleMode: 'ggc' as const,
        },
      ]
    : []),
  ...(YOUTUBE_HYBRID_DOMAINS.length > 0
    ? [
        {
          domains: YOUTUBE_HYBRID_DOMAINS,
          group: 'google' as const,
          v4Only: false,
          googleMode: 'hybrid' as const,
          alpn: ['h3', 'h2'],
        },
      ]
    : []),
  ...(GOOGLE_RELAY_DOMAINS.length > 0
    ? [
        {
          domains: GOOGLE_RELAY_DOMAINS,
          group: 'google' as const,
          v4Only: true,
          googleMode: 'relay' as const,
        },
      ]
    : []),
  ...(GOOGLE_DIRECT_DOMAINS.length > 0
    ? [
        {
          domains: GOOGLE_DIRECT_DOMAINS,
          group: 'google' as const,
          v4Only: false,
          googleMode: 'direct' as const,
        },
      ]
    : []),
];

export const PREFERRED_DOMAINS: PreferredDomainsConfig = {
  cf: 'cloudflare.182682.xyz',
  cft: 'worker.cloudfront.182682.xyz',
  vrc: 'worker.vercel.182682.xyz',
  fastly: DEFAULT_FASTLY_PREFERRED_DOMAIN,
};

export const DEFAULT_CONFIG: WorkerConfig = {
  upstreams: UPSTREAMS,
  ecsPrefix4: ECS_PREFIX4,
  ecsPrefix6: ECS_PREFIX6,
  preferredTimeoutMs: PREFERRED_TIMEOUT_MS,
  probeTimeoutMs: PROBE_TIMEOUT_MS,
  allowPlaintextFallback: false,
  blockedCidrs: BLOCKED_CIDRS,
  specialDomains: SPECIAL_DOMAINS,
  passthroughDomains: CF_PASSTHROUGH_DOMAINS,
  metaEcsGroups: META_ECS_GROUPS,
  fastlyPopBases: DEFAULT_FASTLY_POP_BASES,
  preferredDomains: PREFERRED_DOMAINS,
  dns302: true,
  cnRedirectUrl: DEFAULT_CN_REDIRECT_URL,
};

const DISABLED_GROUP_ALIASES: Record<string, DisableableGroup> = {
  cf: 'cf',
  cloudflare: 'cf',
  cft: 'cft',
  cloudfront: 'cft',
  vrc: 'vrc',
  vercel: 'vrc',
  meta: 'meta',
  google: 'google',
  fastly: 'fastly',
  forced: 'forced',
  'forced-ech': 'forced',
};

/**
 * Parse comma/whitespace-separated `DISABLE_GROUPS` tokens into a set of disabled policy groups:
 * 6 provider groups (`cf`/`cloudflare`, `cft`/`cloudfront`, `vrc`/`vercel`, `fastly`, `meta`, `google`),
 * 1 forced-ECH rescue table group (`forced`/`forced-ech`), or `all`/`*`.
 * Unknown tokens are silently ignored; returns `undefined` when empty.
 */
export function parseDisabledGroups(
  raw: string | undefined,
): ReadonlySet<DisableableGroup> | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length === 0) return undefined;

  const disabled = new Set<DisableableGroup>();
  for (const token of trimmed.split(/[\s,]+/)) {
    if (token.length === 0) continue;
    if (token === 'all' || token === '*') {
      for (let i = 0; i < ALL_OPTIMIZABLE_GROUPS.length; i++) {
        disabled.add(ALL_OPTIMIZABLE_GROUPS[i]!);
      }
      disabled.add('forced');
      continue;
    }
    const mapped = DISABLED_GROUP_ALIASES[token];
    if (mapped !== undefined) {
      disabled.add(mapped);
    }
  }
  return disabled.size > 0 ? disabled : undefined;
}

const MAX_ENV_CONFIG_CACHE_ENTRIES = 16;
const envConfigCache = new WeakMap<WorkerConfig, Map<string, WorkerConfig>>();

function isSameEcsOverride(
  a: EcsOverrideConfig | undefined,
  b: EcsOverrideConfig | undefined,
): boolean {
  if (a === b) return true;
  if (a === undefined || b === undefined) return false;
  if (a.mode !== b.mode) return false;
  if (a.mode === 'static' && b.mode === 'static') return a.ip === b.ip;
  return true;
}

/**
 * Apply runtime `PRIMARY_UPSTREAM`, `META_UPSTREAM`, `DISABLE_GROUPS`, `ECS_OVERRIDE`, and `DNS302`
 * environment overrides onto `WorkerConfig`, memoized per isolate and base config object.
 */
export function applyEnvConfig(config: WorkerConfig, env?: Env): WorkerConfig {
  const rawPrimary = env?.PRIMARY_UPSTREAM ?? '';
  const rawMeta = env?.META_UPSTREAM ?? '';
  const rawDisabled = env?.DISABLE_GROUPS ?? '';
  const rawEcsOverride = env?.ECS_OVERRIDE ?? '';
  const rawDns302 = String(env?.DNS302 ?? '');
  if (
    rawPrimary === '' &&
    rawMeta === '' &&
    rawDisabled === '' &&
    rawEcsOverride === '' &&
    rawDns302 === ''
  ) {
    return config;
  }

  const cacheKey = `${rawPrimary}\0${rawMeta}\0${rawDisabled}\0${rawEcsOverride}\0${rawDns302}`;
  let inner = envConfigCache.get(config);
  if (inner !== undefined) {
    const cached = inner.get(cacheKey);
    if (cached !== undefined) {
      return cached;
    }
  }

  const primaryUrl = parseEnvUpstreamUrl(env?.PRIMARY_UPSTREAM);
  const metaUrl = parseEnvUpstreamUrl(env?.META_UPSTREAM);
  const envDisabled = parseDisabledGroups(env?.DISABLE_GROUPS);
  const envEcsOverride = parseEcsOverride(env?.ECS_OVERRIDE);
  const envDns302 = parseDns302(env?.DNS302);

  let nextDisabled = config.disabledGroups;
  let disabledChanged = false;
  if (envDisabled !== undefined) {
    if (config.disabledGroups === undefined || config.disabledGroups.size === 0) {
      nextDisabled = envDisabled;
      disabledChanged = true;
    } else {
      const merged = new Set(config.disabledGroups);
      for (const group of envDisabled) {
        if (!merged.has(group)) {
          merged.add(group);
          disabledChanged = true;
        }
      }
      if (disabledChanged) {
        nextDisabled = merged;
      }
    }
  }

  const ecsOverrideChanged =
    envEcsOverride !== undefined && !isSameEcsOverride(config.ecsOverride, envEcsOverride);
  const dns302Changed = envDns302 !== undefined && envDns302 !== config.dns302;

  const result: WorkerConfig =
    primaryUrl === null &&
    metaUrl === null &&
    !disabledChanged &&
    !ecsOverrideChanged &&
    !dns302Changed
      ? config
      : {
          ...config,
          ...(primaryUrl !== null || metaUrl !== null
            ? {
                upstreams: {
                  ...config.upstreams,
                  ...(primaryUrl !== null
                    ? { primary: { name: 'primary-env', url: primaryUrl } }
                    : {}),
                  ...(metaUrl !== null ? { meta: { name: 'meta-env', url: metaUrl } } : {}),
                },
              }
            : {}),
          ...(disabledChanged ? { disabledGroups: nextDisabled } : {}),
          ...(ecsOverrideChanged ? { ecsOverride: envEcsOverride } : {}),
          ...(dns302Changed ? { dns302: envDns302 } : {}),
        };

  if (inner === undefined) {
    inner = new Map<string, WorkerConfig>();
    envConfigCache.set(config, inner);
  } else if (inner.size >= MAX_ENV_CONFIG_CACHE_ENTRIES) {
    inner.clear();
  }
  inner.set(cacheKey, result);
  return result;
}

export const applyEnvUpstreams = applyEnvConfig;
