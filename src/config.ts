/**
 * 二开总配置入口：上游端点、超时、ECS 掩码、优选域名、Fastly POP 槽位与功能开关。
 *
 * - 手写域名规则位于 `src/rules/*`（`forced-ech.ts`、`meta.ts`、`local-reserved.ts`），不会被 `npm run sync-data` 覆盖。
 * - 自动同步数据位于 `src/data/*`（`cidrs.ts`、`google-proxy.ts`）。
 */

import {
  GOOGLE_DIRECT_DOMAINS,
  GOOGLE_RELAY_DOMAINS,
  YOUTUBE_GGC_DOMAINS,
  YOUTUBE_HYBRID_DOMAINS,
} from './data/google-proxy.js';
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
import { META_DOMAINS, META_ECS_GROUPS } from './rules/meta.js';
import type {
  CompiledCidrs,
  Env,
  PreferredDomainsConfig,
  SpecialDomainRule,
  UpstreamTarget,
  UpstreamsConfig,
  WorkerConfig,
} from './types.js';

export const UPSTREAMS: UpstreamsConfig = {
  primary: { name: 'google', url: 'https://dns.google/dns-query' },
  fallback: { name: 'quad9', url: 'https://dns12.quad9.net/dns-query' },
  meta: { name: 'google-dot', url: 'tls://8.8.8.8:853' },
  primaryGraceMs: 10,
  hardTimeoutMs: 2500,
};

export const ECS_PREFIX4 = 24;
export const ECS_PREFIX6 = 56;
export const PREFERRED_TIMEOUT_MS = 1500;
export const PROBE_TIMEOUT_MS = 2500;

/**
 * Precompiled RFC 6890 non-global bogon response CIDRs (leaving RFC 5737/3849
 * documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 unblocked).
 */
export const BLOCKED_CIDRS: CompiledCidrs = {
  v4: new Uint32Array([
    0x00000000, 0x00ffffff,
    0x0a000000, 0x0affffff,
    0x64400000, 0x647fffff,
    0x7f000000, 0x7fffffff,
    0xa9fe0000, 0xa9feffff,
    0xac100000, 0xac1fffff,
    0xc0a80000, 0xc0a8ffff,
    0xc6120000, 0xc613ffff,
    0xe0000000, 0xffffffff,
  ]),
  v6: [
    [0x0n, 0x1n],
    [0xffff00000000n, 0xffffffffffffn],
    [0xfc000000000000000000000000000000n, 0xfdffffffffffffffffffffffffffffffn],
    [0xfe800000000000000000000000000000n, 0xfebfffffffffffffffffffffffffffffn],
    [0xff000000000000000000000000000000n, 0xffffffffffffffffffffffffffffffffn],
  ],
};

// Re-export hand-maintained rule tables for backward compatibility.
export {
  FORCED_CF_DOMAINS,
  FORCED_CF_EXACT_DOMAINS,
  FORCED_CF_SUFFIX_DOMAINS,
  FORCED_ECH_RULES,
  FORCED_VRC_DOMAINS,
  META_DOMAINS,
  META_ECS_GROUPS,
  PIXIV_DOMAINS,
  TWITTER_MEDIA_DOMAINS,
  VERCEL_DOMAINS,
  X_DOMAINS,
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
};

export const DEFAULT_FASTLY_POP_BASES: readonly number[] = [0, 48, 80];

export const DEFAULT_CONFIG: WorkerConfig = {
  upstreams: UPSTREAMS,
  ecsPrefix4: ECS_PREFIX4,
  ecsPrefix6: ECS_PREFIX6,
  preferredTimeoutMs: PREFERRED_TIMEOUT_MS,
  probeTimeoutMs: PROBE_TIMEOUT_MS,
  allowPlaintextFallback: false,
  blockedCidrs: BLOCKED_CIDRS,
  specialDomains: SPECIAL_DOMAINS,
  metaEcsGroups: META_ECS_GROUPS,
  fastlyPopBases: DEFAULT_FASTLY_POP_BASES,
  preferredDomains: PREFERRED_DOMAINS,
};

function parseEnvUpstreamUrl(raw: string | undefined): string | null {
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
 * Apply runtime `PRIMARY_UPSTREAM` / `META_UPSTREAM` environment overrides onto `WorkerConfig`.
 */
export function applyEnvUpstreams(config: WorkerConfig, env?: Env): WorkerConfig {
  const primaryUrl = parseEnvUpstreamUrl(env?.PRIMARY_UPSTREAM);
  const metaUrl = parseEnvUpstreamUrl(env?.META_UPSTREAM);
  if (primaryUrl === null && metaUrl === null) {
    return config;
  }
  return {
    ...config,
    upstreams: {
      ...config.upstreams,
      ...(primaryUrl !== null ? { primary: { name: 'primary-env', url: primaryUrl } } : {}),
      ...(metaUrl !== null ? { meta: { name: 'meta-env', url: metaUrl } } : {}),
    },
  };
}

export interface ResolvedMetaUpstream {
  readonly target: UpstreamTarget;
  readonly allowPrimaryFallback: boolean;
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
