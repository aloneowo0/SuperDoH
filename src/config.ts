/**
 * Pure static TypeScript Worker configuration and CN pipeline routing rules.
 */

import {
  GOOGLE_DIRECT_DOMAINS,
  GOOGLE_RELAY_DOMAINS,
  YOUTUBE_GGC_DOMAINS,
  YOUTUBE_HYBRID_DOMAINS,
} from './data/google-proxy.js';
import type {
  CompiledCidrs,
  MetaEcsGroup,
  PreferredDomainsConfig,
  SpecialDomainRule,
  UpstreamsConfig,
  WorkerConfig,
} from './types.js';

export const UPSTREAMS: UpstreamsConfig = {
  primary: { name: 'google', url: 'https://dns.google/dns-query' },
  fallback: { name: 'quad9', url: 'https://dns12.quad9.net/dns-query' },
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
  'atmeta.com',
  'facebook.net',
  'fb.me',
  'm.me',
  'wa.me',
  'fb.gg',
  'fb.watch',
  'meta.ai',
  'oculuscdn.com',
  'metaquest.com',
];

export const SPECIAL_DOMAINS: readonly SpecialDomainRule[] = [
  {
    domains: ['x.com'],
    group: 'cf',
    v4Only: true,
    preferredDomain: 'icook.tw',
  },
  {
    domains: ['twimg.com', 't.co', 'twitter.com'],
    group: 'cf',
    v4Only: true,
    preferredDomain: 'cloudflare.182682.xyz',
    alpn: ['h2'],
  },
  { domains: ['pixiv.net'], group: 'cf', v4Only: true, preferredDomain: 'icook.tw' },
  { domains: META_DOMAINS, group: 'meta', v4Only: false },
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

export const META_ECS_GROUPS: readonly MetaEcsGroup[] = [
  { label: 'kr-kt', subnet: '168.126.63.0', v4: true, v6: true },
  { label: 'jp-iij', subnet: '210.130.1.0', v4: true, v6: false },
  { label: 'us-sjc', subnet: '208.67.222.0', v4: true, v6: true },
  { label: 'de-fra', subnet: '80.150.6.0', v4: true, v6: false },
];

export const PREFERRED_DOMAINS: PreferredDomainsConfig = {
  cf: 'cloudflare.182682.xyz',
  cft: 'worker.cloudfront.182682.xyz',
  vrc: 'worker.vercel.182682.xyz',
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
  metaEcsGroups: META_ECS_GROUPS,
  preferredDomains: PREFERRED_DOMAINS,
};
