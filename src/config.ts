/**
 * Pure static TypeScript Worker configuration and declarative ServiceProfile rules.
 */

import { CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS } from './data/cidrs.js';
import { GOOGLE_MATCH_DOMAINS, GOOGLE_PROXY_RULES } from './data/google-proxy.js';
import type {
  CompiledCidrs,
  EchProbeTarget,
  ServiceProfile,
  StaticAddressRule,
  UpstreamEndpoint,
  WorkerConfig,
} from './types.js';

export const UPSTREAMS: readonly UpstreamEndpoint[] = [
  { name: 'google', url: 'https://dns.google/dns-query', ecs: true, domestic: false },
  { name: 'opendns', url: 'https://dns.opendns.com/dns-query', ecs: false, domestic: false },
];

export const ECS_PREFIX4 = 24;
export const ECS_PREFIX6 = 56;
export const ECS_PROTECT_MS = 60;
export const HARD_TIMEOUT_MS = 2500;
export const PREFERRED_TIMEOUT_MS = 1500;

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

export const CF_PREFERRED_IPS = [
  '104.18.33.47',
  '104.19.54.28',
  '198.41.192.1',
  '172.64.153.208',
] as const;

const META_IG_IPS = [
  '57.144.20.35',
  '31.13.89.174',
  '157.240.26.174',
  '57.144.202.35',
] as const;
const META_FB_IPS = ['163.70.151.35', '157.240.209.35', '157.240.241.35'] as const;

export const META_STATIC_EXACT: Readonly<Record<string, readonly string[]>> = {
  'instagram.com': META_IG_IPS,
  'www.instagram.com': META_IG_IPS,
  'i.instagram.com': META_IG_IPS,
  'edge-chat.instagram.com': META_FB_IPS,
  'edge-chat-latest.instagram.com': META_FB_IPS,
  'cdninstagram.com': META_IG_IPS,
  'instagr.am': META_IG_IPS,
  'ig.me': META_IG_IPS,
  'threads.net': META_IG_IPS,
  'www.threads.net': META_IG_IPS,
  'threads.com': META_IG_IPS,
  'www.threads.com': META_IG_IPS,
  'facebook.com': META_FB_IPS,
  'www.facebook.com': META_FB_IPS,
  'm.facebook.com': META_FB_IPS,
  'b-graph.facebook.com': META_FB_IPS,
  'fbsbx.com': META_FB_IPS,
  'lookaside.facebook.com': META_FB_IPS,
  'connect.facebook.net': META_FB_IPS,
  'graph.facebook.com': META_FB_IPS,
  'edge-mqtt.facebook.com': META_FB_IPS,
  'messenger.com': META_FB_IPS,
  'www.messenger.com': META_FB_IPS,
  'meta.com': META_FB_IPS,
  'whatsapp.com': META_FB_IPS,
  'web.whatsapp.com': META_FB_IPS,
  'oculus.com': META_FB_IPS,
  'thefacebook.com': META_FB_IPS,
  'fb.com': META_FB_IPS,
};

export const META_STATIC_WILD: readonly StaticAddressRule[] = [
  {
    domains: [
      'instagram.com',
      'cdninstagram.com',
      'instagr.am',
      'ig.me',
      'threads.net',
      'threads.com',
    ],
    ips: META_IG_IPS,
  },
  {
    domains: [
      'facebook.com',
      'fbcdn.net',
      'xx.fbcdn.net',
      'fb.com',
      'fbsbx.com',
      'connect.facebook.net',
      'thefacebook.com',
      'messenger.com',
      'whatsapp.com',
      'whatsapp.net',
      'meta.com',
      'oculus.com',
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
    ],
    ips: META_FB_IPS,
  },
  { domains: ['*'], ips: META_FB_IPS },
];

export const META_ECH_PROBE_TARGETS: readonly EchProbeTarget[] = [
  { hostname: '163.70.151.35', serverName: 'www.meta.com' },
  { hostname: '157.240.241.35', serverName: 'www.meta.com' },
  { hostname: '157.240.209.35', serverName: 'www.meta.com' },
];

export const REMAP_DOMAINS: readonly string[] = [
  'twimg.com',
  'twitter.com',
  'x.com',
  't.co',
  'pixiv.net',
];

export const SERVICE_PROFILES: readonly ServiceProfile[] = [
  {
    id: 'cf-remap',
    regions: ['CN'],
    match: { domains: REMAP_DOMAINS },
    blockIpv6: true,
    address: {
      kind: 'static',
      mode: 'replace',
      rules: [{ domains: ['*'], ips: CF_PREFERRED_IPS }],
      ttl: 300,
    },
    ech: {
      kind: 'dns',
      domain: 'cloudflare-ech.com',
      stripCname: true,
      stripHints: true,
      defaultAlpn: ['h2'],
    },
  },
  {
    id: 'meta',
    regions: ['CN'],
    match: { domains: META_DOMAINS, cidrs: META_CIDRS },
    blockIpv6: true,
    address: {
      kind: 'static',
      mode: 'replace',
      exactRules: META_STATIC_EXACT,
      rules: META_STATIC_WILD,
      ttl: 300,
    },
    ech: {
      kind: 'tls-probe',
      targets: META_ECH_PROBE_TARGETS,
      stripCname: true,
      defaultAlpn: ['h2'],
      preferredPublicNames: ['ech-public.atmeta.com'],
    },
  },
  {
    id: 'google',
    regions: ['CN'],
    match: { domains: GOOGLE_MATCH_DOMAINS },
    address: {
      kind: 'static',
      mode: 'prepend',
      rules: GOOGLE_PROXY_RULES,
      ttl: 300,
    },
  },
  {
    id: 'cf',
    regions: ['CN'],
    match: { cidrs: CF_CIDRS },
    blockIpv6: true,
    address: {
      kind: 'static',
      mode: 'replace',
      rules: [{ domains: ['*'], ips: CF_PREFERRED_IPS }],
      ttl: 300,
    },
    ech: {
      kind: 'dns',
      domain: 'cloudflare-ech.com',
      stripCname: true,
      stripHints: true,
      defaultAlpn: ['h2'],
    },
  },
  {
    id: 'cft',
    regions: ['CN'],
    match: { cidrs: CFT_CIDRS },
    address: {
      kind: 'preferred',
      domain: 'worker.cloudfront.182682.xyz',
      verifyCidrs: CFT_CIDRS,
      ttl: 60,
    },
  },
  {
    id: 'vrc',
    regions: ['CN'],
    match: { cidrs: VRC_CIDRS },
    address: {
      kind: 'preferred',
      domain: 'worker.vercel.182682.xyz',
      verifyCidrs: VRC_CIDRS,
      ttl: 60,
    },
  },
];

export const DEFAULT_CONFIG: WorkerConfig = {
  upstreams: UPSTREAMS,
  ecsPrefix4: ECS_PREFIX4,
  ecsPrefix6: ECS_PREFIX6,
  ecsProtectMs: ECS_PROTECT_MS,
  hardTimeoutMs: HARD_TIMEOUT_MS,
  preferredTimeoutMs: PREFERRED_TIMEOUT_MS,
  blockedCidrs: BLOCKED_CIDRS,
  profiles: SERVICE_PROFILES,
};
