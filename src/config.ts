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
  { name: 'cloudflare', url: 'https://cloudflare-dns.com/dns-query', ecs: false, domestic: false },
];

export const ECS_PREFIX4 = 24;
export const ECS_PREFIX6 = 56;
export const ECS_PROTECT_MS = 20;
export const HARD_TIMEOUT_MS = 800;
export const PREFERRED_TIMEOUT_MS = 300;

/** Precompiled blocked response CIDRs: 0.0.0.0/32, 127.0.0.0/8, ::/128, ::1/128. */
export const BLOCKED_CIDRS: CompiledCidrs = {
  v4: new Uint32Array([0x00000000, 0x00000000, 0x7f000000, 0x7fffffff]),
  v6: [[0x0n, 0x1n]],
};

export const META_DOMAINS: readonly string[] = [
  'facebook.com',
  'fbcdn.net',
  'instagram.com',
  'cdninstagram.com',
  'messenger.com',
  'whatsapp.com',
  'whatsapp.net',
  'threads.net',
  'meta.com',
  'oculus.com',
  'fbsbx.com',
  'thefacebook.com',
  'connect.facebook.net',
  'fb.com',
];

export const META_STATIC_EXACT: Readonly<Record<string, readonly string[]>> = {
  'facebook.com': ['57.144.44.1'],
  'www.facebook.com': ['57.144.44.1'],
  'm.facebook.com': ['57.144.44.1'],
  'b-graph.facebook.com': ['57.144.44.1'],
  'fbsbx.com': ['57.144.44.1'],
  'instagram.com': ['57.144.44.34'],
  'www.instagram.com': ['57.144.44.34'],
  'i.instagram.com': ['57.144.44.192'],
  'lookaside.facebook.com': ['57.144.44.128'],
  'connect.facebook.net': ['57.144.44.128'],
  'graph.facebook.com': ['157.240.31.16'],
  'edge-mqtt.facebook.com': ['157.240.31.7'],
  'messenger.com': ['57.144.44.141'],
  'www.messenger.com': ['57.144.44.141'],
  'threads.net': ['57.144.44.192'],
  'www.threads.net': ['57.144.44.192'],
  'meta.com': ['57.144.44.141'],
  'whatsapp.com': ['57.144.45.32'],
  'web.whatsapp.com': ['57.144.45.32'],
  'oculus.com': ['57.144.45.141'],
  'thefacebook.com': ['57.144.44.141'],
};

export const META_STATIC_WILD: readonly StaticAddressRule[] = [
  { domains: ['fbcdn.net'], ips: ['57.144.44.128'] },
  { domains: ['xx.fbcdn.net'], ips: ['57.144.44.128'] },
  { domains: ['cdninstagram.com'], ips: ['57.144.44.192'] },
  { domains: ['facebook.com'], ips: ['57.144.44.141'] },
  { domains: ['fb.com'], ips: ['57.144.44.141'] },
  { domains: ['whatsapp.com'], ips: ['57.144.45.32'] },
  { domains: ['whatsapp.net'], ips: ['57.144.45.32'] },
  { domains: ['fbsbx.com'], ips: ['57.144.44.128'] },
];

export const META_ECH_PROBE_TARGETS: readonly EchProbeTarget[] = [
  { hostname: '57.144.44.128', serverName: 'scontent.xx.fbcdn.net' },
  { hostname: '57.144.44.1', serverName: 'scontent.xx.fbcdn.net' },
  { hostname: 'scontent.xx.fbcdn.net', serverName: 'scontent.xx.fbcdn.net' },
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
      kind: 'preferred',
      domain: 'cf.090227.xyz',
      verifyCidrs: CF_CIDRS,
      ttl: 60,
    },
    ech: {
      kind: 'dns',
      domain: 'cloudflare-ech.com',
      stripCname: false,
    },
  },
  {
    id: 'meta',
    regions: ['CN'],
    match: { domains: META_DOMAINS, cidrs: META_CIDRS },
    blockIpv6: true,
    address: {
      kind: 'static',
      mode: 'merge-cidr',
      exactRules: META_STATIC_EXACT,
      rules: META_STATIC_WILD,
      allowedCidrs: META_CIDRS,
      maxIps: 4,
      ttl: 300,
    },
    ech: {
      kind: 'tls-probe',
      targets: META_ECH_PROBE_TARGETS,
      stripCname: true,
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
    address: {
      kind: 'preferred',
      domain: 'cf.090227.xyz',
      verifyCidrs: CF_CIDRS,
      ttl: 60,
    },
    ech: {
      kind: 'dns',
      domain: 'cloudflare-ech.com',
      stripCname: false,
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
