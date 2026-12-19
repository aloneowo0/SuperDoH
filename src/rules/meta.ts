/**
 * 手写二开 Meta 域名表、多区 ECS 组与四类角色承载/CDN 分片策略（不会被 `npm run sync-data` 覆盖）。
 */

import type { CompiledCidrs, MetaEcsGroup } from '../types.js';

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

export interface MetaResolutionPlan {
  readonly lookupDomain: string;
  readonly groupCidrs: CompiledCidrs | null;
  readonly ecsGroups: readonly MetaEcsGroup[];
  readonly allowStage1Fallback: boolean;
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
