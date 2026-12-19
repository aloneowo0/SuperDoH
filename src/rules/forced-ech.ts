/**
 * Hand-maintained forced-ECH routing rules for the CN DoH pipeline (`cf` and `vrc` groups).
 *
 * 手写二开强制 ECH 规则（不会被 `npm run sync-data` 覆盖）。
 *
 * Every entry here was verified by multi-hop redirect tracing + Stage-1 ECH deduplication:
 * - Suffix rules (`domain.tld`) are used ONLY where all core subdomains are CF/VRC ECH compatible.
 * - Exact-host rules (`=host.domain.tld`) are enforced wherever non-CF companion subdomains,
 *   Flexible-SSL redirect loops, or edge errors exist under the same root domain.
 */

import type { SpecialDomainRule } from '../types.js';

/**
 * X (Twitter) main domain rule. Kept separate with `alpn: undefined` (allows default h3/h2)
 * and `icook.tw` preferred CF routing.
 */
export const X_DOMAINS: readonly string[] = ['x.com'];

/**
 * Twitter / X media and legacy hostnames forced to `cf` over `h2` with `cloudflare.182682.xyz`.
 */
export const TWITTER_MEDIA_DOMAINS: readonly string[] = ['twimg.com', 't.co', 'twitter.com'];

/**
 * Pixiv & Pixiv-ecosystem forced CF+ECH domains.
 *
 * Companion exclusions (NEVER force to CF):
 * - `www.pixiv.co.jp`: corporate site; unblocked natively, TLS handshake fails on CF.
 * - `pixiv.me`: Flexible-SSL 301 self-redirect loop (`https://pixiv.me/* -> https://pixiv.me/*`).
 * - `fanbox.cc`, `booth.pm`, `vroid.com`: already return Stage-1 CF+ECH.
 */
export const PIXIV_DOMAINS: readonly string[] = [
  'pixiv.net',
  'pximg.net',
  '=downloads.fanbox.cc',
  '=s2.booth.pm',
];

/**
 * Verified suffix-safe CF+ECH root domains (all core subdomains verified CF+ECH compatible).
 */
export const FORCED_CF_SUFFIX_DOMAINS: readonly string[] = [
  'notion.com',
  'notion.so',
  'voanews.com',
  'ctinews.com',
  'unwire.hk',
];

/**
 * Verified exact-host CF+ECH domains (`=host`).
 *
 * Strictly exact-matched to guarantee 0% collateral damage to non-CF companion subdomains,
 * Flexible-SSL redirect loops, or Stage-1 ECH hosts:
 * - Notion: do NOT force `notionusercontent.com` / `attachment.notionusercontent.com` (CF 530/1016)
 *   or `www.notion-status.com` (Stage-1 Vercel ECH).
 * - VRChat: do NOT force `files.vrchat.cloud` (CloudFront) or `assets`/`status`/`feedback.vrchat.com` (421).
 * - E-Hentai / ExHentai: do NOT force `ehgt.org` / `ehtracker.org` (native CDN) or `exhentai.org` (cookie loop).
 * - Yahoo: do NOT force `yahoo.com`, `s.yimg.com`, `s1.yimg.com`, `guce.yahoo.com`, `consent.yahoo.com`, `hk.yahoo.com`.
 * - OKX: do NOT force `static.okx.com` (CF 530/1016) or `static.coinall.ltd` (CN Alibaba OSS).
 * - Upbit / Crypto: do NOT force `api.upbit.com` (530/1016), `static.upbit.com`, `kucoin.com` (CN geo-lock),
 *   `uniswap.org` / `app.uniswap.org` (1034/530), `www.bitmex.com` (530), `mexc.co` (530).
 * - Anthropic / Claude: do NOT force geo-locked `claude.ai`, `clau.de`, `www.claude.new`, `docs.anthropic.com`,
 *   or 403-forbidden `api.anthropic.com`, `antspace.dev`, `claude.app`, `claudestudio.com`, `www.claudeusercontent.com`.
 * - Reddit: do NOT force `www.redditstatic.com`, `i.redd.it`, `old.reddit.com`, `oauth.reddit.com`, `gql.reddit.com` (Fastly),
 *   or `reddit.com`, `www.reddit.com`, `preview.redd.it`, `v.redd.it` (CF edge only serves a legacy JS challenge shell; browser submit to origin `ue1-user.reddit.com` returns CF Error 520).
 * - Pixnet: do NOT force blog subdomains (`emkt`/`goris`/`lifeservice`/`luna777.pixnet.net`, HTTP downgrade loop).
 * - Overcast: do NOT force `www.overcast.fm` (HTTP downgrade loop).
 * - PTT: do NOT force `ptt.cc` (526).
 * - Flexible-SSL loop blacklist (NEVER add): `hex.pm`, `www.hex.pm`, `hexdocs.pm`, `repo.hex.pm`,
 *   `sstm.moe`, `t66y.com`, `yande.re`, `www.yande.re`, `files.yande.re`, `assets.yande.re`,
 *   `gdaily.org`, `mate-desktop.org`, `monocloud.me`, `www.monocloud.me`, `nat.moe`,
 *   `reabble.com`, `www.reabble.com`, `www.clashyun.com`, `www.coolaler.com`,
 *   `www.itemfix.com`, `www.mariadb.org`, `cmoney.tw`, `ceranetworks.com`, `pbxes.org`.
 */
export const FORCED_CF_EXACT_DOMAINS: readonly string[] = [
  // Notion companions
  '=img.notionusercontent.com',
  '=notion-status.com',

  // VRChat
  '=hello.vrchat.com',
  '=ask.vrchat.com',

  // GreasyFork & SleazyFork
  '=update.greasyfork.org',
  '=api.greasyfork.org',
  '=update.sleazyfork.org',

  // E-Hentai / ExHentai
  '=upld.e-hentai.org',
  '=api.e-hentai.org',
  '=repo.e-hentai.org',
  '=s.exhentai.org',

  // Yahoo
  '=www.yahoo.com',
  '=login.yahoo.com',
  '=mail.yahoo.com',
  '=finance.yahoo.com',
  '=sports.yahoo.com',

  // OKX
  '=okx.com',
  '=www.okx.com',
  '=app.okx.com',
  '=web3.okx.com',
  '=tr.okx.com',

  // Crypto / Web3
  '=www.gate.com',
  '=upbit.com',
  '=www.binance.com',
  '=bingx.com',
  '=www.bingx.com',
  '=portfolio.metamask.io',
  '=simpleswap.io',
  '=www.simpleswap.io',

  // Anthropic / Claude landing pages
  '=anthropic.com',
  '=www.anthropic.com',
  '=claude.com',
  '=claude.dev',
  '=www.claude.dev',
  '=claudeusercontent.com',

  // Developer Tools / AI / Infra
  '=ollama.com',
  '=registry.gitlab.com',
  '=jupyter.org',
  '=blog.jupyter.org',
  '=deno.com',
  '=deno.land',
  '=hiddify.com',
  '=ipfs.io',
  '=www.ipfs.io',
  '=dweb.link',
  '=about.ipfs.io',
  '=plannotator.ai',
  '=system76.com',
  '=www.system76.com',
  '=weblate.org',
  '=www.weblate.org',
  '=jsdelivr.net',
  '=ga.jspm.io',
  '=getsafety.com',
  '=www.getsafety.com',
  '=tweepml.org',
  '=www.tweepml.org',

  // Communities / Forums / Media / Games / ACG
  '=hostloc.com',
  '=www.hostloc.com',
  '=eyny.com',
  '=www.eyny.com',
  '=pixnet.net',
  '=www.pixnet.net',
  '=mingpao.com',
  '=fs.mingpao.com',
  '=radiko.jp',
  '=tanks.gg',
  '=taptap.io',
  '=overcast.fm',
  '=term.ptt.cc',
  '=minkch.com',
  '=www.minkch.com',
  '=yecl.net',
  '=www.yecl.net',
  '=duihua.org',
  '=www.duihua.org',
  '=freeoz.org',
  '=www.freeoz.org',
  '=iuhrdf.org',
  '=www.iuhrdf.org',
  '=wealth.com.tw',
  '=www.wealth.com.tw',
  '=rocmgov.org',
  '=sankakucomplex.com',
  '=chan.sankakucomplex.com',
  '=s.sankakucomplex.com',
  '=ask.com',
  '=dolf.org.hk',
  '=free.bg',
  '=gettyimages.hk',
  '=gnci.org.hk',
  '=www.gnci.org.hk',
  '=gongm.in',
  '=img.ly',
  '=inherit.live',
  '=lematin.ch',
  '=www.lematin.ch',
  '=li.taipei',
  '=liberal.org.hk',
  '=logos.com.hk',
  '=open.firstory.me',
  '=pcij.org',
  '=talkai.info',
  '=theprint.in',
  '=wufi.org.tw',
  '=www.socrec.org',
  '=www.soulogic.com',
  '=www.weebly.com',
  '=zim.vn',
];

/**
 * Combined newly audited CF forced-ECH domain patterns (suffix-safe roots + exact hosts).
 */
export const FORCED_CF_DOMAINS: readonly string[] = [
  ...FORCED_CF_SUFFIX_DOMAINS,
  ...FORCED_CF_EXACT_DOMAINS,
];

/**
 * Core Vercel platform domains forced to `vrc` over `h2`.
 */
export const VERCEL_DOMAINS: readonly string[] = ['vercel.app', 'vercel.com', 'vercel-dns.com'];

/**
 * Additional verified third-party Vercel-hosted domains without Stage-1 `VRC_CIDRS` / ECH.
 */
export const FORCED_VRC_DOMAINS: readonly string[] = ['ddex.io', '=kards.com'];

/**
 * Ordered forced-ECH special domain routing rules (`cf` and `vrc` groups).
 */
export const FORCED_ECH_RULES: readonly SpecialDomainRule[] = [
  {
    domains: X_DOMAINS,
    group: 'cf',
    v4Only: true,
    preferredDomain: 'icook.tw',
    forced: true,
  },
  {
    domains: TWITTER_MEDIA_DOMAINS,
    group: 'cf',
    v4Only: true,
    preferredDomain: 'cloudflare.182682.xyz',
    alpn: ['h2'],
    forced: true,
  },
  {
    domains: PIXIV_DOMAINS,
    group: 'cf',
    v4Only: true,
    preferredDomain: 'icook.tw',
    forced: true,
  },
  {
    domains: FORCED_CF_DOMAINS,
    group: 'cf',
    v4Only: true,
    forced: true,
  },
  {
    domains: VERCEL_DOMAINS,
    group: 'vrc',
    v4Only: true,
    alpn: ['h2'],
  },
  {
    domains: FORCED_VRC_DOMAINS,
    group: 'vrc',
    v4Only: true,
    alpn: ['h2'],
    forced: true,
  },
];
