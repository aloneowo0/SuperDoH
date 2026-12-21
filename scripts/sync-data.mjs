#!/usr/bin/env node
/**
 * On-demand offline data sync for SuperDoH.
 *
 * Fetches Loyalsoldier GeoIP text lists, Cealing-Host Google rules, and
 * Loyalsoldier domain-list-custom default dns302 domains, precompiles sorted
 * disjoint CIDR intervals, and writes:
 *   - src/data/cidrs.ts
 *   - src/data/google-proxy.ts
 *   - src/data/dns302-domains.ts
 *
 * Supports `--proxy <url>` or HTTPS_PROXY / HTTP_PROXY / ALL_PROXY via
 * built-in `node:http` CONNECT tunneling + `node:https` (zero dependencies).
 */

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

export const DEFAULT_GEOIP_URL =
  'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/';
export const DEFAULT_CEALING_URL =
  'https://gitlab.com/SpaceTimee/Cealing-Host/raw/main/Cealing-Host.json';
export const DEFAULT_DNS302_DOMAINS_URL =
  'https://raw.githubusercontent.com/Loyalsoldier/domain-list-custom/release/cn.txt';

/**
 * Default ccTLD / IDN TLDs whose entire zone is included in the default `dns302`
 * offline domain set (for `.cn`, `.中国`, `.中國`, `.政务`, `.网络`, `.公司`).
 */
export const DNS302_DIRECT_TLDS = Object.freeze([
  'cn',
  'xn--fiqs8s',
  'xn--fiqz9s',
  'xn--zfr164b',
  'xn--io0a7i',
  'xn--55qx5d',
]);

const DNS302_DIRECT_TLDS_SET = new Set(DNS302_DIRECT_TLDS);

const DNS302_DOMAIN_DISALLOWED_ATTRS = new Set(['ads', 'telemetry', '!cn']);

const OVERSEAS_SHARED_CDN_SUFFIXES = Object.freeze([
  'cloudflare.net',
  'cloudflare.com',
  'akamaized.net',
  'akamai.net',
  'akadns.net',
  'cloudfront.net',
  'fastly.net',
  'vercel.app',
  'workers.dev',
  'pages.dev',
]);

const OVERSEAS_SHARED_CDN_SET = new Set(OVERSEAS_SHARED_CDN_SUFFIXES);

const DOMAIN_FORMAT_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/;

export const GEOIP_FILES = Object.freeze({
  CF: 'cloudflare.txt',
  CFT: 'cloudfront.txt',
  META: 'facebook.txt',
  CN: 'cn.txt',
});

export const VERCEL_CIDRS = Object.freeze([
  '143.13.0.0/16',
  '155.121.0.0/16',
  '198.169.1.0/24',
  '198.169.2.0/24',
  '216.150.1.0/24',
  '216.150.16.0/24',
  '216.198.79.0/24',
  '216.230.84.0/24',
  '216.230.86.0/24',
  '64.239.109.0/24',
  '64.239.123.0/24',
  '64.29.17.0/24',
  '66.33.60.0/24',
  '76.76.21.0/24',
]);

export const FASTLY_SOURCE_CIDRS = Object.freeze([
  '146.75.0.0/16',
  '151.101.0.0/16',
  '199.232.0.0/16',
  '2a04:4e42::/32',
]);

const MAX_IPV6 = (1n << 128n) - 1n;
const MAX_REDIRECTS = 5;
const DEFAULT_TIMEOUT_MS = 15_000;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

// ── CIDR Parsing & Interval Compilation ─────────────────────────────────────

function parseIpv4ToUint32(ip) {
  const trimmed = ip.trim();
  if (!trimmed) return null;
  const parts = trimmed.split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

function parseHextetList(part, allowEmbeddedIpv4) {
  if (part.length === 0) return [];
  const pieces = part.split(':');
  const out = [];
  for (let i = 0; i < pieces.length; i++) {
    const piece = pieces[i];
    if (!piece) return null;
    if (allowEmbeddedIpv4 && i === pieces.length - 1 && piece.includes('.')) {
      const v4 = parseIpv4ToUint32(piece);
      if (v4 === null) return null;
      out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(piece)) return null;
    out.push(parseInt(piece, 16));
  }
  return out;
}

function parseIpv6ToBigInt(ip) {
  const trimmed = ip.trim();
  if (trimmed.length < 2) return null;
  const doubleColon = trimmed.indexOf('::');
  let groups;
  if (doubleColon !== -1) {
    if (trimmed.indexOf('::', doubleColon + 2) !== -1) return null;
    const left = parseHextetList(trimmed.slice(0, doubleColon), false);
    if (left === null) return null;
    const right = parseHextetList(trimmed.slice(doubleColon + 2), true);
    if (right === null) return null;
    const fill = 8 - left.length - right.length;
    if (fill < 1) return null;
    groups = [...left, ...new Array(fill).fill(0), ...right];
  } else {
    groups = parseHextetList(trimmed, true);
    if (groups === null || groups.length !== 8) return null;
  }
  let res = 0n;
  for (let i = 0; i < 8; i++) {
    res = (res << 16n) | BigInt(groups[i]);
  }
  return res;
}

function parsePrefixLength(raw, maxBits) {
  if (!/^\d{1,3}$/.test(raw)) return null;
  if (raw.length > 1 && raw.startsWith('0')) return null;
  const val = Number(raw);
  return val <= maxBits ? val : null;
}

/**
 * Compile a list of IPv4/IPv6 CIDR strings into sorted, merged, disjoint intervals.
 * @param {readonly string[]} cidrList
 * @returns {{ v4Pairs: number[], v6Pairs: [bigint, bigint][] }}
 */
export function compileCidrIntervals(cidrList) {
  const rawV4 = [];
  const rawV6 = [];

  for (const entry of cidrList) {
    if (typeof entry !== 'string') continue;
    const cidr = entry.trim();
    if (!cidr || cidr.startsWith('#')) continue;

    const slashIdx = cidr.indexOf('/');
    if (slashIdx <= 0 || cidr.indexOf('/', slashIdx + 1) !== -1) continue;

    const ipPart = cidr.slice(0, slashIdx);
    const prefixPart = cidr.slice(slashIdx + 1);

    if (ipPart.includes(':')) {
      const bits = parsePrefixLength(prefixPart, 128);
      if (bits === null) continue;
      const ipBn = parseIpv6ToBigInt(ipPart);
      if (ipBn === null) continue;

      let start;
      let end;
      if (bits === 0) {
        start = 0n;
        end = MAX_IPV6;
      } else if (bits === 128) {
        start = ipBn;
        end = ipBn;
      } else {
        const hostMask = (1n << BigInt(128 - bits)) - 1n;
        const netMask = MAX_IPV6 ^ hostMask;
        start = ipBn & netMask;
        end = start | hostMask;
      }
      rawV6.push([start, end]);
    } else {
      const bits = parsePrefixLength(prefixPart, 32);
      if (bits === null) continue;
      const ipNum = parseIpv4ToUint32(ipPart);
      if (ipNum === null) continue;

      let start;
      let end;
      if (bits === 0) {
        start = 0;
        end = 0xffffffff;
      } else if (bits === 32) {
        start = ipNum;
        end = ipNum;
      } else {
        const mask = (0xffffffff << (32 - bits)) >>> 0;
        const hostMask = ~mask >>> 0;
        start = (ipNum & mask) >>> 0;
        end = (start | hostMask) >>> 0;
      }
      rawV4.push([start, end]);
    }
  }

  const v4Pairs = [];
  if (rawV4.length > 0) {
    rawV4.sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1]));
    let curStart = rawV4[0][0];
    let curEnd = rawV4[0][1];
    for (let i = 1; i < rawV4.length; i++) {
      const [s, e] = rawV4[i];
      if (s <= curEnd + 1) {
        if (e > curEnd) curEnd = e;
      } else {
        v4Pairs.push(curStart, curEnd);
        curStart = s;
        curEnd = e;
      }
    }
    v4Pairs.push(curStart, curEnd);
  }

  const v6Pairs = [];
  if (rawV6.length > 0) {
    rawV6.sort((a, b) =>
      a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0,
    );
    let curStart = rawV6[0][0];
    let curEnd = rawV6[0][1];
    for (let i = 1; i < rawV6.length; i++) {
      const [s, e] = rawV6[i];
      if (s <= curEnd + 1n) {
        if (e > curEnd) curEnd = e;
      } else {
        v6Pairs.push([curStart, curEnd]);
        curStart = s;
        curEnd = e;
      }
    }
    v6Pairs.push([curStart, curEnd]);
  }

  return { v4Pairs, v6Pairs };
}

// ── Code Generation ─────────────────────────────────────────────────────────

function formatV4Block(v4Pairs) {
  if (v4Pairs.length === 0) return 'new Uint32Array(0)';
  const tokens = v4Pairs.map((n) => `0x${(n >>> 0).toString(16)}`);
  const lines = [];
  for (let i = 0; i < tokens.length; i += 8) {
    lines.push(`    ${tokens.slice(i, i + 8).join(', ')},`);
  }
  return `new Uint32Array([\n${lines.join('\n')}\n  ])`;
}

function formatV6Block(v6Pairs) {
  if (v6Pairs.length === 0) return '[]';
  const lines = v6Pairs.map(
    ([s, e]) => `    [0x${s.toString(16)}n, 0x${e.toString(16)}n],`,
  );
  return `[\n${lines.join('\n')}\n  ]`;
}

function normalizeCompiledEntry(entry) {
  if (!entry) return { v4Pairs: [], v6Pairs: [] };
  if (Array.isArray(entry)) return compileCidrIntervals(entry);
  return entry;
}

/**
 * Generate `src/data/cidrs.ts` source code from CIDR lists or precompiled intervals.
 * @param {{ CF?: readonly string[] | { v4Pairs: number[], v6Pairs: [bigint, bigint][] }, CFT?: any, META?: any, VRC?: any, FASTLY?: any, CN?: any }} cidrsByKey
 * @returns {string}
 */
export function generateCidrsTs(cidrsByKey) {
  const cf = normalizeCompiledEntry(cidrsByKey.CF);
  const cft = normalizeCompiledEntry(cidrsByKey.CFT);
  const meta = normalizeCompiledEntry(cidrsByKey.META);
  const vrc = normalizeCompiledEntry(cidrsByKey.VRC ?? VERCEL_CIDRS);
  const fastly = normalizeCompiledEntry(cidrsByKey.FASTLY ?? FASTLY_SOURCE_CIDRS);
  const cn = normalizeCompiledEntry(cidrsByKey.CN);

  const sections = [
    ['CF_CIDRS', cf],
    ['CFT_CIDRS', cft],
    ['META_CIDRS', meta],
    ['VRC_CIDRS', vrc],
    ['FASTLY_CIDRS', fastly],
    ['CN_CIDRS', cn],
  ];

  const blocks = sections.map(
    ([name, compiled]) =>
      `export const ${name}: CompiledCidrs = {\n  v4: ${formatV4Block(compiled.v4Pairs)},\n  v6: ${formatV6Block(compiled.v6Pairs)},\n};`,
  );

  return `/**
 * Precompiled GeoIP and CDN CIDR interval constants.
 * Generated on demand by scripts/sync-data.mjs — committed for zero-network builds.
 */

import type { CompiledCidrs } from '../types.js';

${blocks.join('\n\n')}
`;
}

/**
 * YouTube GGC media cache domains resolved strictly over IPv6 + HTTP/3 (`h3`) without ECS
 * (returning empty `A` so browsers never hit GFW-blackholed overseas GGC IPv4s or broken CN caches).
 */
export const YOUTUBE_GGC_DOMAINS = Object.freeze([
  'googlevideo.com',
  'c.youtube.com',
]);

/**
 * Active-standby supplementary IPv4 relay pool prepended ahead of upstream Cealing relay IPs.
 * Shared identically by `YOUTUBE_HYBRID_DOMAINS` and `GOOGLE_RELAY_DOMAINS` so browsers pick the
 * same primary IP across Google/Gemini/YouTube for HTTP/2 Connection Coalescing.
 */
export const GOOGLE_RELAY_SUPPLEMENT_IPS = Object.freeze([
  '8.137.102.117',
]);

/**
 * YouTube web, API, thumbnail, avatar, and IPv4-TLS-dropped Google/shortlink GFE domains
 * supporting hybrid dual-stack routing:
 * `A` -> IPv4 relay (`8.137.102.117`, `47.102.115.14`), `AAAA` -> clean GFE IPv6 (`google.spacetime.cc.cd`),
 * and `HTTPS(65)` -> `1 . alpn="h3,h2" ipv6hint=<v6>` (no `ipv4hint`).
 */
export const YOUTUBE_HYBRID_DOMAINS = Object.freeze([
  'youtube.com',
  'youtube.com.hk',
  'youtube.com.tw',
  'youtube-nocookie.com',
  'youtubei.googleapis.com',
  'i.ytimg.com',
  'ytimg.l.google.com',
  'yt3.ggpht.com',
  'youtu.be',
  'yt.be',
  'g.co',
  'goo.gl',
  'gcr.io',
  'web.dev',
  'translate.goog',
  'usercontent.goog',
  'pki.goog',
]);

/**
 * Empirically verified Google domains whose TLS SNI is reset by GFW (`ECONNRESET`
 * on both IPv4 & IPv6) or geo-restricted on CN client IPs — routed to the IPv4 relay (`v4Only: true`)
 * so they neither fail Happy Eyeballs over IPv6 nor trigger GFW residual IP blackholing on GFE IPs.
 * Prefix `=` denotes exact-only match (leaving subdomains to `GOOGLE_DIRECT_SUPPLEMENTS`).
 */
export const GOOGLE_RELAY_SUPPLEMENTS = Object.freeze([
  // Exact-only apexes (bare apex SNI-blocked; subdomains like www.google.com.hk / scholar.google.com unblocked)
  '=google.com',
  '=google.com.hk',

  // SNI-blocked Google Search, Account & Workspace entrypoints
  'www.google.com',
  'encrypted.google.com',
  'suggestqueries.google.com',
  'accounts.google.com',
  'mail.google.com',
  'gmail.com',
  'drive.google.com',
  'docs.google.com',
  'sites.google.com',
  'groups.google.com',
  'plus.google.com',
  'earth.google.com',
  'play.google.com',
  'scholar.l.google.com',
  'pki-goog.l.google.com',

  // SNI-blocked foreign Search & Scholar ccTLDs
  'google.co.jp',
  'google.com.tw',
  'google.com.sg',
  'google.co.kr',
  'google.co.uk',
  'google.de',
  'google.fr',
  'google.ca',
  'google.com.au',
  'google.ru',
  'google.co.in',
  'google.com.br',
  'google.com.my',
  'google.com.ph',
  'google.com.vn',
  'google.co.th',
  'google.co.id',
  'scholar.google.com.tw',
  'scholar.google.co.jp',

  // SNI-blocked other Google platforms
  'dns.google',
  'webcache.googleusercontent.com',
  'appspot.com',
  'blogger.com',
  'blogspot.com',
  'blogspot.hk',
  'blogspot.jp',
  'blogspot.tw',
  'tenor.com',
  'waze.com',
  'panoramio.com',

  // Google AI / Gemini / AI Studio / NotebookLM CN geo-restricted domains
  'gemini.google.com',
  'gemini.google',
  'bard.google.com',
  'geminiweb-pa.clients6.google.com',
  'geminiweb-pa.clients.google.com',
  'aistudio.google.com',
  'makersuite.google.com',
  'alkalimakersuite-pa.clients6.google.com',
  'alkalicore-pa.clients6.google.com',
  'webchannel-alkalimakersuite-pa.clients6.google.com',
  'appsgenaiserver-pa.clients6.google.com',
  'appsgenaiserver-pa.clients.google.com',
  'appsgenaiserver-pa.googleapis.com',
  'generativelanguage.googleapis.com',
  'geller-pa.googleapis.com',
  'proactivebackend-pa.googleapis.com',
  'robinfrontend-pa.googleapis.com',
  'aisandbox-pa.googleapis.com',
  'notebooklm.google.com',
  'notebook.google.com',
  'notebooklm.google',
  'notebook.google',
  'notebooklm-pa.googleapis.com',
  'notebooklm.googleapis.com',
  'labstailwind.pa.googleapis.com',
  'jules.google.com',
  'jules.google',
  'labs.google.com',
  'labs.google',
  'flow.google.com',
  'flow.google',
  'opal.google.com',
  'ai.google.dev',
  'ai.studio',
  'cloudaicompanion.googleapis.com',
  'cloudcode-pa.googleapis.com',
  'daily-cloudcode-pa.googleapis.com',
  'aicode.googleapis.com',
  'aida.googleapis.com',
]);

/**
 * Empirically verified SNI-unblocked Google GFE domains (`v4Only: false`, preserving dual-stack `AAAA`).
 * Strictly excludes non-GFE third-party CDN domains (`go.dev`, `flutter.dev`, `pub.dev`, `kaggle.com`,
 * `firebaseapp.com`, `web.app`, `blog.google`, `edgedl.me.gvt1.com`) and `.cn` domains.
 */
export const GOOGLE_DIRECT_SUPPLEMENTS = Object.freeze([
  // Core Google GFE zones (evaluated after GOOGLE_RELAY_DOMAINS)
  'google.com',
  'google.com.hk',
  'gstatic.com',
  'googleapis.com',
  'googleusercontent.com',

  // SNI-unblocked YouTube static shards & country portals
  'ytimg.com',
  'ggpht.com',
  'youtubekids.com',
  'youtubegaming.com',
  'youtubeeducation.com',
  'withyoutube.com',
  'youtube.co.jp',
  'youtube.co.uk',
  'youtube.ca',
  'youtube.de',
  'xn--ngstr-lra8j.com',

  // SNI-unblocked Google GFE developer, cloud & infrastructure domains
  'android.com',
  'googlesource.com',
  'chromium.org',
  'chrome.com',
  'golang.org',
  'pkg.dev',
  'tensorflow.org',
  'bazel.build',
  'run.app',
  'g.dev',
  'domains.google',
  'research.google',
  'about.google',
  'recaptcha.net',
  'redirector.gvt1.com',
  'gvt2.com',
  'doubleclick.net',
  'googletagmanager.com',
  'google-analytics.com',
  'googlesyndication.com',
  'googleadservices.com',
]);

function isExcludedYoutubeDomain(pattern) {
  const clean = pattern.startsWith('=') ? pattern.slice(1) : pattern;
  for (const d of YOUTUBE_GGC_DOMAINS) {
    if (clean === d || clean.endsWith(`.${d}`)) return true;
  }
  for (const d of YOUTUBE_HYBRID_DOMAINS) {
    if (clean === d || clean.endsWith(`.${d}`)) return true;
  }
  return false;
}

/**
 * Extract and merge Google / YouTube proxy rules from Cealing-Host JSON data.
 * @param {unknown} data
 * @returns {Array<{ domains: string[], ips: string[], v6Ips?: string[] | undefined, v4Only: boolean, h3Ipv6OnlyHint?: boolean | undefined }>}
 */
export function extractCealingGoogleRules(data) {
  if (!Array.isArray(data)) return [];

  const googleKeys = [
    'google',
    'youtube',
    'gstatic',
    'youtu.be',
    'ggpht',
    'blogger',
    'blogspot',
    'googleapis',
    'googlevideo',
    'android.com',
    'googleadservices',
    'gemini',
  ];

  const entries = [];
  for (const row of data) {
    if (!Array.isArray(row)) continue;
    const domains = Array.isArray(row[0]) ? row[0] : [];
    const sni = String(row[1] || '').trim();
    const ip = String(row[2] || '').trim();
    if (!ip || ip.startsWith('[')) continue;

    const isGoogle = domains.some((d) => {
      const clean = String(d).replace(/[#$^*]/g, '').toLowerCase();
      return googleKeys.some((gk) => clean.includes(gk));
    });
    if (!isGoogle) continue;

    const matchPatterns = [];
    for (const d of domains) {
      const str = String(d);
      if (str.startsWith('^')) continue;
      const clean = str
        .replace(/[#$]/g, '')
        .replace(/\*/g, '')
        .replace(/^\.+/, '')
        .trim()
        .toLowerCase();
      // Skip bare TLD tokens without a dot (e.g. `#*google*` -> `google`) that would break non-GFE `.google` certs.
      if (clean && clean.includes('.')) {
        matchPatterns.push(clean);
      }
    }
    if (matchPatterns.length > 0) {
      entries.push({ ips: [ip], sni: sni || null, match: matchPatterns });
    }
  }

  if (entries.length === 0) return [];

  const merged = [];
  const seen = new Map();
  for (const entry of entries) {
    const mKey = `${JSON.stringify(entry.ips)}|${entry.sni || ''}`;
    const existingIdx = seen.get(mKey);
    if (existingIdx !== undefined) {
      merged[existingIdx].match = merged[existingIdx].match.concat(entry.match);
    } else {
      seen.set(mKey, merged.length);
      merged.push(entry);
    }
  }

  const relayEntry = merged.find((entry) => entry.sni !== 'g.cn');
  if (relayEntry) {
    relayEntry.ips = Array.from(new Set([...GOOGLE_RELAY_SUPPLEMENT_IPS, ...relayEntry.ips]));
    relayEntry.match = relayEntry.match
      .filter((d) => !isExcludedYoutubeDomain(d))
      .concat(GOOGLE_RELAY_SUPPLEMENTS);
  }

  const relaySuffixExclude = new Set(
    relayEntry
      ? relayEntry.match.filter((d) => !d.startsWith('='))
      : [],
  );

  for (const entry of merged) {
    if (entry.sni === 'g.cn') {
      const filtered = entry.match.filter(
        (d) => !relaySuffixExclude.has(d) && !isExcludedYoutubeDomain(d),
      );
      entry.match = filtered.concat(
        GOOGLE_DIRECT_SUPPLEMENTS.filter(
          (d) => !relaySuffixExclude.has(d) && !isExcludedYoutubeDomain(d),
        ),
      );
      break;
    }
  }

  const rules = merged.map((entry) => ({
    domains: Array.from(new Set(entry.match)),
    ips: entry.ips,
    v4Only: entry.sni !== 'g.cn',
  }));

  // Relay (`v4Only: true`) rules MUST precede broader direct GFE (`v4Only: false`) suffix rules.
  rules.sort((a, b) => Number(b.v4Only) - Number(a.v4Only));

  // YouTube hybrid dual-stack H3 rule sits at the TOP of GOOGLE_PROXY_RULES ahead of relay/direct rules.
  if (relayEntry) {
    rules.unshift({
      domains: [...YOUTUBE_HYBRID_DOMAINS],
      ips: [...relayEntry.ips],
      v6Ips: ['google.spacetime.cc.cd'],
      v4Only: false,
      h3Ipv6OnlyHint: true,
    });
  }

  return rules;
}

function formatTsString(str) {
  return `'${String(str).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

function formatDomainArrayLines(domains, indent = '  ') {
  const lines = [];
  for (let i = 0; i < domains.length; i += 4) {
    lines.push(`${indent}${domains.slice(i, i + 4).map(formatTsString).join(', ')},`);
  }
  return lines.join('\n');
}

/**
 * Generate `src/data/google-proxy.ts` source code from extracted Google proxy rules.
 * @param {readonly { domains: readonly string[], ips: readonly string[], v6Ips?: readonly string[] | undefined, v4Only?: boolean | undefined, h3Ipv6OnlyHint?: boolean | undefined }[]} rules
 * @returns {string}
 */
export function generateGoogleProxyTs(rules) {
  const relayDomains = [];
  const seenRelay = new Set();
  const directDomains = [];
  const seenDirect = new Set();
  const uniqueDomains = [];
  const seenDomains = new Set();

  for (const rule of rules) {
    const isHybrid =
      rule.h3Ipv6OnlyHint === true || (Array.isArray(rule.v6Ips) && rule.v6Ips.length > 0);
    const isRelay = !isHybrid && rule.v4Only === true;
    for (const d of rule.domains) {
      if (isRelay) {
        if (!seenRelay.has(d)) {
          seenRelay.add(d);
          relayDomains.push(d);
        }
      } else if (!isHybrid && !seenDirect.has(d)) {
        seenDirect.add(d);
        directDomains.push(d);
      }
      if (!seenDomains.has(d)) {
        seenDomains.add(d);
        uniqueDomains.push(d);
      }
    }
  }

  const ruleBlocks = rules.map((rule) => {
    const domainsStr = rule.domains.map(formatTsString).join(', ');
    const ipsStr = rule.ips.map(formatTsString).join(', ');
    const v6IpsField =
      Array.isArray(rule.v6Ips) && rule.v6Ips.length > 0
        ? `\n    v6Ips: [${rule.v6Ips.map(formatTsString).join(', ')}],`
        : '';
    const v4OnlyField =
      typeof rule.v4Only === 'boolean' ? `\n    v4Only: ${rule.v4Only},` : '';
    const h3HintField =
      typeof rule.h3Ipv6OnlyHint === 'boolean'
        ? `\n    h3Ipv6OnlyHint: ${rule.h3Ipv6OnlyHint},`
        : '';
    return `  {\n    domains: [${domainsStr}],\n    ips: [${ipsStr}],${v6IpsField}${v4OnlyField}${h3HintField}\n  },`;
  });

  const ggcBlock =
    YOUTUBE_GGC_DOMAINS.length > 0
      ? `[\n${formatDomainArrayLines(YOUTUBE_GGC_DOMAINS)}\n]`
      : '[]';
  const hybridBlock =
    YOUTUBE_HYBRID_DOMAINS.length > 0
      ? `[\n${formatDomainArrayLines(YOUTUBE_HYBRID_DOMAINS)}\n]`
      : '[]';
  const relayBlock =
    relayDomains.length > 0
      ? `[\n${formatDomainArrayLines(relayDomains)}\n]`
      : '[]';
  const directBlock =
    directDomains.length > 0
      ? `[\n${formatDomainArrayLines(directDomains)}\n]`
      : '[]';
  const matchBlock =
    uniqueDomains.length > 0
      ? `[\n${formatDomainArrayLines(uniqueDomains)}\n]`
      : '[]';

  return `/**
 * Precompiled Cealing-Host Google & YouTube proxy routing rules.
 * Generated on demand by scripts/sync-data.mjs — committed for zero-network builds.
 */

import type { GoogleProxyRule } from '../types.js';

export const YOUTUBE_GGC_DOMAINS: readonly string[] = ${ggcBlock};

export const YOUTUBE_HYBRID_DOMAINS: readonly string[] = ${hybridBlock};

export const GOOGLE_RELAY_DOMAINS: readonly string[] = ${relayBlock};

export const GOOGLE_DIRECT_DOMAINS: readonly string[] = ${directBlock};

export const GOOGLE_PROXY_RULES: readonly GoogleProxyRule[] = [
${ruleBlocks.join('\n')}
];

export const GOOGLE_MATCH_DOMAINS: readonly string[] = ${matchBlock};
`;
}

// ── CN Domains Extraction & Code Generation ─────────────────────────────────

function isValidAsciiDomain(domain) {
  if (!domain || domain.length > 253) return false;
  if (!DOMAIN_FORMAT_RE.test(domain)) return false;
  const labels = domain.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (label.startsWith('-') || label.endsWith('-')) return false;
  }
  return true;
}

function hasDirectDns302Tld(domain) {
  const lastDot = domain.lastIndexOf('.');
  const tld = lastDot === -1 ? domain : domain.slice(lastDot + 1);
  return DNS302_DIRECT_TLDS_SET.has(tld);
}

function matchesSuffixSet(domain, suffixSet, includeSelf) {
  let start = includeSelf ? 0 : domain.indexOf('.') + 1;
  if (start < 0 || (!includeSelf && start === 0)) return false;
  while (start < domain.length) {
    if (suffixSet.has(domain.slice(start))) return true;
    const nextDot = domain.indexOf('.', start);
    if (nextDot === -1) break;
    start = nextDot + 1;
  }
  return false;
}

/**
 * Parse and fold `Loyalsoldier/domain-list-custom` `release/cn.txt` rules into
 * deduplicated, parent-folded suffix and exact domain arrays for the default
 * `dns302` offline dataset.
 * @param {string} rawText
 * @returns {{ tlds: string[], suffixes: string[], exact: string[] }}
 */
export function extractDns302Domains(rawText) {
  if (typeof rawText !== 'string' || rawText.length === 0) {
    return { tlds: [...DNS302_DIRECT_TLDS], suffixes: [], exact: [] };
  }

  const candidateSuffixes = new Set();
  const candidateExact = new Set();

  for (const rawLine of rawText.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    // Strip inline comments separated by whitespace.
    const commentIdx = line.search(/\s+#/);
    if (commentIdx !== -1) {
      line = line.slice(0, commentIdx).trim();
      if (!line) continue;
    }

    // Split optional `:@attr` attribute tags (e.g. `domain:example.com:@ads`).
    const parts = line.split(':@');
    const headRaw = parts[0].trim();
    let skipByAttr = false;
    for (let i = 1; i < parts.length; i++) {
      const attr = parts[i].trim().toLowerCase().replace(/^@+/, '');
      if (DNS302_DOMAIN_DISALLOWED_ATTRS.has(attr)) {
        skipByAttr = true;
        break;
      }
    }
    if (skipByAttr) continue;

    // Also handle whitespace-separated v2fly `@attr` tokens just in case.
    const headTokens = headRaw.split(/\s+/);
    let ruleBody = headTokens[0];
    for (let i = 1; i < headTokens.length; i++) {
      const tok = headTokens[i].trim().toLowerCase();
      if (tok.startsWith('@')) {
        const attr = tok.slice(1);
        if (DNS302_DOMAIN_DISALLOWED_ATTRS.has(attr)) {
          skipByAttr = true;
          break;
        }
      }
    }
    if (skipByAttr || !ruleBody) continue;

    let isFull = false;
    let domainPart = ruleBody;
    const colonIdx = ruleBody.indexOf(':');
    if (colonIdx !== -1) {
      const prefix = ruleBody.slice(0, colonIdx).toLowerCase();
      if (prefix === 'regexp' || prefix === 'keyword') continue;
      if (prefix === 'full') {
        isFull = true;
        domainPart = ruleBody.slice(colonIdx + 1);
      } else if (prefix === 'domain') {
        isFull = false;
        domainPart = ruleBody.slice(colonIdx + 1);
      } else {
        continue;
      }
    }

    const domain = domainPart.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
    if (!isValidAsciiDomain(domain)) continue;

    // Single-label TLDs: only keep those already covered by DNS302_DIRECT_TLDS (and skip adding them twice).
    if (!domain.includes('.')) {
      continue;
    }

    // Already covered by DNS302_DIRECT_TLDS or hosted under overseas multi-tenant shared CDN roots.
    if (hasDirectDns302Tld(domain)) continue;
    if (matchesSuffixSet(domain, OVERSEAS_SHARED_CDN_SET, true)) continue;

    if (isFull) {
      candidateExact.add(domain);
    } else {
      candidateSuffixes.add(domain);
    }
  }

  // Parent-suffix folding: remove any suffix covered by a shorter parent suffix.
  const foldedSuffixSet = new Set();
  for (const suffix of candidateSuffixes) {
    if (!matchesSuffixSet(suffix, candidateSuffixes, false)) {
      foldedSuffixSet.add(suffix);
    }
  }

  const suffixes = Array.from(foldedSuffixSet).sort();

  const exact = [];
  for (const host of candidateExact) {
    if (!matchesSuffixSet(host, foldedSuffixSet, true)) {
      exact.push(host);
    }
  }
  exact.sort();

  return {
    tlds: [...DNS302_DIRECT_TLDS],
    suffixes,
    exact,
  };
}

/**
 * Generate `src/data/dns302-domains.ts` using a single newline-delimited blob for suffixes
 * to minimize V8 AST parsing cost during Worker cold starts.
 * @param {{ tlds: readonly string[], suffixes: readonly string[], exact: readonly string[] }} extracted
 * @returns {string}
 */
export function generateDns302DomainsTs(extracted) {
  const tlds = extracted.tlds ?? DNS302_DIRECT_TLDS;
  const suffixes = extracted.suffixes ?? [];
  const exact = extracted.exact ?? [];

  const tldsBlock = `[\n${tlds.map((t) => `  ${formatTsString(t)},`).join('\n')}\n]`;
  const exactBlock =
    exact.length > 0
      ? `[\n${formatDomainArrayLines(exact)}\n]`
      : '[]';
  const escapedBlob = suffixes
    .join('\n')
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\$\{/g, '\\${');

  return `/**
 * Default offline-synced domain lists for the dns302 zero-subrequest HTTP 302 redirection module.
 * Generated on demand by scripts/sync-data.mjs — committed for zero-network builds.
 * Source: Loyalsoldier/domain-list-custom release/cn.txt (MIT).
 * To add rules for other countries/regions, extend DNS302_RULES in src/rules/dns302.ts.
 */

export const DNS302_DIRECT_TLDS: readonly string[] = ${tldsBlock};

export const DNS302_EXACT_DOMAINS: readonly string[] = ${exactBlock};

export const DNS302_SUFFIX_BLOB: string = \`${escapedBlob}\`;
`;
}

// ── HTTP / HTTPS Fetch with CONNECT Proxy & Redirect Following ──────────────

function singleFetchRequest(urlStr, proxyUrlStr, timeoutMs) {
  return new Promise((resolve, reject) => {
    const target = new URL(urlStr);
    const isHttps = target.protocol === 'https:';
    if (!isHttps && target.protocol !== 'http:') {
      reject(new Error(`Unsupported protocol: ${target.protocol}`));
      return;
    }

    let proxy = null;
    if (proxyUrlStr) {
      proxy = new URL(proxyUrlStr);
      if (proxy.protocol !== 'http:' && proxy.protocol !== 'https:') {
        reject(new Error(`Unsupported proxy protocol: ${proxy.protocol}`));
        return;
      }
    }

    let settled = false;
    let activeSocket = null;
    let activeReq = null;
    let activeTunnelReq = null;
    let timer = null;

    function cleanup() {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (activeReq && !activeReq.destroyed) {
        activeReq.destroy();
      }
      if (activeTunnelReq && !activeTunnelReq.destroyed) {
        activeTunnelReq.destroy();
      }
      if (activeSocket && !activeSocket.destroyed) {
        activeSocket.destroy();
      }
    }

    function fail(err) {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err instanceof Error ? err : new Error(String(err)));
    }

    function succeed(result) {
      if (settled) return;
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      resolve(result);
    }

    try {
      timer = setTimeout(() => {
        fail(new Error(`Request timed out after ${timeoutMs}ms: ${urlStr}`));
      }, timeoutMs);

      const handleResponse = (res) => {
        const status = res.statusCode ?? 0;
        if (REDIRECT_STATUSES.has(status)) {
          const location = res.headers.location;
          res.resume();
          if (activeSocket && !activeSocket.destroyed) activeSocket.destroy();
          succeed({ status, location: Array.isArray(location) ? location[0] : location, body: '' });
          return;
        }

        if (status < 200 || status >= 300) {
          res.resume();
          fail(new Error(`HTTP ${status} for ${urlStr}`));
          return;
        }

        const chunks = [];
        res.setEncoding('utf8');
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          succeed({ status, location: undefined, body: chunks.join('') });
        });
        res.on('error', fail);
      };

      const targetPort = Number(target.port) || (isHttps ? 443 : 80);
      const reqPath = `${target.pathname}${target.search}`;

      if (proxy) {
        const proxyMod = proxy.protocol === 'https:' ? https : http;
        const proxyPort = Number(proxy.port) || (proxy.protocol === 'https:' ? 443 : 80);
        const proxyHeaders = {};
        if (proxy.username || proxy.password) {
          const auth = Buffer.from(
            `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`,
          ).toString('base64');
          proxyHeaders['Proxy-Authorization'] = `Basic ${auth}`;
        }

        if (isHttps) {
          const connectAuthority = `${target.hostname}:${targetPort}`;
          const tunnelReq = proxyMod.request({
            host: proxy.hostname,
            port: proxyPort,
            method: 'CONNECT',
            path: connectAuthority,
            headers: {
              ...proxyHeaders,
              Host: connectAuthority,
            },
          });
          activeTunnelReq = tunnelReq;

          tunnelReq.on('connect', (proxyRes, socket, head) => {
            activeSocket = socket;
            socket.on('error', fail);
            if (proxyRes.statusCode !== 200) {
              fail(
                new Error(
                  `Proxy CONNECT failed with HTTP ${proxyRes.statusCode} for ${connectAuthority}`,
                ),
              );
              return;
            }
            if (head && head.length > 0) {
              socket.unshift(head);
            }
            const req = https.request(
              {
                host: target.hostname,
                port: targetPort,
                path: reqPath,
                method: 'GET',
                socket,
                servername: target.hostname,
                agent: false,
                headers: {
                  Host: target.host,
                  'User-Agent': 'SuperDoH-sync-data/1.0',
                  Accept: '*/*',
                  Connection: 'close',
                },
              },
              handleResponse,
            );
            activeReq = req;
            req.on('error', fail);
            req.end();
          });

          tunnelReq.on('error', fail);
          tunnelReq.end();
          return;
        }

        // Plain HTTP over HTTP proxy
        const req = proxyMod.request(
          {
            host: proxy.hostname,
            port: proxyPort,
            method: 'GET',
            path: urlStr,
            headers: {
              ...proxyHeaders,
              Host: target.host,
              'User-Agent': 'SuperDoH-sync-data/1.0',
              Accept: '*/*',
              Connection: 'close',
            },
          },
          handleResponse,
        );
        activeReq = req;
        req.on('error', fail);
        req.end();
        return;
      }

      // Direct HTTP/HTTPS request (no proxy)
      const mod = isHttps ? https : http;
      const req = mod.request(
        {
          hostname: target.hostname,
          port: targetPort,
          path: reqPath,
          method: 'GET',
          headers: {
            Host: target.host,
            'User-Agent': 'SuperDoH-sync-data/1.0',
            Accept: '*/*',
            Connection: 'close',
          },
        },
        handleResponse,
      );
      activeReq = req;
      req.on('error', fail);
      req.end();
    } catch (err) {
      fail(err);
    }
  });
}

/**
 * Fetch remote text with optional HTTP proxy (`CONNECT` tunnel for HTTPS) and redirect following.
 * @param {string} urlStr
 * @param {{ proxy?: string | undefined, timeoutMs?: number | undefined }} [options]
 * @returns {Promise<string>}
 */
export async function fetchRemoteText(urlStr, options = {}) {
  const proxy = options.proxy;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  let currentUrl = urlStr;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await singleFetchRequest(currentUrl, proxy, timeoutMs);
    if (REDIRECT_STATUSES.has(res.status)) {
      if (!res.location) {
        throw new Error(`Redirect HTTP ${res.status} without Location header from ${currentUrl}`);
      }
      if (hop >= MAX_REDIRECTS) {
        throw new Error(`Too many redirects (>${MAX_REDIRECTS}) fetching ${urlStr}`);
      }
      currentUrl = new URL(res.location, currentUrl).toString();
      continue;
    }
    return res.body;
  }
  throw new Error(`Too many redirects fetching ${urlStr}`);
}

// ── Sync Orchestrator ───────────────────────────────────────────────────────

function resolveProxyOption(explicitProxy) {
  if (explicitProxy) return explicitProxy;
  return (
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    process.env.ALL_PROXY ||
    process.env.all_proxy ||
    undefined
  );
}

/**
 * Fetch GeoIP, Cealing-Host, and default dns302 domain lists, compile intervals, and write
 * `src/data/cidrs.ts`, `src/data/google-proxy.ts`, and `src/data/dns302-domains.ts`.
 * @param {{
 *   proxy?: string | undefined,
 *   geoipUrl?: string | undefined,
 *   cealingUrl?: string | undefined,
 *   dns302DomainsUrl?: string | undefined,
 *   skipCealing?: boolean | undefined,
 *   skipDns302Domains?: boolean | undefined,
 *   outDir?: string | undefined,
 *   timeoutMs?: number | undefined,
 *   fetchText?: ((url: string) => Promise<string>) | undefined,
 * }} [options]
 */
export async function syncData(options = {}) {
  const proxy = resolveProxyOption(options.proxy);
  const geoipBaseRaw = options.geoipUrl || DEFAULT_GEOIP_URL;
  const geoipBase = geoipBaseRaw.endsWith('/') ? geoipBaseRaw : `${geoipBaseRaw}/`;
  const cealingUrl = options.cealingUrl || DEFAULT_CEALING_URL;
  const dns302DomainsUrl = options.dns302DomainsUrl || DEFAULT_DNS302_DOMAINS_URL;
  const skipCealing = options.skipCealing === true;
  const skipDns302Domains = options.skipDns302Domains === true;
  const outDir = options.outDir || path.join(REPO_ROOT, 'src', 'data');
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const fetchText =
    options.fetchText ?? ((url) => fetchRemoteText(url, { proxy, timeoutMs }));

  const geoipEntries = await Promise.all(
    Object.entries(GEOIP_FILES).map(async ([key, filename]) => {
      const text = await fetchText(`${geoipBase}${filename}`);
      const list = text
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith('#'));
      if (list.length === 0) {
        throw new Error(`GeoIP list for ${key} (${filename}) returned 0 CIDRs`);
      }
      return [key, list];
    }),
  );

  const cidrsByKey = {
    ...Object.fromEntries(geoipEntries),
    VRC: VERCEL_CIDRS,
    FASTLY: FASTLY_SOURCE_CIDRS,
  };

  const cidrsTs = generateCidrsTs(cidrsByKey);

  let googleRules = null;
  let googleProxyTs = null;
  if (!skipCealing) {
    const rawJson = await fetchText(cealingUrl);
    const parsed = JSON.parse(rawJson);
    googleRules = extractCealingGoogleRules(parsed);
    if (googleRules.length === 0) {
      throw new Error('Cealing-Host returned 0 Google proxy rules');
    }
    googleProxyTs = generateGoogleProxyTs(googleRules);
  }

  let extractedDns302Domains = null;
  let dns302DomainsTs = null;
  if (!skipDns302Domains) {
    const rawDns302Domains = await fetchText(dns302DomainsUrl);
    extractedDns302Domains = extractDns302Domains(rawDns302Domains);
    if (extractedDns302Domains.suffixes.length === 0) {
      throw new Error('dns302 domains list returned 0 domains');
    }
    dns302DomainsTs = generateDns302DomainsTs(extractedDns302Domains);
  }

  fs.mkdirSync(outDir, { recursive: true });
  const cidrsPath = path.join(outDir, 'cidrs.ts');
  fs.writeFileSync(cidrsPath, cidrsTs, 'utf8');

  let googleProxyPath = null;
  if (googleProxyTs !== null) {
    googleProxyPath = path.join(outDir, 'google-proxy.ts');
    fs.writeFileSync(googleProxyPath, googleProxyTs, 'utf8');
  }

  let dns302DomainsPath = null;
  if (dns302DomainsTs !== null) {
    dns302DomainsPath = path.join(outDir, 'dns302-domains.ts');
    fs.writeFileSync(dns302DomainsPath, dns302DomainsTs, 'utf8');
  }

  return {
    cidrsPath,
    googleProxyPath,
    dns302DomainsPath,
    counts: {
      CF: cidrsByKey.CF.length,
      CFT: cidrsByKey.CFT.length,
      META: cidrsByKey.META.length,
      VRC: cidrsByKey.VRC.length,
      FASTLY: cidrsByKey.FASTLY.length,
      CN: cidrsByKey.CN.length,
      googleRules: googleRules ? googleRules.length : 0,
      dns302Domains: extractedDns302Domains
        ? extractedDns302Domains.suffixes.length + extractedDns302Domains.exact.length
        : 0,
    },
  };
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--proxy' && argv[i + 1]) {
      opts.proxy = argv[++i];
    } else if (arg.startsWith('--proxy=')) {
      opts.proxy = arg.slice('--proxy='.length);
    } else if (arg === '--geoip-url' && argv[i + 1]) {
      opts.geoipUrl = argv[++i];
    } else if (arg.startsWith('--geoip-url=')) {
      opts.geoipUrl = arg.slice('--geoip-url='.length);
    } else if (arg === '--cealing-url' && argv[i + 1]) {
      opts.cealingUrl = argv[++i];
    } else if (arg.startsWith('--cealing-url=')) {
      opts.cealingUrl = arg.slice('--cealing-url='.length);
    } else if (arg === '--dns302-domains-url' && argv[i + 1]) {
      opts.dns302DomainsUrl = argv[++i];
    } else if (arg.startsWith('--dns302-domains-url=')) {
      opts.dns302DomainsUrl = arg.slice('--dns302-domains-url='.length);
    } else if (arg === '--skip-cealing') {
      opts.skipCealing = true;
    } else if (arg === '--skip-dns302-domains') {
      opts.skipDns302Domains = true;
    } else if (arg === '--out-dir' && argv[i + 1]) {
      opts.outDir = argv[++i];
    } else if (arg.startsWith('--out-dir=')) {
      opts.outDir = arg.slice('--out-dir='.length);
    }
  }
  return opts;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const cliOpts = parseCliArgs(process.argv.slice(2));
  syncData(cliOpts)
    .then((res) => {
      console.log(
        `Synced data: CF=${res.counts.CF}, CFT=${res.counts.CFT}, META=${res.counts.META}, VRC=${res.counts.VRC}, FASTLY=${res.counts.FASTLY}, CN=${res.counts.CN}, googleRules=${res.counts.googleRules}, dns302Domains=${res.counts.dns302Domains}`,
      );
    })
    .catch((err) => {
      console.error(`sync-data failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}
