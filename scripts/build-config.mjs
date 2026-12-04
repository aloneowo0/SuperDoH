#!/usr/bin/env node
/**
 * SuperDoH Config & Template Compiler (ESM)
 *
 * Reads <rootDir>/superdoh.config.js (+ optional <rootDir>/.env) and frontend/*,
 * strictly validates all configuration fields, optionally fetches remote GeoIP /
 * Cealing-Host lists when configured=1 with active regions, and writes:
 *   - <rootDir>/src/generated/config.ts
 *   - <rootDir>/src/generated/templates.ts
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

export const PRESETS = Object.freeze({
  google: { url: 'https://dns.google/dns-query', ecs: true },
  cloudflare_Public: { url: 'https://cloudflare-dns.com/dns-query', ecs: false },
  quad9: { url: 'https://dns11.quad9.net/dns-query', ecs: true },
  adguard: { url: 'https://dns.adguard-dns.com/dns-query', ecs: true },
  opendns: { url: 'https://dns.opendns.com/dns-query', ecs: true },
  yandex: { url: 'https://common.dot.dns.yandex.net/dns-query', ecs: false },
  dnspod: { url: 'https://sm2.doh.pub/dns-query', ecs: true },
  alidns: { url: 'https://dns.alidns.com/dns-query', ecs: true },
  '360': { url: 'https://doh.360.cn/dns-query', ecs: true },
  nextdns: { url: 'https://dns.nextdns.io', ecs: true },
});

const DEFAULT_UPSTREAM_KEYS = ['google', 'cloudflare_Public'];
const DOMESTIC_UPSTREAMS = new Set(['dnspod', 'alidns', '360']);
const VALID_LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error', 'none']);

export const GEOIP_CATEGORIES = Object.freeze({
  CF: 'cloudflare',
  CFT: 'cloudfront',
  META: 'facebook',
  FASTLY: 'fastly',
  NETFLIX: 'netflix',
  TELEGRAM: 'telegram',
  TWITTER: 'twitter',
  TOR: 'tor',
});

const DEFAULT_BLOCKED_CIDRS = '127.0.0.0/8 0.0.0.0/32 ::/128 ::1/128';
const DEFAULT_GEOIP_URL = 'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/';
const DEFAULT_CEALING_HOST_URL = 'https://gitlab.com/SpaceTimee/Cealing-Host/raw/main/Cealing-Host.json';

export function parseEnvFile(filepath) {
  if (!fs.existsSync(filepath)) return {};
  const env = {};
  const lines = fs.readFileSync(filepath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (key) env[key] = val;
  }
  return env;
}

function parseIPv4Octets(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const bytes = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    bytes.push(n);
  }
  return bytes;
}

function parseIPv6Bytes(ip) {
  if (!ip) return null;
  if ((ip.startsWith(':') && !ip.startsWith('::')) || (ip.endsWith(':') && !ip.endsWith('::'))) {
    return null;
  }
  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side, allowV4Tail) => {
    if (!side) return [];
    const tokens = side.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (allowV4Tail && i === tokens.length - 1 && tok.includes('.')) {
        const v4 = parseIPv4Octets(tok);
        if (!v4) return null;
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        groups.push(parseInt(tok, 16));
      }
    }
    return groups;
  };

  let groups;
  if (halves.length === 2) {
    const left = parseSide(halves[0], false);
    const right = parseSide(halves[1], true);
    if (!left || !right) return null;
    const fill = 8 - left.length - right.length;
    if (fill < 1) return null;
    groups = [...left, ...new Array(fill).fill(0), ...right];
  } else {
    groups = parseSide(halves[0], true);
    if (!groups || groups.length !== 8) return null;
  }

  const addr = new Array(16);
  for (let i = 0; i < 8; i++) {
    addr[i * 2] = (groups[i] >> 8) & 0xff;
    addr[i * 2 + 1] = groups[i] & 0xff;
  }
  return addr;
}

export function parseBlockedCidrs(cidrsStr) {
  if (typeof cidrsStr !== 'string') {
    throw new Error(`Invalid blockedCidrs: expected string, got ${typeof cidrsStr}`);
  }
  const trimmed = cidrsStr.trim();
  if (!trimmed) return [];

  const entries = [];
  for (const cidr of trimmed.split(/\s+/)) {
    const slashParts = cidr.split('/');
    if (slashParts.length !== 2 || !slashParts[0] || !/^\d+$/.test(slashParts[1])) {
      throw new Error(`Invalid CIDR in blockedCidrs: ${JSON.stringify(cidr)}`);
    }
    const [ip, pfxStr] = slashParts;
    const mask = Number(pfxStr);

    if (ip.includes(':')) {
      if (!Number.isInteger(mask) || mask < 0 || mask > 128) {
        throw new Error(`Invalid IPv6 CIDR prefix length in ${JSON.stringify(cidr)}: expected 0..128`);
      }
      const addr = parseIPv6Bytes(ip);
      if (!addr) {
        throw new Error(`Invalid IPv6 address in blockedCidrs: ${JSON.stringify(cidr)}`);
      }
      if (addr.every((b) => b === 0)) {
        entries.push({ family: 6, mask });
      } else {
        entries.push({ family: 6, addr, mask });
      }
    } else {
      if (!Number.isInteger(mask) || mask < 0 || mask > 32) {
        throw new Error(`Invalid IPv4 CIDR prefix length in ${JSON.stringify(cidr)}: expected 0..32`);
      }
      const addr = parseIPv4Octets(ip);
      if (!addr) {
        throw new Error(`Invalid IPv4 address in blockedCidrs: ${JSON.stringify(cidr)}`);
      }
      entries.push({ family: 4, addr, mask });
    }
  }
  return entries;
}

function validateHttpsUrl(rawUrl, label) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
    throw new Error(`Invalid upstream URL for ${label}: expected non-empty https:// URL, got ${JSON.stringify(rawUrl)}`);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid upstream URL for ${label}: malformed URL ${JSON.stringify(rawUrl)}`);
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    throw new Error(`Invalid upstream URL for ${label}: must use https:// protocol, got ${JSON.stringify(rawUrl)}`);
  }
  return rawUrl;
}

function validateUpstreamName(name, source) {
  if (!name || !/^[A-Za-z0-9_]+$/.test(name) || name === 'auto') {
    throw new Error(`Invalid upstream name ${JSON.stringify(name)} in ${source}`);
  }
}

function resolveInt(name, envVal, cfgVal, defaultVal, min, max) {
  let raw;
  if (envVal !== undefined && envVal !== '') {
    if (typeof envVal === 'string') {
      if (!/^-?\d+$/.test(envVal.trim())) {
        throw new Error(`Invalid ${name} in .env: expected integer in ${min}..${max}, got ${JSON.stringify(envVal)}`);
      }
      raw = Number(envVal.trim());
    } else {
      raw = envVal;
    }
  } else if (cfgVal !== undefined) {
    raw = cfgVal;
  } else {
    raw = defaultVal;
  }

  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < min || raw > max) {
    throw new Error(`Invalid ${name}: expected integer in ${min}..${max}, got ${JSON.stringify(raw)}`);
  }
  return raw;
}

function buildUpstreams(userCfg, dotEnv) {
  const upstreams = {};
  const userUpstreams = userCfg.upstreams ?? {};
  if (typeof userUpstreams !== 'object' || userUpstreams === null || Array.isArray(userUpstreams)) {
    throw new Error('Invalid upstreams: expected a plain object');
  }

  for (const [name, val] of Object.entries(userUpstreams)) {
    if (val === false || val === undefined || val === null) continue;
    validateUpstreamName(name, 'superdoh.config.js');

    if (val === true) {
      if (!Object.hasOwn(PRESETS, name)) {
        throw new Error(`Unknown preset upstream: ${JSON.stringify(name)}`);
      }
      upstreams[name] = { ...PRESETS[name] };
    } else if (typeof val === 'string') {
      upstreams[name] = { url: validateHttpsUrl(val, `upstreams.${name}`), ecs: true };
    } else if (typeof val === 'object' && !Array.isArray(val)) {
      upstreams[name] = {
        url: validateHttpsUrl(val.url, `upstreams.${name}.url`),
        ecs: val.ecs !== false,
      };
    } else {
      throw new Error(`Invalid upstream entry for ${JSON.stringify(name)}: expected boolean, URL string, or { url, ecs }`);
    }
  }

  for (const [name, preset] of Object.entries(PRESETS)) {
    const envKey = name.toUpperCase();
    if (dotEnv[envKey] === 'true' && !upstreams[name]) {
      upstreams[name] = { ...preset };
    } else if (dotEnv[envKey] === 'false') {
      delete upstreams[name];
    }
  }

  for (const [key, rawUrl] of Object.entries(dotEnv)) {
    if (!key.startsWith('CUSTOM_') || key === 'CUSTOM_') continue;
    const name = key.slice(7).toLowerCase();
    validateUpstreamName(name, `.env (${key})`);
    upstreams[name] = {
      url: validateHttpsUrl(rawUrl, `.env ${key}`),
      ecs: true,
    };
  }

  return upstreams;
}

export function resolveAndValidateConfig(userCfg, dotEnv = {}) {
  if (!userCfg || typeof userCfg !== 'object' || Array.isArray(userCfg)) {
    throw new Error('Invalid configuration: expected default-exported object in superdoh.config.js');
  }

  if (userCfg.configured !== 0 && userCfg.configured !== 1) {
    throw new Error(`Invalid configured: expected 0 or 1, got ${JSON.stringify(userCfg.configured)}`);
  }

  const ecsPrefix4 = resolveInt('ecsPrefix4', dotEnv.ECS_PREFIX4, userCfg.ecsPrefix4, 24, 0, 32);
  const ecsPrefix6 = resolveInt('ecsPrefix6', dotEnv.ECS_PREFIX6, userCfg.ecsPrefix6, 56, 0, 128);
  const autoConcurrency = resolveInt(
    'autoConcurrency',
    dotEnv.AUTO_CONCURRENCY ?? dotEnv.MIX_CONCURRENCY,
    userCfg.autoConcurrency,
    6,
    0,
    64,
  );
  const ecsProtectMs = resolveInt('ecsProtectMs', dotEnv.ECS_PROTECT_MS, userCfg.ecsProtectMs, 20, 0, 10000);
  const hardTimeoutMs = resolveInt('hardTimeoutMs', dotEnv.HARD_TIMEOUT_MS, userCfg.hardTimeoutMs, 800, 50, 30000);
  const metaHardTimeoutMs = resolveInt(
    'metaHardTimeoutMs',
    dotEnv.META_HARD_TIMEOUT_MS,
    userCfg.metaHardTimeoutMs,
    800,
    50,
    30000,
  );
  const preferredTimeoutMs = resolveInt(
    'preferredTimeoutMs',
    dotEnv.PREFERRED_TIMEOUT_MS,
    userCfg.preferredTimeoutMs,
    300,
    50,
    30000,
  );
  const metaCollectWindowMs = resolveInt(
    'metaCollectWindowMs',
    dotEnv.META_COLLECT_WINDOW_MS,
    userCfg.metaCollectWindowMs,
    50,
    0,
    5000,
  );
  const metaMaxIps = resolveInt('metaMaxIps', dotEnv.META_MAX_IPS, userCfg.metaMaxIps, 4, 1, 32);

  const logLevel =
    dotEnv.LOG_LEVEL !== undefined && dotEnv.LOG_LEVEL !== ''
      ? dotEnv.LOG_LEVEL
      : (userCfg.logLevel !== undefined ? userCfg.logLevel : 'info');
  if (typeof logLevel !== 'string' || !VALID_LOG_LEVELS.has(logLevel)) {
    throw new Error(
      `Invalid logLevel: expected one of 'debug' | 'info' | 'warn' | 'error' | 'none', got ${JSON.stringify(logLevel)}`,
    );
  }

  const rawBlockedCidrs =
    dotEnv.BLOCKED_CIDRS !== undefined
      ? dotEnv.BLOCKED_CIDRS
      : (userCfg.blockedCidrs !== undefined ? userCfg.blockedCidrs : DEFAULT_BLOCKED_CIDRS);
  const blockedRanges = parseBlockedCidrs(rawBlockedCidrs);

  if (userCfg.configured === 0) {
    // Also validate any explicitly supplied upstream URLs if present even in configured=0 mode
    if (userCfg.upstreams !== undefined) {
      buildUpstreams(userCfg, {});
    }
    const defaultUpstreams = {};
    for (const key of DEFAULT_UPSTREAM_KEYS) {
      defaultUpstreams[key] = { ...PRESETS[key] };
    }
    return {
      configured: 0,
      upstreams: defaultUpstreams,
      ecsPrefix4: 24,
      ecsPrefix6: 56,
      blockedRanges: parseBlockedCidrs(DEFAULT_BLOCKED_CIDRS),
      autoConcurrency: 6,
      ecsProtectMs: 20,
      hardTimeoutMs: 800,
      metaHardTimeoutMs: 800,
      metaCollectWindowMs: 50,
      metaMaxIps: 4,
      preferredTimeoutMs: 300,
      logLevel: 'info',
      regions: {},
      geoipUrl: DEFAULT_GEOIP_URL,
      cealingHostUrl: DEFAULT_CEALING_HOST_URL,
      fetchGoogleProxy: true,
    };
  }

  const upstreams = buildUpstreams(userCfg, dotEnv);
  if (Object.keys(upstreams).length === 0) {
    throw new Error('No upstreams enabled: at least 1 upstream must be enabled when configured = 1');
  }

  const rawRegions = userCfg.regions ?? {};
  if (typeof rawRegions !== 'object' || rawRegions === null || Array.isArray(rawRegions)) {
    throw new Error('Invalid regions: expected a plain object');
  }
  const regions = {};
  for (const [code, rc] of Object.entries(rawRegions)) {
    if (!code || typeof rc !== 'object' || rc === null || Array.isArray(rc)) {
      throw new Error(`Invalid region config for ${JSON.stringify(code)}`);
    }
    regions[code] = {
      preferredCf: typeof rc.preferredCf === 'string' ? rc.preferredCf.trim() : '',
      preferredCft: typeof rc.preferredCft === 'string' ? rc.preferredCft.trim() : '',
      preferredVrc: typeof rc.preferredVrc === 'string' ? rc.preferredVrc.trim() : '',
      remap:
        typeof rc.remap === 'string'
          ? rc.remap.split(/[\s,]+/).filter((d) => d.length > 0)
          : Array.isArray(rc.remap)
            ? rc.remap.map((d) => String(d).trim()).filter((d) => d.length > 0)
            : [],
      ech: rc.ech === true,
      google: rc.google === true,
    };
  }

  return {
    configured: 1,
    upstreams,
    ecsPrefix4,
    ecsPrefix6,
    blockedRanges,
    autoConcurrency,
    ecsProtectMs,
    hardTimeoutMs,
    metaHardTimeoutMs,
    metaCollectWindowMs,
    metaMaxIps,
    preferredTimeoutMs,
    logLevel,
    regions,
    geoipUrl: typeof userCfg.geoipUrl === 'string' && userCfg.geoipUrl ? userCfg.geoipUrl : DEFAULT_GEOIP_URL,
    cealingHostUrl:
      typeof userCfg.cealingHostUrl === 'string' && userCfg.cealingHostUrl
        ? userCfg.cealingHostUrl
        : DEFAULT_CEALING_HOST_URL,
    fetchGoogleProxy: userCfg.fetchGoogleProxy !== false,
  };
}

async function fetchRemoteText(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(15000) });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} for ${url}`);
  }
  return await res.text();
}

async function fetchGeoipCidrs(geoipBase) {
  const cidrs = {};
  for (const key of Object.keys(GEOIP_CATEGORIES)) cidrs[key] = [];

  const base = geoipBase.endsWith('/') ? geoipBase : `${geoipBase}/`;
  const keys = Object.keys(GEOIP_CATEGORIES);
  const results = await Promise.allSettled(
    keys.map(async (key) => {
      const category = GEOIP_CATEGORIES[key];
      const text = await fetchRemoteText(`${base}${category}.txt`);
      return {
        key,
        list: text
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#')),
      };
    }),
  );

  for (let i = 0; i < results.length; i++) {
    const item = results[i];
    if (item.status === 'fulfilled') {
      cidrs[item.value.key] = item.value.list;
    } else {
      console.warn(`Warning: failed to fetch GeoIP ${keys[i]}: ${item.reason?.message || item.reason}`);
    }
  }
  return cidrs;
}

async function fetchCealingGoogleProxy(cealingUrl) {
  try {
    const raw = await fetchRemoteText(cealingUrl);
    const data = JSON.parse(raw);
    if (!Array.isArray(data)) return [];

    const googleKeys = [
      'google', 'youtube', 'gstatic', 'youtu.be', 'ggpht',
      'blogger', 'blogspot', 'googleapis', 'googlevideo',
      'android.com', 'googleadservices', 'gemini',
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
        const clean = str.replace(/[#$]/g, '').replace(/\*/g, '').trim();
        if (clean) matchPatterns.push(clean);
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

    const youtubeSupplements = [
      'googlevideo.com', 'yt3.ggpht.com', 'ytimg.com',
      'gvt1.com', 'gvt2.com', 'gvt3.com', 'video.google.com',
    ];
    const googleSupplements = [
      'doubleclick.net', 'googleadservices.com', 'googlesyndication.com',
      'google.com.hk', 'google.cn', 'google.co.jp', 'googleusercontent.com', 'gmail.com',
    ];
    for (const entry of merged) {
      if (entry.sni === 'g.cn') {
        entry.match = entry.match.concat(youtubeSupplements, googleSupplements);
        break;
      }
    }
    return merged;
  } catch (err) {
    console.warn(`Warning: failed to fetch Cealing-Host: ${err?.message || err}`);
    return [];
  }
}

function formatTsKey(key) {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : `'${key.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

function formatTsString(str) {
  return `'${String(str).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

export function generateConfigTs(cfg, geoipCidrs, fetchedGoogleProxy) {
  const upstreamLines = Object.entries(cfg.upstreams)
    .map(([name, entry]) => `  ${formatTsKey(name)}: { url: ${formatTsString(entry.url)}, ecs: ${entry.ecs} },`)
    .join('\n');

  const foreignUpstreams = Object.keys(cfg.upstreams).filter((n) => !DOMESTIC_UPSTREAMS.has(n));
  const foreignStr = `[${foreignUpstreams.map(formatTsString).join(', ')}]`;

  const blockedLines = cfg.blockedRanges.map((r) => {
    const addrPart = r.addr ? `addr: [${r.addr.join(', ')}], ` : '';
    return `  { family: ${r.family}, ${addrPart}mask: ${r.mask} },`;
  });
  const blockedStr = blockedLines.length > 0 ? `[\n${blockedLines.join('\n')}\n]` : '[]';

  const geoipLines = Object.keys(GEOIP_CATEGORIES)
    .map((key) => {
      const list = geoipCidrs[key] || [];
      return `export const GEOIP_${key}: readonly string[] = ${list.length === 0 ? '[]' : JSON.stringify(list)};`;
    })
    .join('\n');

  const regionNames = Object.keys(cfg.regions).sort();
  const regionMap = {};
  for (const r of regionNames) {
    const rc = cfg.regions[r];
    regionMap[r] = {
      preferredCf: rc.preferredCf,
      preferredCft: rc.preferredCft,
      preferredVrc: rc.preferredVrc,
      remap: rc.remap,
      ech: rc.ech,
      ...(rc.google ? { google: fetchedGoogleProxy || [] } : {}),
    };
  }
  const regionConfigStr = regionNames.length === 0 ? '{}' : JSON.stringify(regionMap, null, 2);

  return `/**
 * Auto-generated by scripts/build-config.mjs from superdoh.config.js.
 * Do not edit manually.
 */
import type { BlockedRange, LogLevel, RegionConfigMap, UpstreamMap } from '../types.js';

export const CONFIGURED: 0 | 1 = ${cfg.configured};

export const UPSTREAMS: UpstreamMap = {
${upstreamLines}
};

export const FOREIGN_UPSTREAMS: readonly string[] = ${foreignStr};

export const ECS_PROTECT_MS = ${cfg.ecsProtectMs};
export const HARD_TIMEOUT_MS = ${cfg.hardTimeoutMs};
export const META_HARD_TIMEOUT_MS = ${cfg.metaHardTimeoutMs};
export const META_COLLECT_WINDOW_MS = ${cfg.metaCollectWindowMs};
export const META_MAX_IPS = ${cfg.metaMaxIps};
export const PREFERRED_TIMEOUT_MS = ${cfg.preferredTimeoutMs};
export const AUTO_CONCURRENCY = ${cfg.autoConcurrency};
export const ECS_PREFIX4 = ${cfg.ecsPrefix4};
export const ECS_PREFIX6 = ${cfg.ecsPrefix6};

export const BLOCKED_RANGES: readonly BlockedRange[] = ${blockedStr};

${geoipLines}

export const AUTO_PROVIDER = 'auto' as const;

export const LOG_LEVEL: LogLevel = ${formatTsString(cfg.logLevel)};

export const REGION = ${formatTsString(regionNames.join(','))};
export const REGION_CONFIG: RegionConfigMap = ${regionConfigStr};
`;
}

export function generateTemplatesTs(frontendDir) {
  const htmlCn = fs.readFileSync(path.join(frontendDir, 'index.html'), 'utf8');
  const htmlEn = fs.readFileSync(path.join(frontendDir, 'en.html'), 'utf8');
  const css = fs.readFileSync(path.join(frontendDir, 'css', 'style.css'), 'utf8');
  const js = fs.readFileSync(path.join(frontendDir, 'js', 'resolver.js'), 'utf8');
  const wizardPath = path.join(frontendDir, 'js', 'config-wizard.js');
  const wizardJs = fs.existsSync(wizardPath) ? fs.readFileSync(wizardPath, 'utf8') : '';

  return `/**
 * Auto-generated by scripts/build-config.mjs from frontend/*.
 * Do not edit manually.
 */
export const HTML_CN: string = ${JSON.stringify(htmlCn)};
export const HTML_EN: string = ${JSON.stringify(htmlEn)};
export const CSS: string = ${JSON.stringify(css)};
export const JS: string = ${JSON.stringify(js)};
export const WIZARD_JS: string = ${JSON.stringify(wizardJs)};
`;
}

export async function buildConfig(options = {}) {
  const rootDir = path.resolve(options.rootDir || process.env.SUPERDOH_ROOT || REPO_ROOT);
  const configJsPath = path.join(rootDir, 'superdoh.config.js');
  const envPath = path.join(rootDir, '.env');
  const generatedDir = path.join(rootDir, 'src', 'generated');
  const configTsPath = path.join(generatedDir, 'config.ts');
  const templatesTsPath = path.join(generatedDir, 'templates.ts');

  if (!fs.existsSync(configJsPath)) {
    throw new Error(`superdoh.config.js not found at ${configJsPath}`);
  }

  const importUrl = `${pathToFileURL(configJsPath).href}?t=${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const userMod = await import(importUrl);
  const userCfg = userMod.default;
  const dotEnv = parseEnvFile(envPath);

  const cfg = resolveAndValidateConfig(userCfg, dotEnv);

  const skipRemote =
    options.skipRemoteFetch === true ||
    dotEnv.SUPERDOH_SKIP_REMOTE_FETCH === '1' ||
    process.env.SUPERDOH_SKIP_REMOTE_FETCH === '1';

  const emptyGeoip = {};
  for (const key of Object.keys(GEOIP_CATEGORIES)) emptyGeoip[key] = [];

  const shouldFetchGeoip =
    cfg.configured === 1 && Object.keys(cfg.regions).length > 0 && !skipRemote;
  const geoipCidrs = shouldFetchGeoip ? await fetchGeoipCidrs(cfg.geoipUrl) : emptyGeoip;

  const shouldFetchGoogleProxy =
    cfg.configured === 1 &&
    cfg.fetchGoogleProxy !== false &&
    Object.values(cfg.regions).some((r) => r.google === true) &&
    !skipRemote;
  const fetchedGoogleProxy = shouldFetchGoogleProxy
    ? await fetchCealingGoogleProxy(cfg.cealingHostUrl)
    : [];

  const localFrontendDir = path.join(rootDir, 'frontend');
  const frontendDir = fs.existsSync(localFrontendDir)
    ? localFrontendDir
    : path.join(REPO_ROOT, 'frontend');

  fs.mkdirSync(generatedDir, { recursive: true });
  const configTs = generateConfigTs(cfg, geoipCidrs, fetchedGoogleProxy);
  const templatesTs = generateTemplatesTs(frontendDir);
  fs.writeFileSync(configTsPath, configTs, 'utf8');
  fs.writeFileSync(templatesTsPath, templatesTs, 'utf8');

  return { cfg, configTsPath, templatesTsPath };
}

function parseCliRoot(argv) {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--root' && argv[i + 1]) {
      return argv[i + 1];
    }
    if (arg.startsWith('--root=')) {
      return arg.slice('--root='.length);
    }
  }
  return undefined;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const cliRoot = parseCliRoot(process.argv.slice(2));
  buildConfig({ rootDir: cliRoot })
    .then(({ cfg, configTsPath }) => {
      console.log(
        `Generated ${path.relative(process.cwd(), configTsPath)} (${Object.keys(cfg.upstreams).length} upstreams, CONFIGURED=${cfg.configured}).`,
      );
    })
    .catch((err) => {
      console.error(err?.message || err);
      process.exit(1);
    });
}
