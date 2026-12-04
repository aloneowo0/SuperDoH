/**
 * CDN owner classification, domain matching rules, and cached A-record owner probing.
 */

import { TYPES, buildQuery, type ExtractedIp } from '@superdoh/dns';
import { createCidrMatcher, type CidrMatcher } from './cidr.js';
import { DNS_FETCH_HEADERS, cancelDnsResponseBody, readDnsResponseBody } from './doh.js';
import { evaluateUpstreamResponse } from './edns.js';
import {
  BLOCKED_RANGES,
  GEOIP_CF,
  GEOIP_CFT,
  GEOIP_FASTLY,
  GEOIP_META,
  GEOIP_NETFLIX,
  GEOIP_TELEGRAM,
  GEOIP_TOR,
  GEOIP_TWITTER,
  HARD_TIMEOUT_MS,
} from './generated/config.js';
import { logEvent } from './logger.js';
import type {
  CdnOwner,
  EchOwner,
  GoogleProxyEntry,
  RequestContext,
  RuntimeUpstreams,
} from './types.js';

export type IpCdnOwner = Exclude<CdnOwner, 'GOOGLE'>;

const PROBE_CACHE_TTL_MS = 3_600_000;
const PROBE_NEGATIVE_TTL_MS = 15_000;
const MAX_PROBE_CACHE = 256;

const META_DOMAINS: readonly string[] = [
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
];

const VERCEL_CIDRS: readonly string[] = [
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
];

const CF_MATCHER = createCidrMatcher(GEOIP_CF);
const META_MATCHER = createCidrMatcher(GEOIP_META);
const CFT_MATCHER = createCidrMatcher(GEOIP_CFT);
const VRC_MATCHER = createCidrMatcher(VERCEL_CIDRS);
const FASTLY_MATCHER = createCidrMatcher(GEOIP_FASTLY);
const NETFLIX_MATCHER = createCidrMatcher(GEOIP_NETFLIX);
const TELEGRAM_MATCHER = createCidrMatcher(GEOIP_TELEGRAM);
const TWITTER_MATCHER = createCidrMatcher(GEOIP_TWITTER);
const TOR_MATCHER = createCidrMatcher(GEOIP_TOR);

const ORDERED_MATCHERS: ReadonlyArray<{ readonly owner: IpCdnOwner; readonly matcher: CidrMatcher }> =
  [
    { owner: 'CF', matcher: CF_MATCHER },
    { owner: 'META', matcher: META_MATCHER },
    { owner: 'CFT', matcher: CFT_MATCHER },
    { owner: 'VRC', matcher: VRC_MATCHER },
    { owner: 'FASTLY', matcher: FASTLY_MATCHER },
    { owner: 'NETFLIX', matcher: NETFLIX_MATCHER },
    { owner: 'TELEGRAM', matcher: TELEGRAM_MATCHER },
    { owner: 'TWITTER', matcher: TWITTER_MATCHER },
    { owner: 'TOR', matcher: TOR_MATCHER },
  ];

interface ProbeCacheEntry {
  readonly owner: EchOwner | null;
  readonly ips: string[];
  readonly expire: number;
}

const probeCache = new Map<string, ProbeCacheEntry>();
const inFlightProbes = new Map<string, Promise<{ owner: EchOwner | null; ips: string[] }>>();
let probeGeneration = 0;

function normalizeDomain(raw: string): string {
  if (typeof raw !== 'string' || raw.length === 0) return '';
  let start = 0;
  let end = raw.length;
  while (start < end && raw.charCodeAt(start) <= 32) start++;
  while (end > start && raw.charCodeAt(end - 1) <= 32) end--;
  while (end > start && raw.charCodeAt(end - 1) === 46) end--;
  if (start >= end) return '';

  let hasUpper = false;
  for (let i = start; i < end; i++) {
    const c = raw.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      hasUpper = true;
      break;
    }
  }

  if (!hasUpper) {
    return start === 0 && end === raw.length ? raw : raw.slice(start, end);
  }

  let out = '';
  let segStart = start;
  for (let i = start; i < end; i++) {
    const c = raw.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      if (i > segStart) out += raw.slice(segStart, i);
      out += String.fromCharCode(c + 32);
      segStart = i + 1;
    }
  }
  if (segStart < end) out += raw.slice(segStart, end);
  return out;
}

function matchesExactOrSubdomain(host: string, domain: string): boolean {
  if (host === domain) return true;
  return (
    host.length > domain.length &&
    host.endsWith(domain) &&
    host.charCodeAt(host.length - domain.length - 1) === 46
  );
}

function randomQueryId(): number {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  return arr[0]!;
}

/** Check whether `name` is an exact or subdomain match for known Meta domains. */
export function isMetaDomain(name: string): boolean {
  const n = normalizeDomain(name);
  if (!n) return false;
  for (let i = 0; i < META_DOMAINS.length; i++) {
    if (matchesExactOrSubdomain(n, META_DOMAINS[i]!)) return true;
  }
  return false;
}

/** Check whether `name` matches any domain (exact or subdomain) in `remapList`. */
export function isCFDomain(
  name: string,
  remapList: readonly string[] | null | undefined,
): boolean {
  if (!name || !remapList || remapList.length === 0) return false;
  const n = normalizeDomain(name);
  if (!n) return false;
  for (let i = 0; i < remapList.length; i++) {
    const item = remapList[i];
    if (!item) continue;
    let rd = normalizeDomain(item);
    while (rd.length > 0 && rd.charCodeAt(0) === 46) {
      rd = rd.slice(1);
    }
    if (!rd) continue;
    if (matchesExactOrSubdomain(n, rd)) return true;
  }
  return false;
}

/** Match `name` against Cealing-Host Google proxy domain rules (exact or suffix match). */
export function matchGoogleProxy(
  name: string,
  googleConf: readonly GoogleProxyEntry[] | undefined,
): GoogleProxyEntry | null {
  if (!name || !googleConf || googleConf.length === 0) return null;
  const n = normalizeDomain(name);
  if (!n) return null;

  for (let i = 0; i < googleConf.length; i++) {
    const entry = googleConf[i]!;
    const patterns = entry.match;
    for (let j = 0; j < patterns.length; j++) {
      const p = patterns[j];
      if (!p) continue;
      const rd = normalizeDomain(p);
      if (!rd) continue;
      if (rd.charCodeAt(0) === 46) {
        if (n.endsWith(rd)) return entry;
      } else if (matchesExactOrSubdomain(n, rd)) {
        return entry;
      }
    }
  }
  return null;
}

/** Detect the CDN owner of an IPv4 or IPv6 string in priority order. */
export function detectOwner(ip: string): IpCdnOwner | null {
  if (typeof ip !== 'string' || ip.length === 0) return null;
  for (let i = 0; i < ORDERED_MATCHERS.length; i++) {
    const entry = ORDERED_MATCHERS[i]!;
    if (entry.matcher.has(ip)) return entry.owner;
  }
  return null;
}

/** Detect the CDN owner of raw 4-byte IPv4 or 16-byte IPv6 address bytes without string formatting. */
export function detectOwnerBytes(bytes: readonly number[] | Uint8Array): IpCdnOwner | null {
  const len = bytes.length;
  if (len !== 4 && len !== 16) return null;
  for (let i = 0; i < ORDERED_MATCHERS.length; i++) {
    const entry = ORDERED_MATCHERS[i]!;
    if (entry.matcher.hasBytes(bytes)) return entry.owner;
  }
  return null;
}

/** Classify extracted DNS answer IPs using raw byte matching with zero string parsing. */
export function classifyIps(ips: readonly ExtractedIp[]): IpCdnOwner | null {
  for (let i = 0; i < ips.length; i++) {
    const owner = detectOwnerBytes(ips[i]!.bytes);
    if (owner !== null) return owner;
  }
  return null;
}

async function raceUpstreamA(
  domain: string,
  runtimeUpstreams: RuntimeUpstreams,
  ctx: RequestContext | null,
): Promise<readonly ExtractedIp[]> {
  const keys = runtimeUpstreams.upstreamKeys;
  if (keys.length === 0) return [];

  let queryWire: Uint8Array;
  try {
    queryWire = buildQuery(domain, TYPES.A, randomQueryId());
  } catch (err) {
    logEvent('error', 'cdn_error', ctx, {
      stage: 'probeOwner_buildQuery',
      domain,
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
    });
    return [];
  }

  return new Promise<readonly ExtractedIp[]>((resolve) => {
    const controllers: AbortController[] = [];
    let settled = false;
    let remaining = 0;

    function abortAll(): void {
      for (let i = 0; i < controllers.length; i++) {
        try {
          controllers[i]!.abort();
        } catch {
          // ignore
        }
      }
    }

    function finish(ips: readonly ExtractedIp[]): void {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      abortAll();
      resolve(ips);
    }

    const timer = setTimeout(() => {
      finish([]);
    }, HARD_TIMEOUT_MS);

    for (let i = 0; i < keys.length; i++) {
      const name = keys[i]!;
      const upstream = runtimeUpstreams.upstreams[name];
      if (!upstream) continue;

      remaining++;
      const ctrl = new AbortController();
      controllers.push(ctrl);

      void fetch(upstream.url, {
        method: 'POST',
        headers: DNS_FETCH_HEADERS,
        body: queryWire,
        signal: ctrl.signal,
      })
        .then(async (res) => {
          if (settled || res.status !== 200) {
            cancelDnsResponseBody(res);
            return null;
          }
          const respWire = await readDnsResponseBody(res);
          if (settled) return null;
          const evalRes = evaluateUpstreamResponse(respWire, queryWire, BLOCKED_RANGES);
          if (evalRes.passed && evalRes.classification === 'positive') {
            const aIps = evalRes.ips.filter(
              (ip) => ip.rtype === TYPES.A && ip.bytes.length === 4,
            );
            if (aIps.length > 0) {
              finish(aIps);
              return aIps;
            }
          }
          return null;
        })
        .catch((err: unknown) => {
          if (!settled && (err as { name?: unknown } | null)?.name !== 'AbortError') {
            logEvent('error', 'cdn_error', ctx, {
              stage: 'probeOwner_fetch',
              domain,
              upstream: name,
              errorName: err instanceof Error ? err.name : 'Error',
              errorMessage: err instanceof Error ? err.message : String(err),
            });
          }
          return null;
        })
        .finally(() => {
          remaining--;
          if (remaining === 0 && !settled) {
            finish([]);
          }
        });
    }

    if (remaining === 0) {
      finish([]);
    }
  });
}

/**
 * Probe `domain` A records across `runtimeUpstreams` to determine whether it is hosted on CF or META.
 * Uses a 256-entry LRU cache (1h positive TTL, 15s negative TTL) and cancels losers on first positive answer.
 */
export async function probeOwner(
  domain: string,
  runtimeUpstreams: RuntimeUpstreams,
  ctx: RequestContext | null = null,
): Promise<{ owner: EchOwner | null; ips: string[] }> {
  try {
    const key = normalizeDomain(domain);
    if (!key) return { owner: null, ips: [] };

    const now = Date.now();
    const cached = probeCache.get(key);
    if (cached && cached.expire > now) {
      probeCache.delete(key);
      probeCache.set(key, cached);
      return { owner: cached.owner, ips: [...cached.ips] };
    }
    if (cached) {
      probeCache.delete(key);
    }

    const existing = inFlightProbes.get(key);
    if (existing) {
      const shared = await existing;
      return { owner: shared.owner, ips: [...shared.ips] };
    }

    const gen = probeGeneration;
    const task = (async (): Promise<{ owner: EchOwner | null; ips: string[] }> => {
      const extracted = await raceUpstreamA(key, runtimeUpstreams, ctx);
      const ips: string[] = [];
      let owner: EchOwner | null = null;

      for (let i = 0; i < extracted.length; i++) {
        const item = extracted[i]!;
        ips.push(item.address);
        if (owner === null) {
          if (CF_MATCHER.hasBytes(item.bytes)) {
            owner = 'CF';
          } else if (META_MATCHER.hasBytes(item.bytes)) {
            owner = 'META';
          }
        }
      }

      if (gen === probeGeneration) {
        if (!probeCache.has(key) && probeCache.size >= MAX_PROBE_CACHE) {
          const oldest = probeCache.keys().next().value;
          if (oldest !== undefined) probeCache.delete(oldest);
        }
        const ttl = owner !== null ? PROBE_CACHE_TTL_MS : PROBE_NEGATIVE_TTL_MS;
        probeCache.set(key, { owner, ips, expire: Date.now() + ttl });
      }

      return { owner, ips };
    })();

    inFlightProbes.set(key, task);
    try {
      const res = await task;
      return { owner: res.owner, ips: [...res.ips] };
    } finally {
      if (inFlightProbes.get(key) === task) {
        inFlightProbes.delete(key);
      }
    }
  } catch (err) {
    logEvent('error', 'cdn_error', ctx, {
      stage: 'probeOwner',
      domain: domain || ctx?.qname || '',
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
      fallbackAction: 'return_null_owner',
    });
    return { owner: null, ips: [] };
  }
}

/** Clear the module-level owner probe cache (test-only helper). */
export function __resetProbeCacheForTests(): void {
  probeGeneration++;
  probeCache.clear();
  inFlightProbes.clear();
}
