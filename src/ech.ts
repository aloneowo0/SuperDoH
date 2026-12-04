/**
 * Encrypted Client Hello (ECH) fetching, dynamic TLS probing, caching, and HTTPS RR injection.
 */

import {
  FLAGS,
  SVC_PARAMS,
  TYPES,
  buildQuery,
  createMessage,
  encodeResponse,
  getSvcParam,
  normalizeDomainName,
  parseMessage,
  setSvcParam,
  type DnsQuestion,
  type DnsRecord,
  type ParsedMessage,
} from '@superdoh/dns';
import { extractHttpsEch, parseEchConfigList, setHttpsEch } from '@superdoh/dns/ech';
import { probeEch, probeWithConnect } from '@superdoh/ech-probe';
import { DNS_FETCH_HEADERS, cancelDnsResponseBody, readDnsResponseBody } from './doh.js';
import { evaluateUpstreamResponse } from './edns.js';
import { BLOCKED_RANGES, HARD_TIMEOUT_MS } from './generated/config.js';
import { logEvent, recordFallback } from './logger.js';
import { META_ECH_PROBE_TARGETS } from './meta-route.js';
import type {
  CachedEchConfig,
  EchOwner,
  Env,
  RequestContext,
  RuntimeUpstreams,
} from './types.js';

export const FRESH_TTL_MS = 600_000;
export const STALE_TTL_MS = 3_600_000;

const CF_ECH_DOMAIN = 'cloudflare-ech.com';
const DEFAULT_ALPN: readonly string[] = ['h2', 'h3'];
const textDecoder = new TextDecoder();

export type EchInjectionStatus =
  | 'injected'
  | 'built'
  | 'rcode_not_noerror'
  | 'unchanged'
  | 'failed';

export interface InjectHttpsEchResult {
  readonly wire: Uint8Array;
  readonly changed: boolean;
  readonly status: EchInjectionStatus;
}

interface TimestampedEchCache {
  readonly ts: number;
  readonly data: CachedEchConfig;
}

let cfEchCache: TimestampedEchCache | null = null;
let metaEchCache: TimestampedEchCache | null = null;
let cfInFlight: Promise<CachedEchConfig | null> | null = null;
let metaInFlight: Promise<CachedEchConfig | null> | null = null;
let cacheGeneration = 0;

function randomQueryId(): number {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  return arr[0]!;
}

function extractAlpnFromMessage(msg: ParsedMessage): readonly string[] {
  for (let i = 0; i < msg.answers.length; i++) {
    const rec = msg.answers[i]!;
    if (rec.rtype !== TYPES.HTTPS || !('Https' in rec.rdata)) continue;
    if (rec.rdata.Https.priority === 0) continue;

    const rawAlpn = getSvcParam(rec, SVC_PARAMS.ALPN);
    if (rawAlpn && rawAlpn.length > 0) {
      const protocols: string[] = [];
      for (let j = 0; j < rawAlpn.length; j++) {
        const bytes = rawAlpn[j]!;
        if (bytes.length > 0) {
          protocols.push(textDecoder.decode(Uint8Array.from(bytes)));
        }
      }
      if (protocols.length > 0) return protocols;
    }
    break;
  }
  return DEFAULT_ALPN;
}

function getStaleEch(
  cached: TimestampedEchCache | null,
  stage: string,
  owner: EchOwner,
  ctx: RequestContext | null,
): CachedEchConfig | null {
  if (!cached || Date.now() - cached.ts >= STALE_TTL_MS) return null;
  recordFallback(ctx, {
    stage,
    owner,
    reason: 'using_last_known_good',
    from: 'fresh_ech',
    to: 'stale_ech',
  });
  return {
    base64: cached.data.base64,
    alpn: cached.data.alpn,
    stale: true,
  };
}

async function refreshCfEch(
  runtimeUpstreams: RuntimeUpstreams,
  ctx: RequestContext | null,
  gen: number,
): Promise<CachedEchConfig | null> {
  try {
    const keys = runtimeUpstreams.upstreamKeys.slice(0, 3);
    if (keys.length === 0) return null;

    const queryWire = buildQuery(CF_ECH_DOMAIN, TYPES.HTTPS, randomQueryId());
    const ctrl = new AbortController();
    const timer = setTimeout(() => {
      try {
        ctrl.abort();
      } catch {
        // ignore
      }
    }, HARD_TIMEOUT_MS);
    const deadline = Date.now() + HARD_TIMEOUT_MS;
    let winningWire: Uint8Array | null = null;

    try {
      for (let i = 0; i < keys.length && winningWire === null && Date.now() < deadline; i++) {
        const upstream = runtimeUpstreams.upstreams[keys[i]!];
        if (!upstream) continue;
        try {
          const res = await fetch(upstream.url, {
            method: 'POST',
            headers: DNS_FETCH_HEADERS,
            body: queryWire,
            signal: ctrl.signal,
          });
          if (res.status !== 200) {
            cancelDnsResponseBody(res);
            continue;
          }
          const respWire = await readDnsResponseBody(res);
          const evalRes = evaluateUpstreamResponse(respWire, queryWire, BLOCKED_RANGES);
          if (evalRes.passed && evalRes.classification === 'positive') {
            winningWire = respWire;
          }
        } catch {
          // try next upstream
        }
      }
    } finally {
      clearTimeout(timer);
    }

    if (!winningWire) return null;

    const msg = parseMessage(winningWire);
    const echConfigs = extractHttpsEch(msg);
    const base64 = echConfigs[0];
    if (!base64) return null;

    const alpn = extractAlpnFromMessage(msg);
    const data: CachedEchConfig = {
      base64,
      alpn,
    };

    if (gen === cacheGeneration) {
      cfEchCache = { ts: Date.now(), data };
    }
    return data;
  } catch (err) {
    logEvent('error', 'ech_error', ctx, {
      stage: 'fetchCfEch',
      domain: CF_ECH_DOMAIN,
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
    });
    return null;
  }
}

/**
 * Fetch Cloudflare's current ECH configuration from `cloudflare-ech.com` HTTPS(65).
 * Coalesces concurrent requests, caches fresh results for 10m, and serves stale up to 1h on failure.
 */
export async function fetchCfEch(
  runtimeUpstreams: RuntimeUpstreams,
  ctx: RequestContext | null = null,
): Promise<CachedEchConfig | null> {
  if (cfEchCache && Date.now() - cfEchCache.ts < FRESH_TTL_MS) {
    return cfEchCache.data;
  }

  let task = cfInFlight;
  if (!task) {
    const gen = cacheGeneration;
    const created = refreshCfEch(runtimeUpstreams, ctx, gen).finally(() => {
      if (cfInFlight === created) {
        cfInFlight = null;
      }
    });
    cfInFlight = created;
    task = created;
  }

  const fresh = await task;
  if (fresh) return fresh;
  return getStaleEch(cfEchCache, 'fetchCfEch', 'CF', ctx);
}

async function refreshMetaEch(
  env: Env | undefined,
  ctx: RequestContext | null,
  gen: number,
): Promise<CachedEchConfig | null> {
  const connectFn = env?.__ECH_CONNECT__;
  const timeoutMs = connectFn
    ? HARD_TIMEOUT_MS
    : Math.min(Math.max(HARD_TIMEOUT_MS, 1500), 3000);

  let lastError: unknown = null;

  for (let i = 0; i < META_ECH_PROBE_TARGETS.length; i++) {
    const target = META_ECH_PROBE_TARGETS[i]!;
    try {
      const options = {
        hostname: target.hostname,
        serverName: target.serverName,
        alpn: ['h2'] as const,
        timeoutMs,
      };
      const result = connectFn
        ? await probeWithConnect(connectFn, options)
        : await probeEch(options);

      const parsed = parseEchConfigList(result.base64);
      const data: CachedEchConfig = {
        base64: parsed.base64,
        alpn: DEFAULT_ALPN,
      };

      if (gen === cacheGeneration) {
        metaEchCache = { ts: Date.now(), data };
      }
      return data;
    } catch (err) {
      lastError = err;
    }
  }

  logEvent('warn', 'ech_error', ctx, {
    stage: 'fetchMetaEch',
    targetsTried: META_ECH_PROBE_TARGETS.length,
    errorName: lastError instanceof Error ? lastError.name : 'Error',
    errorMessage:
      lastError instanceof Error
        ? lastError.message
        : String(lastError ?? 'All Meta ECH probe targets failed'),
  });
  return null;
}

/**
 * Dynamically probe Meta's live TLS 1.3 ECH retry-config across `META_ECH_PROBE_TARGETS`.
 * Coalesces concurrent probes, caches fresh results for 10m, and serves stale up to 1h on failure.
 */
export async function fetchMetaEch(
  env: Env | undefined,
  ctx: RequestContext | null = null,
): Promise<CachedEchConfig | null> {
  if (metaEchCache && Date.now() - metaEchCache.ts < FRESH_TTL_MS) {
    return metaEchCache.data;
  }

  let task = metaInFlight;
  if (!task) {
    const gen = cacheGeneration;
    const created = refreshMetaEch(env, ctx, gen).finally(() => {
      if (metaInFlight === created) {
        metaInFlight = null;
      }
    });
    metaInFlight = created;
    task = created;
  }

  const fresh = await task;
  if (fresh) return fresh;
  return getStaleEch(metaEchCache, 'fetchMetaEch', 'META', ctx);
}

/**
 * Inject ECH into an upstream HTTPS(65) response wire or synthesize a clean ServiceMode HTTPS answer.
 */
export function injectHttpsEch(
  responseWire: Uint8Array,
  clientQuery: ParsedMessage,
  clientWire: Uint8Array,
  owner: EchOwner,
  echConfig: CachedEchConfig,
  ctx: RequestContext | null = null,
): InjectHttpsEchResult {
  try {
    const msg = parseMessage(responseWire);
    if (msg.rcode !== 0) {
      return { wire: responseWire, changed: false, status: 'rcode_not_noerror' };
    }

    const buildFreshHttpsWire = (): InjectHttpsEchResult => {
      const q0 = clientQuery.questions[0];
      if (!q0) {
        return { wire: responseWire, changed: false, status: 'failed' };
      }

      const rec: DnsRecord = {
        name: q0.name,
        rtype: TYPES.HTTPS,
        class: 1,
        ttl: 300,
        rdata: {
          Https: {
            priority: 1,
            target: '.',
            params: [],
          },
        },
      };

      if (echConfig.alpn.length > 0) {
        setSvcParam(rec, SVC_PARAMS.ALPN, echConfig.alpn);
      }
      setHttpsEch(rec, echConfig.base64);

      const freshMsg = createMessage({
        id: clientQuery.id,
        flags: FLAGS.QR | FLAGS.RA | (clientQuery.flags & (FLAGS.RD | FLAGS.CD)),
        questions: clientQuery.questions.map((q) => ({ ...q })),
        answers: [rec],
      });

      const encoded = encodeResponse(freshMsg, clientWire, 65535);
      if (encoded === null) {
        return { wire: responseWire, changed: false, status: 'failed' };
      }
      return { wire: encoded, changed: true, status: 'built' };
    };

    if (owner === 'META') {
      return buildFreshHttpsWire();
    }

    if (msg.answers.length === 0) {
      return buildFreshHttpsWire();
    }

    let serviceModeCount = 0;
    const invalidateRrsets: DnsQuestion[] = [];
    const seenRrsetKeys = new Set<string>();

    for (let i = 0; i < msg.answers.length; i++) {
      const rec = msg.answers[i]!;
      if (rec.rtype !== TYPES.HTTPS || !('Https' in rec.rdata)) continue;
      if (rec.rdata.Https.priority === 0) continue;

      serviceModeCount++;
      setHttpsEch(rec, echConfig.base64);
      if (getSvcParam(rec, SVC_PARAMS.ALPN) === undefined && echConfig.alpn.length > 0) {
        setSvcParam(rec, SVC_PARAMS.ALPN, echConfig.alpn);
      }

      const rrKey = `${normalizeDomainName(rec.name)}\0${rec.rtype}\0${rec.class}`;
      if (!seenRrsetKeys.has(rrKey)) {
        seenRrsetKeys.add(rrKey);
        invalidateRrsets.push({
          name: rec.name,
          rtype: TYPES.HTTPS,
          class: rec.class,
        });
      }
    }

    if (serviceModeCount === 0) {
      return buildFreshHttpsWire();
    }

    msg.flags &= ~FLAGS.TC;
    const encoded = encodeResponse(msg, clientWire, 65535, {
      strip_message_authentication: true,
      invalidate_rrsets: invalidateRrsets,
    });
    if (encoded === null) {
      return { wire: responseWire, changed: false, status: 'failed' };
    }
    return { wire: encoded, changed: true, status: 'injected' };
  } catch (err) {
    logEvent('error', 'ech_error', ctx, {
      stage: 'injectHttpsEch',
      domain: clientQuery.questions[0]?.name ?? ctx?.qname ?? '',
      owner,
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
    });
    return { wire: responseWire, changed: false, status: 'failed' };
  }
}

/** Clear all module-level ECH caches and in-flight promises (test-only helper). */
export function __resetEchCachesForTests(): void {
  cacheGeneration++;
  cfEchCache = null;
  metaEchCache = null;
  cfInFlight = null;
  metaInFlight = null;
}
