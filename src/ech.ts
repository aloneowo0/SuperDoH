/**
 * Policy-driven Encrypted Client Hello (ECH) fetcher, TLS probe, cache, and HTTPS RR injector.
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
import { queryDualPath } from './upstream.js';
import type { CachedEchConfig, EchPolicy, Env, WorkerConfig } from './types.js';

export const FRESH_TTL_MS = 600_000;
export const STALE_TTL_MS = 3_600_000;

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

const echCache = new Map<string, TimestampedEchCache>();
const inFlight = new Map<string, Promise<CachedEchConfig | null>>();
let cacheGeneration = 0;

function randomQueryId(): number {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  return arr[0]!;
}

function policyCacheKey(policy: EchPolicy): string {
  if (policy.kind === 'dns') {
    return `dns:${normalizeDomainName(policy.domain)}`;
  }
  const targetsKey = policy.targets
    .map((t) => `${t.hostname}:${t.port ?? 443}:${t.serverName}`)
    .join(',');
  return `tls:${targetsKey}`;
}

function extractAlpnFromMessage(
  msg: ParsedMessage,
  fallbackAlpn: readonly string[],
): readonly string[] {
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
  return fallbackAlpn;
}

async function refreshDnsEch(
  policy: Extract<EchPolicy, { kind: 'dns' }>,
  config: WorkerConfig,
  env: Env | undefined,
  cacheKey: string,
  gen: number,
): Promise<CachedEchConfig | null> {
  try {
    const queryWire = buildQuery(policy.domain, TYPES.HTTPS, randomQueryId());
    const res = await queryDualPath(queryWire, config.upstreams, {
      timeoutMs: config.hardTimeoutMs,
      ecsProtectMs: config.ecsProtectMs,
      blockedCidrs: config.blockedCidrs,
      foreignOnly: true,
      connectFn: env?.__DNS_CONNECT__,
      accept: (_evalRes, respWire) => {
        try {
          return extractHttpsEch(parseMessage(respWire)).length > 0;
        } catch {
          return false;
        }
      },
    });

    if (!res.ok || res.classification !== 'positive') return null;

    const msg = parseMessage(res.wire);
    const base64 = extractHttpsEch(msg)[0];
    if (!base64) return null;

    const alpn = extractAlpnFromMessage(msg, policy.defaultAlpn ?? DEFAULT_ALPN);
    const data: CachedEchConfig = { base64, alpn };
    if (gen === cacheGeneration) {
      echCache.set(cacheKey, { ts: Date.now(), data });
    }
    return data;
  } catch (err) {
    console.warn(`[ech] dns refresh failed for ${policy.domain}:`, err);
    return null;
  }
}

async function refreshTlsProbeEch(
  policy: Extract<EchPolicy, { kind: 'tls-probe' }>,
  config: WorkerConfig,
  env: Env | undefined,
  cacheKey: string,
  gen: number,
): Promise<CachedEchConfig | null> {
  const connectFn = env?.__ECH_CONNECT__;
  const timeoutMs = connectFn
    ? config.hardTimeoutMs
    : Math.min(Math.max(config.hardTimeoutMs, 1500), 3000);
  const alpn = policy.defaultAlpn ?? DEFAULT_ALPN;

  let lastError: unknown = null;

  for (let i = 0; i < policy.targets.length; i++) {
    const target = policy.targets[i]!;
    try {
      const options = {
        hostname: target.hostname,
        ...(target.port !== undefined ? { port: target.port } : {}),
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
        alpn,
      };
      if (gen === cacheGeneration) {
        echCache.set(cacheKey, { ts: Date.now(), data });
      }
      return data;
    } catch (err) {
      lastError = err;
    }
  }

  console.warn(
    `[ech] tls-probe failed across ${policy.targets.length} target(s):`,
    lastError instanceof Error ? lastError.message : String(lastError ?? 'unknown error'),
  );
  return null;
}

/**
 * Fetch an ECH configuration for a declarative `EchPolicy` with single-flight dedup
 * and 10-minute fresh / 1-hour stale caching.
 */
export async function getEchConfig(
  policy: EchPolicy,
  config: WorkerConfig,
  env?: Env,
): Promise<CachedEchConfig | null> {
  const key = policyCacheKey(policy);
  const cached = echCache.get(key);
  if (cached && Date.now() - cached.ts < FRESH_TTL_MS) {
    return cached.data;
  }

  let task = inFlight.get(key);
  if (!task) {
    const gen = cacheGeneration;
    const promise = (
      policy.kind === 'dns'
        ? refreshDnsEch(policy, config, env, key, gen)
        : refreshTlsProbeEch(policy, config, env, key, gen)
    ).finally(() => {
      if (inFlight.get(key) === promise) {
        inFlight.delete(key);
      }
    });
    inFlight.set(key, promise);
    task = promise;
  }

  const fresh = await task;
  if (fresh) return fresh;

  const staleCandidate = echCache.get(key);
  if (staleCandidate && Date.now() - staleCandidate.ts < STALE_TTL_MS) {
    console.warn(`[ech] serving stale ECH config for ${key}`);
    return {
      base64: staleCandidate.data.base64,
      alpn: staleCandidate.data.alpn,
      stale: true,
    };
  }

  console.warn(`[ech] no ECH config available for ${key}`);
  return null;
}

/**
 * Inject ECH into an upstream HTTPS(65) response wire or synthesize a clean ServiceMode HTTPS answer.
 */
export function injectHttpsEch(
  responseWire: Uint8Array,
  clientQuery: ParsedMessage,
  clientWire: Uint8Array,
  policy: EchPolicy,
  echConfig: CachedEchConfig,
  preParsedMsg?: ParsedMessage,
): InjectHttpsEchResult {
  try {
    const msg = preParsedMsg ?? parseMessage(responseWire);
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

    if (policy.stripCname === true || msg.answers.length === 0) {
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
    console.warn('[ech] injectHttpsEch failed:', err);
    return { wire: responseWire, changed: false, status: 'failed' };
  }
}

/** Clear all module-level ECH caches and in-flight promises (test-only helper). */
export function __resetEchCachesForTests(): void {
  cacheGeneration++;
  echCache.clear();
  inFlight.clear();
}
