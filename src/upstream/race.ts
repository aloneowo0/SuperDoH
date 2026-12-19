/**
 * Primary/fallback upstream DNS scheduler supporting DoH (`https://`),
 * DoT (`tls://` / `dot://`), and DNS-over-TCP (`tcp://`) with 10ms primary grace
 * window, 0ms failover, and immediate losing-path cancellation.
 */

import type { ExtractedIp } from '@superdoh/dns';
import type { ConnectFn } from '@superdoh/ech-probe';
import pLimit from 'p-limit';
import { BLOCKED_CIDRS, evaluateUpstreamResponse } from '../dns/edns.js';
import type {
  CompiledCidrs,
  EvaluatedUpstreamResponse,
  UpstreamTarget,
  UpstreamsConfig,
} from '../types.js';
import { queryDohEndpoint } from './doh-transport.js';
import {
  DEFAULT_HARD_TIMEOUT_MS,
  querySocketBatch,
  querySocketEndpoint,
  type SocketUpstreamTarget,
} from './socket-transport.js';

export const UPSTREAMS: UpstreamsConfig = {
  primary: { name: 'google', url: 'https://dns.google/dns-query' },
  fallback: { name: 'quad9', url: 'https://dns12.quad9.net/dns-query' },
  meta: { name: 'google-dot', url: 'tls://8.8.8.8:853' },
  primaryGraceMs: 10,
  hardTimeoutMs: DEFAULT_HARD_TIMEOUT_MS,
};

export type ParsedUpstreamTarget =
  | {
      readonly kind: 'doh';
      readonly url: string;
    }
  | SocketUpstreamTarget;

export interface SingleUpstreamOptions {
  readonly timeoutMs?: number | undefined;
  readonly blockedCidrs?: CompiledCidrs | undefined;
  readonly connectFn?: ConnectFn | undefined;
  readonly accept?: ((evalRes: EvaluatedUpstreamResponse, wire: Uint8Array) => boolean) | undefined;
}

export interface BatchUpstreamOptions extends SingleUpstreamOptions {
  readonly maxConcurrent?: number | undefined;
}

export interface PrimaryFallbackOptions extends SingleUpstreamOptions {
  readonly primaryGraceMs?: number | undefined;
}

export type PrimaryFallbackResult =
  | {
      readonly ok: true;
      readonly wire: Uint8Array;
      readonly upstream: 'primary' | 'fallback';
      readonly time: number;
      readonly classification: 'positive' | 'negative';
      readonly rcode: number;
      readonly answerCount: number;
      readonly ips: readonly ExtractedIp[];
    }
  | {
      readonly ok: false;
      readonly upstream: 'none';
      readonly time: number;
      readonly filtered: boolean;
    };

/**
 * Parse and validate an upstream endpoint URL (`https://`, `tls://`, `dot://`, or `tcp://`).
 */
export function parseUpstreamUrl(rawUrl: string): ParsedUpstreamTarget {
  const parsed = new URL(rawUrl);
  const proto = parsed.protocol.toLowerCase();

  if (proto === 'https:') {
    return { kind: 'doh', url: parsed.toString() };
  }

  if (proto === 'tcp:' || proto === 'tls:' || proto === 'dot:') {
    if (
      parsed.username !== '' ||
      parsed.password !== '' ||
      (parsed.pathname !== '' && parsed.pathname !== '/') ||
      parsed.search !== '' ||
      parsed.hash !== ''
    ) {
      throw new TypeError(`Invalid ${proto}// upstream URL components: ${rawUrl}`);
    }

    const rawHost = parsed.hostname;
    const hostname =
      rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
    if (hostname.length === 0) {
      throw new TypeError(`Missing hostname in upstream URL: ${rawUrl}`);
    }

    const isTls = proto === 'tls:' || proto === 'dot:';
    const port = parsed.port === '' ? (isTls ? 853 : 53) : Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new RangeError(`Invalid port in upstream URL: ${rawUrl}`);
    }

    return {
      kind: 'socket',
      hostname,
      port,
      secureTransport: isTls ? 'on' : 'off',
    };
  }

  throw new TypeError(`Unsupported upstream protocol "${proto}" in ${rawUrl}`);
}

async function executeUpstreamLeg(
  role: 'primary' | 'fallback',
  endpoint: UpstreamTarget,
  queryWire: Uint8Array,
  signal: AbortSignal,
  startedAt: number,
  blockedCidrs: CompiledCidrs,
  connectFn: ConnectFn | undefined,
  accept: ((evalRes: EvaluatedUpstreamResponse, wire: Uint8Array) => boolean) | undefined,
  onFiltered: () => void,
): Promise<Extract<PrimaryFallbackResult, { ok: true }> | null> {
  try {
    const parsedTarget = parseUpstreamUrl(endpoint.url);
    const respWire =
      parsedTarget.kind === 'doh'
        ? await queryDohEndpoint(parsedTarget.url, queryWire, signal)
        : await querySocketEndpoint(parsedTarget, queryWire, signal, connectFn);

    if (signal.aborted || respWire === null) return null;

    const evalRes = evaluateUpstreamResponse(respWire, queryWire, blockedCidrs);
    if (!evalRes.passed) {
      if (evalRes.reason === 'blocked_ip') {
        onFiltered();
      }
      return null;
    }

    if (evalRes.classification === 'positive' && accept && !accept(evalRes, respWire)) {
      onFiltered();
      return null;
    }

    if (evalRes.classification === 'invalid') {
      return null;
    }

    return {
      ok: true,
      wire: respWire,
      upstream: role,
      time: Date.now() - startedAt,
      classification: evalRes.classification,
      rcode: evalRes.rcode,
      answerCount: evalRes.answerCount,
      ips: evalRes.ips,
    };
  } catch {
    return null;
  }
}

/**
 * Query primary and fallback upstreams concurrently with a 10ms primary grace window
 * and immediate losing-path cancellation.
 */
export async function queryPrimaryFallback(
  queryWire: Uint8Array,
  upstreams: UpstreamsConfig,
  options?: PrimaryFallbackOptions,
): Promise<PrimaryFallbackResult> {
  const timeoutMs = options?.timeoutMs ?? upstreams.hardTimeoutMs ?? UPSTREAMS.hardTimeoutMs;
  const primaryGraceMs =
    options?.primaryGraceMs ?? upstreams.primaryGraceMs ?? UPSTREAMS.primaryGraceMs;
  const blockedCidrs = options?.blockedCidrs ?? BLOCKED_CIDRS;
  const connectFn = options?.connectFn;
  const accept = options?.accept;

  const startedAt = Date.now();
  const primaryCtrl = new AbortController();
  const fallbackCtrl = new AbortController();

  let primaryDone = false;
  let fallbackDone = false;
  let bufferedFallback: Extract<PrimaryFallbackResult, { ok: true }> | null = null;
  let filtered = false;
  let settled = false;

  return new Promise<PrimaryFallbackResult>((resolve) => {
    let hardTimer: ReturnType<typeof setTimeout> | undefined;
    let graceTimer: ReturnType<typeof setTimeout> | undefined;

    const finish = (result: PrimaryFallbackResult): void => {
      if (settled) return;
      settled = true;
      if (hardTimer !== undefined) clearTimeout(hardTimer);
      if (graceTimer !== undefined) clearTimeout(graceTimer);

      if (!primaryDone) {
        try {
          primaryCtrl.abort();
        } catch {
          // Ignore abort errors on already-closed controllers.
        }
      }
      if (!fallbackDone) {
        try {
          fallbackCtrl.abort();
        } catch {
          // Ignore abort errors on already-closed controllers.
        }
      }
      resolve(result);
    };

    hardTimer = setTimeout(() => {
      if (settled) return;
      if (bufferedFallback !== null) {
        finish(bufferedFallback);
        return;
      }
      finish({
        ok: false,
        upstream: 'none',
        time: Date.now() - startedAt,
        filtered,
      });
    }, Math.max(0, timeoutMs));

    void executeUpstreamLeg(
      'primary',
      upstreams.primary,
      queryWire,
      primaryCtrl.signal,
      startedAt,
      blockedCidrs,
      connectFn,
      accept,
      () => {
        filtered = true;
      },
    ).then((res) => {
      primaryDone = true;
      if (settled) return;

      if (res !== null) {
        finish(res);
        return;
      }

      if (bufferedFallback !== null) {
        finish(bufferedFallback);
        return;
      }

      if (fallbackDone) {
        finish({
          ok: false,
          upstream: 'none',
          time: Date.now() - startedAt,
          filtered,
        });
      }
    });

    void executeUpstreamLeg(
      'fallback',
      upstreams.fallback,
      queryWire,
      fallbackCtrl.signal,
      startedAt,
      blockedCidrs,
      connectFn,
      accept,
      () => {
        filtered = true;
      },
    ).then((res) => {
      fallbackDone = true;
      if (settled) return;

      if (res !== null) {
        if (primaryDone) {
          finish(res);
          return;
        }
        bufferedFallback = res;
        if (primaryGraceMs <= 0) {
          finish(bufferedFallback);
          return;
        }
        graceTimer = setTimeout(() => {
          if (!settled && bufferedFallback !== null) {
            finish(bufferedFallback);
          }
        }, primaryGraceMs);
        return;
      }

      if (primaryDone) {
        finish({
          ok: false,
          upstream: 'none',
          time: Date.now() - startedAt,
          filtered,
        });
      }
    });
  });
}

/**
 * Query a single upstream endpoint (DoH, DoT, or DNS-over-TCP) with timeout and validation.
 */
export async function querySingleUpstream(
  queryWire: Uint8Array,
  endpoint: UpstreamTarget,
  options?: SingleUpstreamOptions,
): Promise<PrimaryFallbackResult> {
  const timeoutMs = options?.timeoutMs ?? UPSTREAMS.hardTimeoutMs;
  const blockedCidrs = options?.blockedCidrs ?? BLOCKED_CIDRS;
  const connectFn = options?.connectFn;
  const accept = options?.accept;

  const startedAt = Date.now();
  const ctrl = new AbortController();
  let filtered = false;
  let done = false;

  return new Promise<PrimaryFallbackResult>((resolve) => {
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      try {
        ctrl.abort();
      } catch {
        // Ignore abort errors.
      }
      resolve({
        ok: false,
        upstream: 'none',
        time: Date.now() - startedAt,
        filtered,
      });
    }, Math.max(0, timeoutMs));

    void executeUpstreamLeg(
      'primary',
      endpoint,
      queryWire,
      ctrl.signal,
      startedAt,
      blockedCidrs,
      connectFn,
      accept,
      () => {
        filtered = true;
      },
    ).then((res) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (res !== null) {
        resolve(res);
      } else {
        resolve({
          ok: false,
          upstream: 'none',
          time: Date.now() - startedAt,
          filtered,
        });
      }
    });
  });
}

/**
 * Query a batch of DNS wires against a single upstream endpoint:
 * - `tcp://` / `tls://` / `dot://`: single-connection RFC 7766 pipelined batch
 * - `https://`: bounded concurrent DoH batches (`maxConcurrent`, default 6)
 */
export async function queryBatchUpstream(
  queryWires: readonly Uint8Array[],
  endpoint: UpstreamTarget,
  options?: BatchUpstreamOptions,
): Promise<PrimaryFallbackResult[]> {
  if (queryWires.length === 0) return [];

  let parsedTarget: ParsedUpstreamTarget;
  try {
    parsedTarget = parseUpstreamUrl(endpoint.url);
  } catch {
    return queryWires.map(() => ({
      ok: false,
      upstream: 'none',
      time: 0,
      filtered: false,
    }));
  }

  if (parsedTarget.kind === 'socket') {
    return querySocketBatch(parsedTarget, queryWires, options);
  }

  const effectiveMax = Math.max(1, Math.floor(options?.maxConcurrent ?? 6));
  const limit = pLimit(effectiveMax);
  return Promise.all(
    queryWires.map((wire) => limit(() => querySingleUpstream(wire, endpoint, options))),
  );
}
