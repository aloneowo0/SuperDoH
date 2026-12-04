/**
 * Single unified dual-path upstream scheduler supporting DoH (`https://`),
 * DoT (`tls://` / `dot://`), and DNS-over-TCP (`tcp://`) with ECS protect window
 * and immediate losing-path cancellation.
 */

import type { ExtractedIp } from '@superdoh/dns';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';
import type { ConnectFn } from '@superdoh/ech-probe';
import { BLOCKED_CIDRS, ECS_PROTECT_MS, HARD_TIMEOUT_MS } from './config.js';
import { DNS_FETCH_HEADERS, cancelDnsResponseBody, readDnsResponseBody } from './doh.js';
import { evaluateUpstreamResponse } from './edns.js';
import type { CompiledCidrs, EvaluatedUpstreamResponse, UpstreamEndpoint } from './types.js';

export interface DualPathOptions {
  readonly timeoutMs?: number | undefined;
  readonly ecsProtectMs?: number | undefined;
  readonly blockedCidrs?: CompiledCidrs | undefined;
  readonly foreignOnly?: boolean | undefined;
  readonly connectFn?: ConnectFn | undefined;
  /** Optional predicate to validate a positive response before accepting it as a winner. */
  readonly accept?: ((evalRes: EvaluatedUpstreamResponse, wire: Uint8Array) => boolean) | undefined;
}

export type DualPathResult =
  | {
      readonly ok: true;
      readonly wire: Uint8Array;
      readonly time: number;
      readonly classification: 'positive' | 'negative';
      readonly rcode: number;
      readonly answerCount: number;
      readonly ips: readonly ExtractedIp[];
    }
  | {
      readonly ok: false;
      readonly time: number;
      readonly filtered: boolean;
    };

export type ParsedUpstreamTarget =
  | {
      readonly kind: 'doh';
      readonly url: string;
    }
  | {
      readonly kind: 'socket';
      readonly hostname: string;
      readonly port: number;
      readonly secureTransport: 'on' | 'off';
    };

let cachedCfConnect: ConnectFn | null = null;

async function getDefaultSocketConnect(): Promise<ConnectFn> {
  if (cachedCfConnect !== null) return cachedCfConnect;
  const mod = await import('cloudflare:sockets');
  cachedCfConnect = (target, options) =>
    mod.connect(target, {
      secureTransport: options?.secureTransport ?? 'off',
      allowHalfOpen: options?.allowHalfOpen ?? false,
    });
  return cachedCfConnect;
}

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
}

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

async function queryDohEndpoint(
  url: string,
  queryWire: Uint8Array,
  signal: AbortSignal,
): Promise<Uint8Array | null> {
  const res = await fetch(url, {
    method: 'POST',
    headers: DNS_FETCH_HEADERS,
    body: toBodyInit(queryWire),
    signal,
  });

  if (signal.aborted || res.status !== 200) {
    cancelDnsResponseBody(res);
    return null;
  }

  return readDnsResponseBody(res);
}

async function querySocketEndpoint(
  target: Extract<ParsedUpstreamTarget, { kind: 'socket' }>,
  queryWire: Uint8Array,
  signal: AbortSignal,
  connectFn: ConnectFn | undefined,
): Promise<Uint8Array | null> {
  if (signal.aborted) return null;

  const framedQuery = frameTcpMessage(queryWire);
  const connect = connectFn ?? (await getDefaultSocketConnect());
  if (signal.aborted) return null;

  const socket = connect(
    { hostname: target.hostname, port: target.port },
    { secureTransport: target.secureTransport, allowHalfOpen: false },
  );
  void socket.closed.catch(() => {});

  let activeReader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let activeWriter: WritableStreamDefaultWriter<Uint8Array> | undefined;
  let socketClosed = false;
  const closeSocket = (): void => {
    if (socketClosed) return;
    socketClosed = true;
    if (activeReader !== undefined) {
      try {
        void activeReader.cancel().catch(() => {});
      } catch {
        // Ignore stream cancel errors during teardown.
      }
    }
    if (activeWriter !== undefined) {
      try {
        void activeWriter.abort().catch(() => {});
      } catch {
        // Ignore stream abort errors during teardown.
      }
    }
    try {
      void socket.close().catch(() => {});
    } catch {
      // Ignore synchronous socket close errors.
    }
  };

  let onAbort: (() => void) | undefined;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    onAbort = () => {
      closeSocket();
      const err = new Error('Upstream socket aborted');
      err.name = 'AbortError';
      reject(err);
    };
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });

  try {
    await Promise.race([socket.opened, abortPromise]);

    const writer = socket.writable.getWriter();
    activeWriter = writer;
    let pendingWrite: Promise<void> | undefined;
    let writeSettled = true;
    const releaseWriter = (): void => {
      if (activeWriter === writer) activeWriter = undefined;
      try {
        writer.releaseLock();
      } catch {
        // Ignore lock release failures after abort/close.
      }
    };

    try {
      const writeOp = writer.write(framedQuery);
      pendingWrite = writeOp;
      writeSettled = false;
      void writeOp.then(
        () => {
          writeSettled = true;
        },
        () => {
          writeSettled = true;
        },
      );
      await Promise.race([writeOp, abortPromise]);
      pendingWrite = undefined;
    } finally {
      if (writeSettled) {
        releaseWriter();
      } else if (pendingWrite !== undefined) {
        void pendingWrite.then(releaseWriter, releaseWriter);
      }
    }

    const framer = createTcpFramer({ maxMessageBytes: 65535, maxBufferBytes: 131074 });
    const reader = socket.readable.getReader();
    activeReader = reader;
    let pendingRead: Promise<ReadableStreamReadResult<Uint8Array>> | undefined;
    let readSettled = true;
    const releaseReader = (): void => {
      if (activeReader === reader) activeReader = undefined;
      try {
        reader.releaseLock();
      } catch {
        // Ignore lock release failures after abort/close.
      }
    };

    try {
      while (true) {
        const readOp = reader.read();
        pendingRead = readOp;
        readSettled = false;
        void readOp.then(
          () => {
            readSettled = true;
          },
          () => {
            readSettled = true;
          },
        );
        const next = await Promise.race([readOp, abortPromise]);
        pendingRead = undefined;
        if (next.done) {
          return null;
        }
        const frames = framer.push(next.value);
        if (frames.length > 0) {
          return frames[0]!;
        }
      }
    } finally {
      if (readSettled) {
        releaseReader();
      } else if (pendingRead !== undefined) {
        void pendingRead.then(releaseReader, releaseReader);
      }
    }
  } finally {
    if (onAbort !== undefined) {
      signal.removeEventListener('abort', onAbort);
    }
    closeSocket();
  }
}

/**
 * Select at most 2 upstream endpoints, preferring 1 ECS-capable + 1 non-ECS fallback
 * when mixed capabilities exist, or the first 2 endpoints when homogeneous.
 */
export function selectDualUpstreams(
  upstreams: readonly UpstreamEndpoint[],
  foreignOnly: boolean = false,
): readonly UpstreamEndpoint[] {
  const pool = foreignOnly ? upstreams.filter((u) => !u.domestic) : upstreams;
  if (pool.length <= 2) return pool;

  let ecsPick: UpstreamEndpoint | undefined;
  let nonEcsPick: UpstreamEndpoint | undefined;

  for (let i = 0; i < pool.length; i++) {
    const u = pool[i]!;
    if (u.ecs && ecsPick === undefined) {
      ecsPick = u;
    } else if (!u.ecs && nonEcsPick === undefined) {
      nonEcsPick = u;
    }
    if (ecsPick !== undefined && nonEcsPick !== undefined) {
      return [ecsPick, nonEcsPick];
    }
  }

  return pool.slice(0, 2);
}

/**
 * Query up to 2 upstream endpoints (DoH, DoT, or DNS-over-TCP) concurrently with ECS priority window and immediate abort.
 */
export async function queryDualPath(
  queryWire: Uint8Array,
  upstreams: readonly UpstreamEndpoint[],
  options?: DualPathOptions,
): Promise<DualPathResult> {
  const foreignOnly = options?.foreignOnly ?? false;
  const selected = selectDualUpstreams(upstreams, foreignOnly);
  if (selected.length === 0) {
    return { ok: false, time: 0, filtered: false };
  }

  const timeoutMs = options?.timeoutMs ?? HARD_TIMEOUT_MS;
  const ecsProtectMs = options?.ecsProtectMs ?? ECS_PROTECT_MS;
  const blockedCidrs = options?.blockedCidrs ?? BLOCKED_CIDRS;
  const connectFn = options?.connectFn;
  const accept = options?.accept;

  const startedAt = Date.now();
  const controllers = selected.map(() => new AbortController());
  const pathDone = selected.map(() => false);
  const hasEcs = selected.some((u) => u.ecs);
  const hasNonEcs = selected.some((u) => !u.ecs);

  let protectActive = selected.length === 2 && hasEcs && hasNonEcs && ecsProtectMs > 0;
  let ecsSettled = !hasEcs;
  let pendingCount = selected.length;
  let heldPositive: Extract<DualPathResult, { ok: true }> | null = null;
  let heldNegative: Extract<DualPathResult, { ok: true }> | null = null;
  let heldNegativeIsEcs = false;
  let filtered = false;
  let settled = false;

  return new Promise<DualPathResult>((resolve) => {
    let hardTimer: ReturnType<typeof setTimeout> | undefined;
    let protectTimer: ReturnType<typeof setTimeout> | undefined;

    const finish = (result: DualPathResult): void => {
      if (settled) return;
      settled = true;
      if (hardTimer !== undefined) clearTimeout(hardTimer);
      if (protectTimer !== undefined) clearTimeout(protectTimer);

      for (let i = 0; i < controllers.length; i++) {
        if (!pathDone[i]) {
          try {
            controllers[i]!.abort();
          } catch {
            // Ignore abort errors on already-closed controllers.
          }
        }
      }
      resolve(result);
    };

    hardTimer = setTimeout(() => {
      if (settled) return;
      if (heldPositive !== null) {
        finish(heldPositive);
        return;
      }
      if (heldNegative !== null) {
        finish(heldNegative);
        return;
      }
      const elapsed = Date.now() - startedAt;
      console.warn(
        `[upstream] query timed out after ${elapsed}ms across ${selected.length} path(s)${filtered ? ' (filtered)' : ''}`,
      );
      finish({ ok: false, time: elapsed, filtered });
    }, Math.max(0, timeoutMs));

    if (protectActive) {
      protectTimer = setTimeout(() => {
        if (settled) return;
        protectActive = false;
        if (heldPositive !== null) {
          finish(heldPositive);
        }
      }, Math.max(0, ecsProtectMs));
    }

    for (let idx = 0; idx < selected.length; idx++) {
      const endpoint = selected[idx]!;
      const ctrl = controllers[idx]!;

      void (async () => {
        try {
          const parsedTarget = parseUpstreamUrl(endpoint.url);
          const respWire =
            parsedTarget.kind === 'doh'
              ? await queryDohEndpoint(parsedTarget.url, queryWire, ctrl.signal)
              : await querySocketEndpoint(parsedTarget, queryWire, ctrl.signal, connectFn);

          if (settled || respWire === null) return;

          const evalRes = evaluateUpstreamResponse(respWire, queryWire, blockedCidrs);
          if (!evalRes.passed) {
            if (evalRes.reason === 'blocked_ip') {
              filtered = true;
            }
            return;
          }

          if (evalRes.classification === 'positive') {
            if (accept && !accept(evalRes, respWire)) {
              filtered = true;
              return;
            }

            const posResult: Extract<DualPathResult, { ok: true }> = {
              ok: true,
              wire: respWire,
              time: Date.now() - startedAt,
              classification: 'positive',
              rcode: evalRes.rcode,
              answerCount: evalRes.answerCount,
              ips: evalRes.ips,
            };

            if (endpoint.ecs || !protectActive || ecsSettled) {
              pathDone[idx] = true;
              if (endpoint.ecs) ecsSettled = true;
              finish(posResult);
              return;
            }

            heldPositive = posResult;
          } else {
            const negResult: Extract<DualPathResult, { ok: true }> = {
              ok: true,
              wire: respWire,
              time: Date.now() - startedAt,
              classification: 'negative',
              rcode: evalRes.rcode,
              answerCount: evalRes.answerCount,
              ips: evalRes.ips,
            };
            if (heldNegative === null || (endpoint.ecs && !heldNegativeIsEcs)) {
              heldNegative = negResult;
              heldNegativeIsEcs = endpoint.ecs;
            }
          }
        } catch {
          // Network, socket, abort, or framing failure: let sibling/timeout handle it.
        } finally {
          pathDone[idx] = true;
          if (endpoint.ecs) ecsSettled = true;
          pendingCount--;

          if (!settled) {
            if (ecsSettled && heldPositive !== null) {
              finish(heldPositive);
            } else if (pendingCount === 0) {
              if (heldPositive !== null) {
                finish(heldPositive);
              } else if (heldNegative !== null) {
                finish(heldNegative);
              } else {
                const elapsed = Date.now() - startedAt;
                console.warn(
                  `[upstream] all ${selected.length} path(s) failed in ${elapsed}ms${filtered ? ' (filtered)' : ''}`,
                );
                finish({ ok: false, time: elapsed, filtered });
              }
            }
          }
        }
      })();
    }
  });
}
