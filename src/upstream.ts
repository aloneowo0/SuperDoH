/**
 * Primary/fallback upstream DNS scheduler supporting DoH (`https://`),
 * DoT (`tls://` / `dot://`), and DNS-over-TCP (`tcp://`) with 10ms primary grace
 * window, 0ms failover, and immediate losing-path cancellation.
 */

import type { ExtractedIp } from '@superdoh/dns';
import { DNS_MEDIA_TYPE, cancelDohBody, readDohResponse } from '@superdoh/dns/doh';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';
import type { ConnectFn, ProbeSocket } from '@superdoh/ech-probe';
import { BLOCKED_CIDRS, UPSTREAMS } from './config.js';
import { evaluateUpstreamResponse } from './edns.js';
import type {
  CompiledCidrs,
  EvaluatedUpstreamResponse,
  UpstreamTarget,
  UpstreamsConfig,
} from './types.js';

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

const DNS_FETCH_HEADERS: Readonly<Record<string, string>> = {
  'Content-Type': DNS_MEDIA_TYPE,
  Accept: DNS_MEDIA_TYPE,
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
    cancelDohBody(res);
    return null;
  }

  return readDohResponse(res, { maxBytes: 65535, signal });
}

interface SocketSession {
  writeOnce(data: Uint8Array): Promise<void>;
  readFrames(
    framer: ReturnType<typeof createTcpFramer>,
    onFrames: (frames: Uint8Array[]) => boolean,
  ): Promise<void>;
  dispose(): void;
}

async function openSocketSession(
  target: Extract<ParsedUpstreamTarget, { kind: 'socket' }>,
  signal: AbortSignal,
  connectFn: ConnectFn | undefined,
): Promise<SocketSession | null> {
  if (signal.aborted) return null;

  const connect = connectFn ?? (await getDefaultSocketConnect());
  if (signal.aborted) return null;

  const socket: ProbeSocket = connect(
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
  void abortPromise.catch(() => {});

  const dispose = (): void => {
    if (onAbort !== undefined) {
      signal.removeEventListener('abort', onAbort);
    }
    closeSocket();
  };

  try {
    await Promise.race([socket.opened, abortPromise]);
  } catch (err) {
    dispose();
    throw err;
  }

  return {
    async writeOnce(data: Uint8Array): Promise<void> {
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
        const writeOp = writer.write(data);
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
    },

    async readFrames(
      framer: ReturnType<typeof createTcpFramer>,
      onFrames: (frames: Uint8Array[]) => boolean,
    ): Promise<void> {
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
            return;
          }
          const frames = framer.push(next.value);
          if (frames.length > 0 && onFrames(frames)) {
            return;
          }
        }
      } finally {
        if (readSettled) {
          releaseReader();
        } else if (pendingRead !== undefined) {
          void pendingRead.then(releaseReader, releaseReader);
        }
      }
    },

    dispose,
  };
}

async function querySocketEndpoint(
  target: Extract<ParsedUpstreamTarget, { kind: 'socket' }>,
  queryWire: Uint8Array,
  signal: AbortSignal,
  connectFn: ConnectFn | undefined,
): Promise<Uint8Array | null> {
  const framedQuery = frameTcpMessage(queryWire);
  const session = await openSocketSession(target, signal, connectFn);
  if (session === null) return null;

  try {
    await session.writeOnce(framedQuery);
    const framer = createTcpFramer({ maxMessageBytes: 65535, maxBufferBytes: 131074 });
    let firstFrame: Uint8Array | null = null;
    await session.readFrames(framer, (frames) => {
      if (frames.length > 0) {
        firstFrame = frames[0]!;
        return true;
      }
      return false;
    });
    return firstFrame;
  } finally {
    session.dispose();
  }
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

const MAX_SOCKET_BATCH_IDS = 65535;

/**
 * Pipeline a batch of DNS queries over a single RFC 7766 TCP/DoT socket connection:
 * assigns distinct 16-bit IDs (`0..N-1`) on copies without mutating caller wires,
 * concatenates all TCP-framed queries into a single `writer.write()` call, and
 * demultiplexes out-of-order / fragmented responses back to their matching slots.
 */
export async function querySocketBatch(
  target: Extract<ParsedUpstreamTarget, { kind: 'socket' }>,
  queryWires: readonly Uint8Array[],
  options?: SingleUpstreamOptions,
): Promise<PrimaryFallbackResult[]> {
  if (queryWires.length === 0) return [];
  if (queryWires.length > MAX_SOCKET_BATCH_IDS) {
    const chunkedResults: PrimaryFallbackResult[] = [];
    for (let start = 0; start < queryWires.length; start += MAX_SOCKET_BATCH_IDS) {
      const part = await querySocketBatch(
        target,
        queryWires.slice(start, start + MAX_SOCKET_BATCH_IDS),
        options,
      );
      chunkedResults.push(...part);
    }
    return chunkedResults;
  }

  const timeoutMs = options?.timeoutMs ?? UPSTREAMS.hardTimeoutMs;
  const blockedCidrs = options?.blockedCidrs ?? BLOCKED_CIDRS;
  const connectFn = options?.connectFn;
  const accept = options?.accept;

  const count = queryWires.length;
  const startedAt = Date.now();
  const results = new Array<PrimaryFallbackResult | null>(count).fill(null);
  const settledSlots = new Array<boolean>(count).fill(false);
  const filteredFlags = new Array<boolean>(count).fill(false);
  let remaining = count;

  const ctrl = new AbortController();
  const timer = setTimeout(() => {
    try {
      ctrl.abort();
    } catch {
      // Ignore abort errors.
    }
  }, Math.max(0, timeoutMs));

  let session: SocketSession | null = null;
  try {
    const assignedQueries = new Array<Uint8Array>(count);
    const framedParts = new Array<Uint8Array>(count);
    let totalBytes = 0;

    for (let i = 0; i < count; i++) {
      const orig = queryWires[i]!;
      if (orig.byteLength < 12) {
        throw new RangeError('DNS TCP message length must be in 12..65535 bytes.');
      }
      const copy = new Uint8Array(orig);
      copy[0] = (i >>> 8) & 0xff;
      copy[1] = i & 0xff;
      assignedQueries[i] = copy;
      const framed = frameTcpMessage(copy);
      framedParts[i] = framed;
      totalBytes += framed.byteLength;
    }

    const combinedFrames = new Uint8Array(totalBytes);
    let offset = 0;
    for (let i = 0; i < count; i++) {
      const part = framedParts[i]!;
      combinedFrames.set(part, offset);
      offset += part.byteLength;
    }

    session = await openSocketSession(target, ctrl.signal, connectFn);
    if (session !== null && !ctrl.signal.aborted) {
      await session.writeOnce(combinedFrames);

      const framer = createTcpFramer({ maxMessageBytes: 65535, maxBufferBytes: 262144 });
      await session.readFrames(framer, (frames) => {
        for (let f = 0; f < frames.length; f++) {
          const frame = frames[f]!;
          if (frame.byteLength < 2) continue;
          const id = (frame[0]! << 8) | frame[1]!;
          if (id < 0 || id >= count || settledSlots[id]) continue;

          const queryCopy = assignedQueries[id]!;
          const evalRes = evaluateUpstreamResponse(frame, queryCopy, blockedCidrs);
          if (!evalRes.passed) {
            if (evalRes.reason === 'blocked_ip') {
              filteredFlags[id] = true;
            }
            if (evalRes.reason !== 'invalid_response') {
              settledSlots[id] = true;
              remaining--;
            }
            continue;
          }

          if (evalRes.classification === 'positive' && accept && !accept(evalRes, frame)) {
            filteredFlags[id] = true;
            settledSlots[id] = true;
            remaining--;
            continue;
          }

          if (evalRes.classification === 'invalid') {
            settledSlots[id] = true;
            remaining--;
            continue;
          }

          results[id] = {
            ok: true,
            wire: frame,
            upstream: 'primary',
            time: Date.now() - startedAt,
            classification: evalRes.classification,
            rcode: evalRes.rcode,
            answerCount: evalRes.answerCount,
            ips: evalRes.ips,
          };
          settledSlots[id] = true;
          remaining--;
          if (remaining === 0) {
            return true;
          }
        }
        return remaining === 0;
      });
    }
  } catch {
    // Preserve any responses decoded before socket failure, EOF, or timeout.
  } finally {
    clearTimeout(timer);
    session?.dispose();
  }

  const elapsed = Date.now() - startedAt;
  return results.map(
    (res, i) =>
      res ?? {
        ok: false,
        upstream: 'none',
        time: elapsed,
        filtered: filteredFlags[i]!,
      },
  );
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

  const maxConcurrent = Math.max(1, options?.maxConcurrent ?? 6);
  const out: PrimaryFallbackResult[] = new Array(queryWires.length);
  for (let start = 0; start < queryWires.length; start += maxConcurrent) {
    const batch = queryWires.slice(start, start + maxConcurrent);
    const batchResults = await Promise.all(
      batch.map((wire) => querySingleUpstream(wire, endpoint, options)),
    );
    for (let i = 0; i < batchResults.length; i++) {
      out[start + i] = batchResults[i]!;
    }
  }
  return out;
}
