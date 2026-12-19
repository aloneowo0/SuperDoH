/**
 * RFC 7766 DNS-over-TCP (`tcp://`) and DoT (`tls://` / `dot://`) socket transport
 * with single-connection pipelined batch demultiplexing.
 */

import type { ExtractedIp } from '@superdoh/dns';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';
import type { ConnectFn, ProbeSocket } from '@superdoh/ech-probe';
import { BLOCKED_CIDRS, evaluateUpstreamResponse } from '../dns/edns.js';
import type { CompiledCidrs, EvaluatedUpstreamResponse } from '../types.js';

export const DEFAULT_HARD_TIMEOUT_MS = 2500;

export interface SocketUpstreamTarget {
  readonly kind: 'socket';
  readonly hostname: string;
  readonly port: number;
  readonly secureTransport: 'on' | 'off';
}

export interface SocketBatchOptions {
  readonly timeoutMs?: number | undefined;
  readonly blockedCidrs?: CompiledCidrs | undefined;
  readonly connectFn?: ConnectFn | undefined;
  readonly accept?: ((evalRes: EvaluatedUpstreamResponse, wire: Uint8Array) => boolean) | undefined;
}

export type SocketQueryResult =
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

interface SocketSession {
  writeOnce(data: Uint8Array): Promise<void>;
  readFrames(
    framer: ReturnType<typeof createTcpFramer>,
    onFrames: (frames: Uint8Array[]) => boolean,
  ): Promise<void>;
  dispose(): void;
}

async function openSocketSession(
  target: SocketUpstreamTarget,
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

/**
 * Send a single DNS query wire over a TCP or DoT socket and return the first framed response.
 */
export async function querySocketEndpoint(
  target: SocketUpstreamTarget,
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

const MAX_SOCKET_BATCH_IDS = 65535;

/**
 * Pipeline a batch of DNS queries over a single RFC 7766 TCP/DoT socket connection:
 * assigns distinct 16-bit IDs (`0..N-1`) on copies without mutating caller wires,
 * concatenates all TCP-framed queries into a single `writer.write()` call, and
 * demultiplexes out-of-order / fragmented responses back to their matching slots.
 */
export async function querySocketBatch(
  target: SocketUpstreamTarget,
  queryWires: readonly Uint8Array[],
  options?: SocketBatchOptions,
): Promise<SocketQueryResult[]> {
  if (queryWires.length === 0) return [];
  if (queryWires.length > MAX_SOCKET_BATCH_IDS) {
    const chunkedResults: SocketQueryResult[] = [];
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

  const timeoutMs = options?.timeoutMs ?? DEFAULT_HARD_TIMEOUT_MS;
  const blockedCidrs = options?.blockedCidrs ?? BLOCKED_CIDRS;
  const connectFn = options?.connectFn;
  const accept = options?.accept;

  const count = queryWires.length;
  const startedAt = Date.now();
  const results = new Array<SocketQueryResult | null>(count).fill(null);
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
