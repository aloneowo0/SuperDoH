/**
 * Primary/fallback upstream DNS scheduler supporting DoH (`https://`),
 * DoT (`tls://` / `dot://`), and DNS-over-TCP (`tcp://`) with 10ms primary grace
 * window, 0ms failover, and immediate losing-path cancellation.
 */

import type { ExtractedIp } from '@superdoh/dns';
import { DNS_MEDIA_TYPE, cancelDohBody, readDohResponse } from '@superdoh/dns/doh';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';
import type { ConnectFn } from '@superdoh/ech-probe';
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
