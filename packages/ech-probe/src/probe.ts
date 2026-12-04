import { EchProbeError } from './bytes.js';
import { target } from './target.js';
import { TlsProbe, createClientHello } from './tls.js';
import type {
  AuthenticatedEchProbeResult,
  ChainValidator,
  ConnectFn,
  ProbeInternalHooks,
  ProbeOptions,
  ProbeSocket,
  UnauthenticatedEchProbeResult,
  UnverifiedProbeOptions,
} from './types.js';

const ALLOWED = new Set(
  'hostname,port,serverName,alpn,timeoutMs,maxBytes,signal,verifyCertificate,caCertificates'.split(
    ',',
  ),
);

function intOpt(value: unknown, name: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer in ${min}..${max}`);
  }
  return value;
}

/**
 * Unauthenticated fast TLS 1.3 ECH probe using a caller-provided socket connector.
 * Rejects `verifyCertificate: true` / `caCertificates` with a clear `TypeError` directing to
 * `@superdoh/ech-probe/verified`.
 */
export function probeWithConnect(
  connect: ConnectFn,
  options: UnverifiedProbeOptions,
): Promise<UnauthenticatedEchProbeResult> {
  return probeWithConnectInternal(connect, options) as Promise<UnauthenticatedEchProbeResult>;
}

/**
 * Internal transport-injected TLS 1.3 ECH probe supporting optional pluggable certificate chain
 * validation (`hooks.prepareChainValidator`) injected by `@superdoh/ech-probe/verified`.
 */
export async function probeWithConnectInternal(
  connect: ConnectFn,
  options: ProbeOptions,
  hooks?: ProbeInternalHooks,
): Promise<AuthenticatedEchProbeResult | UnauthenticatedEchProbeResult> {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Expected an options object');
  }
  const raw = options as unknown as Record<string, unknown>;
  for (const key of Object.keys(raw)) {
    if (!ALLOWED.has(key)) throw new TypeError(`Unknown probe option: ${key}`);
  }
  const verify = raw.verifyCertificate === undefined ? false : raw.verifyCertificate;
  if (typeof verify !== 'boolean') throw new TypeError('verifyCertificate must be boolean');
  if (!verify && raw.caCertificates !== undefined) {
    throw new TypeError('caCertificates requires verifyCertificate: true');
  }
  if (
    raw.caCertificates !== undefined &&
    (!Array.isArray(raw.caCertificates) || raw.caCertificates.length === 0)
  ) {
    throw new TypeError('caCertificates must be a nonempty array');
  }
  if (verify && typeof hooks?.prepareChainValidator !== 'function') {
    throw new TypeError("Use '@superdoh/ech-probe/verified' for verifyCertificate");
  }

  const dest = target(options);
  const timeoutMs = intOpt(options.timeoutMs === undefined ? 8000 : options.timeoutMs, 'timeoutMs', 1, 60000);
  const maxBytes = intOpt(options.maxBytes === undefined ? 65536 : options.maxBytes, 'maxBytes', 1024, 1048576);
  const signal = options.signal;
  if (signal !== undefined && !(signal instanceof AbortSignal)) {
    throw new TypeError('signal must be an AbortSignal');
  }
  if (signal?.aborted) throw new EchProbeError('ABORTED', 'ECH probe aborted');

  const started = Date.now();
  let socket: ProbeSocket | undefined;
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let writer: WritableStreamDefaultWriter<Uint8Array> | undefined;
  let parser: TlsProbe | undefined;
  let rejectStop!: (error: EchProbeError) => void;
  const stopped = new Promise<never>((_r, reject) => {
    rejectStop = reject;
  });
  void stopped.catch(() => {});

  const abort = () => rejectStop(new EchProbeError('ABORTED', 'ECH probe aborted'));
  signal?.addEventListener('abort', abort, { once: true });
  const timer = setTimeout(() => rejectStop(new EchProbeError('TIMEOUT', 'ECH probe timed out')), timeoutMs);
  const wait = <T>(op: Promise<T>): Promise<T> => {
    void op.catch(() => {});
    return Promise.race([op, stopped]);
  };

  try {
    let chainValidator: ChainValidator | undefined;
    if (verify && hooks?.prepareChainValidator) {
      const prepare = hooks.prepareChainValidator;
      const ca = options.verifyCertificate ? options.caCertificates : undefined;
      chainValidator = await wait(Promise.resolve().then(() => prepare(ca)));
    }
    const hello = await wait(
      createClientHello(dest.serverName, dest.alpn).catch((cause: unknown) => {
        throw new EchProbeError('CRYPTO', 'ClientHello failed', { cause });
      }),
    );
    socket = connect(
      { hostname: dest.hostname, port: dest.port },
      { secureTransport: 'off', allowHalfOpen: false },
    );
    void socket.closed.catch(() => {});
    await wait(socket.opened);

    writer = socket.writable.getWriter();
    await wait(writer.write(hello.wire));
    reader = socket.readable.getReader();
    const active = new TlsProbe(hello, maxBytes, {
      verifyCertificate: verify,
      serverName: dest.serverName,
      chainValidator,
    });
    parser = active;

    while (true) {
      const part = await wait(reader.read());
      if (part.done || part.value === undefined) return active.finish();
      const state = await wait(active.push(part.value));
      if (state?.ready) {
        const done = await wait(active.finishHandshake());
        for (let i = 0; i < done.records.length; i++) await wait(writer.write(done.records[i]!));
        if (done.result === null) {
          throw new EchProbeError('NO_RETRY_CONFIG', 'No supported ECH retry configs');
        }
        const base = {
          ...done.result,
          handshakeComplete: true as const,
          target: dest.hostname,
          port: dest.port,
          serverName: dest.serverName,
          elapsedMs: Date.now() - started,
          bytesReceived: active.total,
        };
        return done.authenticated ? { ...base, authenticated: true } : { ...base, authenticated: false };
      }
    }
  } catch (cause) {
    if (cause instanceof EchProbeError || cause instanceof TypeError || cause instanceof RangeError) {
      throw cause;
    }
    throw new EchProbeError('IO', 'ECH probe failed', { cause });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', abort);
    if (socket !== undefined) {
      try {
        void socket.close().catch(() => {});
      } catch {}
    }
    try {
      reader?.releaseLock();
    } catch {}
    try {
      writer?.releaseLock();
    } catch {}
    parser?.dispose();
  }
}
