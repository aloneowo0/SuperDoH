import { createConnection } from 'node:net';
import type { ConnectFn, ProbeSocket, SocketConnectionOptions, SocketTarget } from '../types.js';

function stripIpv6Brackets(hostname: string): string {
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

/**
 * Node.js / Bun / Deno TCP socket connector adapting `node:net` into the `ProbeSocket` WHATWG streams interface.
 * Enforces real TCP read/write backpressure, forwards errors cleanly, and destroys sockets promptly on `close()`.
 */
export const nodeConnect: ConnectFn = (
  target: SocketTarget,
  options?: SocketConnectionOptions,
): ProbeSocket => {
  if (options?.secureTransport !== undefined && options.secureTransport !== 'off') {
    throw new TypeError('Node TCP socket adapter only supports secureTransport: "off"');
  }

  const host = stripIpv6Brackets(target.hostname);
  const raw = createConnection({
    host,
    port: target.port,
    allowHalfOpen: options?.allowHalfOpen ?? false,
  });
  raw.setNoDelay(true);
  raw.pause();

  let openedSettled = false;
  let closedSettled = false;
  let closedByCaller = false;
  let readableClosed = false;
  let lastError: Error | undefined;
  let readableController: ReadableStreamDefaultController<Uint8Array> | undefined;
  let pendingWriteReject: ((err: Error) => void) | undefined;

  let resolveOpened!: () => void;
  let rejectOpened!: (err: Error) => void;
  const opened = new Promise<void>((resolve, reject) => {
    resolveOpened = resolve;
    rejectOpened = reject;
  });

  let resolveClosed!: () => void;
  let rejectClosed!: (err: Error) => void;
  const closed = new Promise<void>((resolve, reject) => {
    resolveClosed = resolve;
    rejectClosed = reject;
  });

  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      readableController = controller;
    },
    pull() {
      if (!readableClosed && !raw.destroyed) {
        raw.resume();
      }
    },
    cancel() {
      readableClosed = true;
      closedByCaller = true;
      if (!raw.destroyed) {
        raw.destroy();
      }
    },
  });

  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      if (!(chunk instanceof Uint8Array)) {
        return Promise.reject(new TypeError('WritableStream chunk must be a Uint8Array'));
      }
      if (lastError !== undefined) {
        return Promise.reject(lastError);
      }
      if (raw.destroyed || raw.writableEnded) {
        return Promise.reject(new Error('Socket is closed'));
      }
      return new Promise<void>((resolve, reject) => {
        let settled = false;
        let writeDone = false;
        let drained = false;

        const onDrain = () => {
          drained = true;
          if (writeDone) succeed();
        };

        const cleanup = () => {
          raw.off('drain', onDrain as (...args: never[]) => void);
          if (pendingWriteReject === failWrite) {
            pendingWriteReject = undefined;
          }
        };

        const succeed = () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve();
        };

        const failWrite = (err: Error) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        };

        pendingWriteReject = failWrite;

        let ok: boolean;
        try {
          ok = raw.write(chunk, (err) => {
            if (err) {
              failWrite(err);
              return;
            }
            writeDone = true;
            if (drained) succeed();
          });
        } catch (cause) {
          failWrite(cause instanceof Error ? cause : new Error(String(cause)));
          return;
        }

        if (settled) return;
        if (ok) {
          drained = true;
          if (writeDone) succeed();
        } else {
          raw.once('drain', onDrain);
        }
      });
    },
    close() {
      if (raw.destroyed || raw.writableEnded) return Promise.resolve();
      return new Promise<void>((resolve, reject) => {
        const cleanup = () => {
          raw.off('finish', onFinish as (...args: never[]) => void);
          raw.off('close', onClose as (...args: never[]) => void);
          raw.off('error', onError as (...args: never[]) => void);
        };
        const onFinish = () => {
          cleanup();
          resolve();
        };
        const onClose = () => {
          cleanup();
          if (lastError !== undefined && !closedByCaller) reject(lastError);
          else resolve();
        };
        const onError = (err: Error) => {
          cleanup();
          reject(err);
        };
        raw.once('finish', onFinish);
        raw.once('close', onClose);
        raw.once('error', onError);
        raw.end();
      });
    },
    abort() {
      closedByCaller = true;
      if (!raw.destroyed) {
        raw.destroy();
      }
    },
  });

  raw.once('connect', () => {
    if (!openedSettled) {
      openedSettled = true;
      resolveOpened();
    }
  });

  raw.on('data', (chunk: Uint8Array) => {
    if (readableClosed || !readableController) return;
    const view = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    try {
      readableController.enqueue(view);
      if ((readableController.desiredSize ?? 0) <= 0) {
        raw.pause();
      }
    } catch {
      readableClosed = true;
      if (!raw.destroyed) raw.destroy();
    }
  });

  raw.on('end', () => {
    if (!readableClosed && readableController) {
      readableClosed = true;
      try {
        readableController.close();
      } catch {
        // Ignore if stream was already cancelled or errored.
      }
    }
  });

  raw.on('error', (err: Error) => {
    lastError = err;
    if (!openedSettled) {
      openedSettled = true;
      rejectOpened(err);
    }
    if (!readableClosed && readableController) {
      readableClosed = true;
      try {
        readableController.error(err);
      } catch {
        // Ignore if stream was already closed or cancelled.
      }
    }
    if (pendingWriteReject) {
      const reject = pendingWriteReject;
      pendingWriteReject = undefined;
      reject(err);
    }
  });

  raw.once('close', (hadError: boolean) => {
    const closeErr = lastError ?? new Error('Socket closed');
    if (!openedSettled) {
      openedSettled = true;
      rejectOpened(closedByCaller ? new Error('Socket closed before opening') : closeErr);
    }
    if (!readableClosed && readableController) {
      readableClosed = true;
      try {
        if (hadError && lastError !== undefined && !closedByCaller) {
          readableController.error(lastError);
        } else {
          readableController.close();
        }
      } catch {
        // Ignore if stream was already closed or cancelled.
      }
    }
    if (pendingWriteReject) {
      const reject = pendingWriteReject;
      pendingWriteReject = undefined;
      reject(closeErr);
    }
    if (!closedSettled) {
      closedSettled = true;
      if (lastError !== undefined && !closedByCaller) {
        rejectClosed(lastError);
      } else {
        resolveClosed();
      }
    }
  });

  return {
    opened,
    closed,
    readable,
    writable,
    close(): Promise<void> {
      closedByCaller = true;
      if (!raw.destroyed) {
        raw.destroy();
      }
      return closed.catch(() => {});
    },
  };
};
