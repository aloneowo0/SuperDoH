// Compile-time only ambient declarations (not emitted into dist/).
declare module 'cloudflare:sockets' {
  import type { ProbeSocket, SocketConnectionOptions, SocketTarget } from '../types.js';
  export function connect(
    address: SocketTarget | string,
    options?: SocketConnectionOptions,
  ): ProbeSocket;
}

declare module 'node:net' {
  export interface NetConnectOpts {
    host?: string;
    port: number;
    allowHalfOpen?: boolean;
  }

  export interface NetSocket {
    readonly destroyed: boolean;
    readonly writableEnded: boolean;
    setNoDelay(noDelay?: boolean): this;
    pause(): this;
    resume(): this;
    write(chunk: Uint8Array, cb?: (err?: Error | null) => void): boolean;
    end(cb?: () => void): this;
    destroy(error?: Error): this;
    on(event: 'connect', listener: () => void): this;
    on(event: 'data', listener: (chunk: Uint8Array) => void): this;
    on(event: 'end', listener: () => void): this;
    on(event: 'drain', listener: () => void): this;
    on(event: 'finish', listener: () => void): this;
    on(event: 'error', listener: (err: Error) => void): this;
    on(event: 'close', listener: (hadError: boolean) => void): this;
    once(event: 'connect', listener: () => void): this;
    once(event: 'drain', listener: () => void): this;
    once(event: 'finish', listener: () => void): this;
    once(event: 'error', listener: (err: Error) => void): this;
    once(event: 'close', listener: (hadError: boolean) => void): this;
    off(event: string, listener: (...args: never[]) => void): this;
  }

  export function createConnection(options: NetConnectOpts): NetSocket;
}
