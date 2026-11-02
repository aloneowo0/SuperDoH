import type { SocketConnectionOptions, SocketPort, SocketTarget } from '../../platform-ports.js';

export interface CommonProbeOptions {
  hostname: string;
  port?: number;
  serverName: string;
  alpn?: string[];
  timeoutMs?: number;
  maxBytes?: number;
  signal?: AbortSignal;
  verifyCertificate?: boolean;
  caCertificates?: readonly (string | Uint8Array | ArrayBuffer | ArrayBufferView | readonly number[])[];
}
export interface EchProbeResult {
  bytes: Uint8Array;
  authenticated: boolean;
  handshakeComplete: boolean;
  target: string;
  port: number;
  serverName: string;
  elapsedMs: number;
  bytesReceived: number;
}
export type ConnectPort = (target: SocketTarget, options?: SocketConnectionOptions) => SocketPort;
export function probeWithConnect(connect: ConnectPort, options: CommonProbeOptions): Promise<EchProbeResult>;
