export type ByteInput = ArrayBuffer | ArrayBufferView | readonly number[];

export type EchProbeErrorCode =
  | 'MALFORMED'
  | 'LIMIT'
  | 'UNSUPPORTED'
  | 'TLS_ALERT'
  | 'NO_RETRY_CONFIG'
  | 'DECRYPT'
  | 'CRYPTO'
  | 'TRUNCATED'
  | 'TIMEOUT'
  | 'ABORTED'
  | 'IO'
  | 'CERTIFICATE'
  | 'HOSTNAME'
  | 'CERTIFICATE_VERIFY'
  | 'FINISHED';

export interface EchCipherSuite {
  kdfId: number;
  aeadId: number;
}

export interface EchExtension {
  type: number;
  data: Uint8Array;
}

export interface UnknownEchConfig {
  version: number;
  known: false;
  contents: Uint8Array;
}

export interface KnownEchConfig {
  version: number;
  known: true;
  contents: Uint8Array;
  configId: number;
  kemId: number;
  publicKey: Uint8Array;
  cipherSuites: EchCipherSuite[];
  maximumNameLength: number;
  publicName: string;
  extensions: EchExtension[];
}

export type ParsedEchConfig = KnownEchConfig | UnknownEchConfig;

export interface ParsedEchConfigList {
  bytes: Uint8Array;
  base64: string;
  configs: ParsedEchConfig[];
}

/** Alias for `ParsedEchConfigList`. */
export type EchConfigList = ParsedEchConfigList;

export interface SocketTarget {
  hostname: string;
  port: number;
}

export interface SocketConnectionOptions {
  secureTransport?: 'off' | 'on' | 'starttls' | undefined;
  allowHalfOpen?: boolean | undefined;
}

/** Minimal WHATWG-streams TCP socket abstraction implemented by `cloudflare:sockets` and `node:net`. */
export interface ProbeSocket {
  readonly opened: Promise<unknown>;
  readonly closed: Promise<unknown>;
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  close(): Promise<void>;
}

export type ConnectFn = (
  target: SocketTarget,
  options?: SocketConnectionOptions,
) => ProbeSocket;

export interface NormalizedTarget {
  hostname: string;
  port: number;
  serverName: string;
  alpn: string[];
}

/** Pluggable X.509 certificate chain & hostname validator injected by `@superdoh/ech-probe/verified`. */
export type ChainValidator = (certificates: Uint8Array[], serverName: string) => Promise<void>;

export interface ProbeInternalHooks {
  /** Prepares trust anchors inside the deadline/abort race and returns the chain validator callback. */
  prepareChainValidator?:
    | ((
        caCertificates: readonly (string | ByteInput)[] | undefined,
      ) => ChainValidator | Promise<ChainValidator>)
    | undefined;
}

export interface CommonProbeOptions {
  hostname: string;
  /** Default 443; integer in 1..65535. */
  port?: number | undefined;
  /** Defaults to DNS hostname; required when connecting to an IP. */
  serverName?: string | undefined;
  /** Unique ASCII 0x01..0x7f protocol names, each 1..255 bytes. Default []. */
  alpn?: readonly string[] | undefined;
  /** Total deadline including certificate checks and handshake writes. Default 8000. */
  timeoutMs?: number | undefined;
  /** Total received TLS bytes. Default 65536. */
  maxBytes?: number | undefined;
  signal?: AbortSignal | undefined;
}

export interface UnverifiedProbeOptions extends CommonProbeOptions {
  verifyCertificate?: false | undefined;
  caCertificates?: never;
}

export interface VerifiedProbeOptions extends CommonProbeOptions {
  verifyCertificate?: true | undefined;
  caCertificates?: readonly (string | ByteInput)[] | undefined;
}

export type ProbeOptions = CommonProbeOptions &
  (
    | {
        verifyCertificate: true;
        caCertificates?: readonly (string | ByteInput)[] | undefined;
      }
    | { verifyCertificate?: false | undefined; caCertificates?: never }
    | { verifyCertificate: boolean; caCertificates?: never }
  );

export interface EchProbeResult extends ParsedEchConfigList {
  target: string;
  port: number;
  serverName: string;
  /** Server handshake verified and client Finished written locally. Not ECH acceptance. */
  handshakeComplete: true;
  /** Coarse elapsed time, not CPU time or caller HTTP round-trip. */
  elapsedMs: number;
  bytesReceived: number;
}

export interface AuthenticatedEchProbeResult extends EchProbeResult {
  authenticated: true;
}

export interface UnauthenticatedEchProbeResult extends EchProbeResult {
  /** Trust chain and hostname validation disabled (the default). CV and Finished still verified. */
  authenticated: false;
}
