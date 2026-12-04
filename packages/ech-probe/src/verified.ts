import { createChainValidator } from './certificate.js';
import { probeWithConnectInternal } from './probe.js';
import type {
  AuthenticatedEchProbeResult,
  ConnectFn,
  ProbeOptions,
  UnauthenticatedEchProbeResult,
  VerifiedProbeOptions,
} from './types.js';

export { EchProbeError } from './bytes.js';
export { parseEchConfigList } from './config.js';
export { prepareTrustAnchors as parseTrustAnchors } from './certificate.js';
export type {
  AuthenticatedEchProbeResult,
  ByteInput,
  ChainValidator,
  CommonProbeOptions,
  ConnectFn,
  EchCipherSuite,
  EchConfigList,
  EchExtension,
  EchProbeErrorCode,
  EchProbeResult,
  KnownEchConfig,
  ParsedEchConfig,
  ParsedEchConfigList,
  ProbeOptions,
  ProbeSocket,
  SocketConnectionOptions,
  SocketTarget,
  UnauthenticatedEchProbeResult,
  UnknownEchConfig,
  UnverifiedProbeOptions,
  VerifiedProbeOptions,
} from './types.js';

/**
 * Run a TLS 1.3 ECH retry-config probe with full X.509 certificate chain & hostname verification
 * using a custom `ConnectFn` transport. Defaults `verifyCertificate` to `true`.
 */
export async function probeWithConnectVerified(
  connect: ConnectFn,
  options: VerifiedProbeOptions,
): Promise<AuthenticatedEchProbeResult> {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Expected an options object');
  }
  const verifyFlag = (options as { verifyCertificate?: unknown }).verifyCertificate;
  if (verifyFlag !== undefined && verifyFlag !== true) {
    throw new TypeError(
      'probeWithConnectVerified requires verifyCertificate to be true (omit it or pass true)',
    );
  }
  const result = await probeWithConnectInternal(
    connect,
    { ...options, verifyCertificate: true },
    { prepareChainValidator: createChainValidator },
  );
  return result as AuthenticatedEchProbeResult;
}

/**
 * Polymorphic TLS 1.3 ECH probe over a custom `ConnectFn` transport supporting both
 * unverified (`verifyCertificate?: false`) and verified (`verifyCertificate: true`) modes.
 */
export function probeWithConnect(
  connect: ConnectFn,
  options: ProbeOptions & { verifyCertificate?: false | undefined },
): Promise<UnauthenticatedEchProbeResult>;
export function probeWithConnect(
  connect: ConnectFn,
  options: ProbeOptions & { verifyCertificate: true },
): Promise<AuthenticatedEchProbeResult>;
export function probeWithConnect(
  connect: ConnectFn,
  options: ProbeOptions,
): Promise<AuthenticatedEchProbeResult | UnauthenticatedEchProbeResult>;
export function probeWithConnect(
  connect: ConnectFn,
  options: ProbeOptions,
): Promise<AuthenticatedEchProbeResult | UnauthenticatedEchProbeResult> {
  return probeWithConnectInternal(connect, options, {
    prepareChainValidator: createChainValidator,
  });
}
