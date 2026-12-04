import { workerdConnect } from '../runtime/workerd.js';
import { probeWithConnect, probeWithConnectVerified } from '../verified.js';
import type {
  AuthenticatedEchProbeResult,
  ProbeOptions,
  UnauthenticatedEchProbeResult,
  VerifiedProbeOptions,
} from '../types.js';

export * from '../verified.js';

/**
 * Run a TLS 1.3 ECH retry-config probe in Cloudflare Workers with full X.509 certificate chain
 * and hostname verification against the built-in Mozilla root store (or custom `caCertificates`).
 */
export function probeEchVerified(
  options: VerifiedProbeOptions,
): Promise<AuthenticatedEchProbeResult> {
  return probeWithConnectVerified(workerdConnect, options);
}

/**
 * Polymorphic TLS 1.3 ECH probe in Cloudflare Workers supporting both unverified (`verifyCertificate?: false`)
 * and X.509-verified (`verifyCertificate: true`) modes.
 */
export function probeEch(
  options: ProbeOptions & { verifyCertificate?: false | undefined },
): Promise<UnauthenticatedEchProbeResult>;
export function probeEch(
  options: ProbeOptions & { verifyCertificate: true },
): Promise<AuthenticatedEchProbeResult>;
export function probeEch(
  options: ProbeOptions,
): Promise<AuthenticatedEchProbeResult | UnauthenticatedEchProbeResult>;
export function probeEch(
  options: ProbeOptions,
): Promise<AuthenticatedEchProbeResult | UnauthenticatedEchProbeResult> {
  return probeWithConnect(workerdConnect, options);
}
