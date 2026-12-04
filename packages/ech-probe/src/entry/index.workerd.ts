import { workerdConnect } from '../runtime/workerd.js';
import { probeWithConnect } from '../probe.js';
import type { UnauthenticatedEchProbeResult, UnverifiedProbeOptions } from '../types.js';

export * from '../index.js';

/**
 * Run a fast zero-PKI TLS 1.3 ECH retry-config probe in Cloudflare Workers (`cloudflare:sockets`).
 * Verifies TLS 1.3 `CertificateVerify` and `Finished` without loading a CA store (`authenticated: false`).
 * For full X.509 certificate chain validation, import `probeEchVerified` from `@superdoh/ech-probe/verified`.
 */
export function probeEch(options: UnverifiedProbeOptions): Promise<UnauthenticatedEchProbeResult> {
  return probeWithConnect(workerdConnect, options);
}
