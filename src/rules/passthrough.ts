/**
 * Cloudflare non-Web tunnel & WARP infrastructure passthrough exemptions.
 *
 * Only `cloudflared` (port 7844) and WARP client infrastructure suffixes are exempted;
 * `cfargotunnel.com` is intentionally excluded because `*.cfargotunnel.com` serves normal
 * Web traffic as a CNAME target and benefits from edge optimization + ECH.
 */

import { normalizeDomainName } from '@superdoh/dns';

export const CF_PASSTHROUGH_DOMAINS: readonly string[] = [
  'argotunnel.com',
  'cftunnel.com',
  'cloudflareclient.com',
];

const compiledPassthroughCache = new WeakMap<readonly string[], ReadonlySet<string>>();

function compilePassthroughSet(domains: readonly string[]): ReadonlySet<string> {
  const cached = compiledPassthroughCache.get(domains);
  if (cached !== undefined) {
    return cached;
  }

  const compiled = new Set<string>();
  for (let i = 0; i < domains.length; i++) {
    const clean = normalizeDomainName(domains[i]!).replace(/^\.+/, '');
    if (clean.length > 0 && clean !== '.') {
      compiled.add(clean);
    }
  }
  compiledPassthroughCache.set(domains, compiled);
  return compiled;
}

/**
 * O(1) label-walk exact/suffix match for passthrough infrastructure domains
 * (case-insensitive, trailing-dot tolerant).
 */
export function isPassthroughDomain(
  qname: string,
  domains: readonly string[] | undefined,
): boolean {
  if (!domains || domains.length === 0) {
    return false;
  }
  const normalized = normalizeDomainName(qname).replace(/^\.+/, '');
  if (normalized.length === 0 || normalized === '.') {
    return false;
  }

  const suffixSet = compilePassthroughSet(domains);
  if (suffixSet.size === 0) {
    return false;
  }

  let suffix = normalized;
  for (;;) {
    if (suffixSet.has(suffix)) {
      return true;
    }
    const dotIdx = suffix.indexOf('.');
    if (dotIdx === -1) {
      break;
    }
    suffix = suffix.slice(dotIdx + 1);
  }
  return false;
}
