import { ip } from '@superdoh/dns';
import { compileCidrIntervals } from '../../scripts/sync-data.mjs';

/**
 * Compile CIDR strings into the runtime `CompiledCidrs` shape using the offline
 * `scripts/sync-data.mjs` interval compiler.
 */
export function compileTestCidrs(cidrList) {
  const { v4Pairs, v6Pairs } = compileCidrIntervals(cidrList);
  return {
    v4: new Uint32Array(v4Pairs),
    v6: v6Pairs,
  };
}

/**
 * Match an IPv4/IPv6 string against a `CompiledCidrs` object using `@superdoh/dns`
 * `ip.parseBytes` and the runtime `matchCompiledBytes` matcher.
 */
export function matchTestIp(ipStr, compiled, matchCompiledBytes) {
  if (typeof ipStr !== 'string' || ipStr.length === 0) return false;
  const bytes = ip.parseBytes(ipStr);
  return bytes !== null && matchCompiledBytes(bytes, compiled);
}
