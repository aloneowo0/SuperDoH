/**
 * Runtime binary-search matcher for precompiled IPv4/IPv6 CIDR intervals.
 * Interval compilation lives offline in `scripts/sync-data.mjs`.
 */

import type { CompiledCidrs, Ipv6Interval } from '../types.js';

export type { CompiledCidrs, Ipv6Interval } from '../types.js';

/** Convert 4 raw IPv4 network-order bytes into an unsigned 32-bit integer. */
export function ipv4BytesToUint32(bytes: readonly number[] | Uint8Array): number {
  return (
    (((bytes[0]! & 0xff) << 24) |
      ((bytes[1]! & 0xff) << 16) |
      ((bytes[2]! & 0xff) << 8) |
      (bytes[3]! & 0xff)) >>>
    0
  );
}

/** Convert 16 raw IPv6 network-order bytes into a 128-bit unsigned bigint without string formatting. */
export function ipv6BytesToBigInt(bytes: readonly number[] | Uint8Array): bigint {
  const w0 =
    (((bytes[0]! & 0xff) << 24) |
      ((bytes[1]! & 0xff) << 16) |
      ((bytes[2]! & 0xff) << 8) |
      (bytes[3]! & 0xff)) >>>
    0;
  const w1 =
    (((bytes[4]! & 0xff) << 24) |
      ((bytes[5]! & 0xff) << 16) |
      ((bytes[6]! & 0xff) << 8) |
      (bytes[7]! & 0xff)) >>>
    0;
  const w2 =
    (((bytes[8]! & 0xff) << 24) |
      ((bytes[9]! & 0xff) << 16) |
      ((bytes[10]! & 0xff) << 8) |
      (bytes[11]! & 0xff)) >>>
    0;
  const w3 =
    (((bytes[12]! & 0xff) << 24) |
      ((bytes[13]! & 0xff) << 16) |
      ((bytes[14]! & 0xff) << 8) |
      (bytes[15]! & 0xff)) >>>
    0;
  return (BigInt(w0) << 96n) | (BigInt(w1) << 64n) | (BigInt(w2) << 32n) | BigInt(w3);
}

/** Binary search an unsigned 32-bit IPv4 integer over sorted disjoint `[start, end]` pairs. */
export function matchIpv4Uint32(ipNum: number, v4: Uint32Array): boolean {
  if (v4.length < 2) return false;
  const target = ipNum >>> 0;
  let lo = 0;
  let hi = (v4.length >>> 1) - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const base = mid << 1;
    const start = v4[base]!;
    if (target < start) {
      hi = mid - 1;
    } else if (target > v4[base + 1]!) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/** Binary search a 128-bit unsigned IPv6 bigint over sorted disjoint `[start, end]` intervals. */
export function matchIpv6BigInt(ipBn: bigint, v6: readonly Ipv6Interval[]): boolean {
  if (v6.length === 0) return false;
  let lo = 0;
  let hi = v6.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const range = v6[mid]!;
    if (ipBn < range[0]) {
      hi = mid - 1;
    } else if (ipBn > range[1]) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/** Test raw 4-byte IPv4 or 16-byte IPv6 address bytes against precompiled CIDR intervals in `O(log N)`. */
export function matchCompiledBytes(
  bytes: readonly number[] | Uint8Array,
  compiled: CompiledCidrs,
): boolean {
  const len = bytes.length;
  if (len === 4) {
    return compiled.v4.length > 0 && matchIpv4Uint32(ipv4BytesToUint32(bytes), compiled.v4);
  }
  if (len === 16) {
    return compiled.v6.length > 0 && matchIpv6BigInt(ipv6BytesToBigInt(bytes), compiled.v6);
  }
  return false;
}
