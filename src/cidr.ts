/**
 * High-performance lazy CIDR matcher for IPv4 and IPv6 ranges.
 * Defers interval compilation until the first lookup so cold starts incur 0 ms cost.
 */

const MAX_IPV6 = (1n << 128n) - 1n;

export interface Ipv6Range {
  readonly start: bigint;
  readonly end: bigint;
}

export interface CompiledCidrs {
  /** Sorted, merged disjoint `[start, end]` uint32 pairs (`v4[2*i] = start`, `v4[2*i + 1] = end`). */
  readonly v4: Uint32Array;
  /** Sorted, merged disjoint `[start, end]` 128-bit bigint intervals. */
  readonly v6: readonly Ipv6Range[];
}

export interface CidrMatcher {
  has(ip: string): boolean;
  hasBytes(bytes: readonly number[] | Uint8Array): boolean;
  readonly compiled: CompiledCidrs;
}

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

/** Parse a dotted-quad IPv4 string into an unsigned 32-bit integer, or `null` if malformed. */
export function parseIpv4ToUint32(ip: string): number | null {
  let start = 0;
  let end = ip.length;
  while (start < end && ip.charCodeAt(start) <= 32) start++;
  while (end > start && ip.charCodeAt(end - 1) <= 32) end--;
  if (start >= end) return null;

  let acc = 0;
  let octet = 0;
  let digits = 0;
  let dots = 0;

  for (let i = start; i < end; i++) {
    const c = ip.charCodeAt(i);
    if (c === 46) {
      if (digits === 0 || dots === 3) return null;
      acc = ((acc << 8) | octet) >>> 0;
      octet = 0;
      digits = 0;
      dots++;
      continue;
    }
    if (c < 48 || c > 57) return null;
    if (digits === 1 && octet === 0) return null;
    octet = octet * 10 + (c - 48);
    digits++;
    if (digits > 3 || octet > 255) return null;
  }

  if (dots !== 3 || digits === 0) return null;
  return ((acc << 8) | octet) >>> 0;
}

function hexValue(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 97 && code <= 102) return code - 87;
  if (code >= 65 && code <= 70) return code - 55;
  return -1;
}

function parseHextetList(part: string, allowEmbeddedIpv4: boolean): number[] | null {
  if (part.length === 0) return [];
  const pieces = part.split(':');
  const out: number[] = [];

  for (let i = 0; i < pieces.length; i++) {
    const piece = pieces[i]!;
    if (piece.length === 0) return null;

    if (allowEmbeddedIpv4 && i === pieces.length - 1 && piece.indexOf('.') !== -1) {
      const v4 = parseIpv4ToUint32(piece);
      if (v4 === null) return null;
      out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      continue;
    }

    if (piece.length > 4) return null;
    let val = 0;
    for (let j = 0; j < piece.length; j++) {
      const hv = hexValue(piece.charCodeAt(j));
      if (hv < 0) return null;
      val = (val << 4) | hv;
    }
    out.push(val);
  }

  return out;
}

/** Parse an RFC 4291 IPv6 address string into a 128-bit unsigned bigint, or `null` if malformed. */
export function parseIpv6ToBigInt(ip: string): bigint | null {
  const trimmed = ip.trim();
  if (trimmed.length < 2) return null;

  const doubleColon = trimmed.indexOf('::');
  let groups: number[];

  if (doubleColon !== -1) {
    if (trimmed.indexOf('::', doubleColon + 2) !== -1) return null;
    const leftStr = trimmed.slice(0, doubleColon);
    const rightStr = trimmed.slice(doubleColon + 2);
    const left = parseHextetList(leftStr, false);
    if (left === null) return null;
    const right = parseHextetList(rightStr, true);
    if (right === null) return null;
    const fill = 8 - left.length - right.length;
    if (fill < 1) return null;
    groups = new Array<number>(8);
    let idx = 0;
    for (let i = 0; i < left.length; i++) groups[idx++] = left[i]!;
    for (let i = 0; i < fill; i++) groups[idx++] = 0;
    for (let i = 0; i < right.length; i++) groups[idx++] = right[i]!;
  } else {
    const parsed = parseHextetList(trimmed, true);
    if (parsed === null || parsed.length !== 8) return null;
    groups = parsed;
  }

  let result = 0n;
  for (let i = 0; i < 8; i++) {
    result = (result << 16n) | BigInt(groups[i]!);
  }
  return result;
}

function parsePrefixLength(raw: string, maxBits: number): number | null {
  if (raw.length === 0 || raw.length > 3) return null;
  let val = 0;
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 48 || c > 57) return null;
    if (i === 1 && val === 0) return null;
    val = val * 10 + (c - 48);
  }
  return val <= maxBits ? val : null;
}

/** Compile a list of IPv4/IPv6 CIDR strings into sorted, merged disjoint interval structures. */
export function compileCidrs(cidrList: readonly string[]): CompiledCidrs {
  const rawV4: Array<{ start: number; end: number }> = [];
  const rawV6: Array<{ start: bigint; end: bigint }> = [];

  for (let i = 0; i < cidrList.length; i++) {
    const entry = cidrList[i];
    if (typeof entry !== 'string') continue;
    const cidr = entry.trim();
    if (cidr.length === 0) continue;

    const slashIdx = cidr.indexOf('/');
    if (slashIdx <= 0 || cidr.indexOf('/', slashIdx + 1) !== -1) continue;

    const ipPart = cidr.slice(0, slashIdx);
    const prefixPart = cidr.slice(slashIdx + 1);

    if (ipPart.indexOf(':') !== -1) {
      const bits = parsePrefixLength(prefixPart, 128);
      if (bits === null) continue;
      const ipBn = parseIpv6ToBigInt(ipPart);
      if (ipBn === null) continue;

      let start: bigint;
      let end: bigint;
      if (bits === 0) {
        start = 0n;
        end = MAX_IPV6;
      } else if (bits === 128) {
        start = ipBn;
        end = ipBn;
      } else {
        const hostMask = (1n << BigInt(128 - bits)) - 1n;
        const netMask = MAX_IPV6 ^ hostMask;
        start = ipBn & netMask;
        end = start | hostMask;
      }
      rawV6.push({ start, end });
    } else {
      const bits = parsePrefixLength(prefixPart, 32);
      if (bits === null) continue;
      const ipNum = parseIpv4ToUint32(ipPart);
      if (ipNum === null) continue;

      let start: number;
      let end: number;
      if (bits === 0) {
        start = 0;
        end = 0xffffffff;
      } else if (bits === 32) {
        start = ipNum;
        end = ipNum;
      } else {
        const mask = (0xffffffff << (32 - bits)) >>> 0;
        const hostMask = ~mask >>> 0;
        start = (ipNum & mask) >>> 0;
        end = (start | hostMask) >>> 0;
      }
      rawV4.push({ start, end });
    }
  }

  let v4: Uint32Array;
  if (rawV4.length === 0) {
    v4 = new Uint32Array(0);
  } else {
    rawV4.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
    const mergedV4: Array<{ start: number; end: number }> = [];
    let curStart = rawV4[0]!.start;
    let curEnd = rawV4[0]!.end;
    for (let i = 1; i < rawV4.length; i++) {
      const next = rawV4[i]!;
      if (next.start <= curEnd + 1) {
        if (next.end > curEnd) curEnd = next.end;
      } else {
        mergedV4.push({ start: curStart, end: curEnd });
        curStart = next.start;
        curEnd = next.end;
      }
    }
    mergedV4.push({ start: curStart, end: curEnd });

    v4 = new Uint32Array(mergedV4.length * 2);
    for (let i = 0; i < mergedV4.length; i++) {
      const item = mergedV4[i]!;
      v4[i * 2] = item.start;
      v4[i * 2 + 1] = item.end;
    }
  }

  let v6: Ipv6Range[];
  if (rawV6.length === 0) {
    v6 = [];
  } else {
    rawV6.sort((a, b) =>
      a.start < b.start ? -1 : a.start > b.start ? 1 : a.end < b.end ? -1 : a.end > b.end ? 1 : 0,
    );
    v6 = [];
    let curStart = rawV6[0]!.start;
    let curEnd = rawV6[0]!.end;
    for (let i = 1; i < rawV6.length; i++) {
      const next = rawV6[i]!;
      if (next.start <= curEnd + 1n) {
        if (next.end > curEnd) curEnd = next.end;
      } else {
        v6.push({ start: curStart, end: curEnd });
        curStart = next.start;
        curEnd = next.end;
      }
    }
    v6.push({ start: curStart, end: curEnd });
  }

  return { v4, v6 };
}

function searchIpv4(v4: Uint32Array, ipNum: number): boolean {
  let lo = 0;
  let hi = (v4.length >>> 1) - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const base = mid << 1;
    const start = v4[base]!;
    if (ipNum < start) {
      hi = mid - 1;
    } else if (ipNum > v4[base + 1]!) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

function searchIpv6(v6: readonly Ipv6Range[], ipBn: bigint): boolean {
  let lo = 0;
  let hi = v6.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const range = v6[mid]!;
    if (ipBn < range.start) {
      hi = mid - 1;
    } else if (ipBn > range.end) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

/** Test an IPv4 or IPv6 string against precompiled CIDR intervals in `O(log N)`. */
export function matchCompiledIp(ip: string, compiled: CompiledCidrs): boolean {
  if (typeof ip !== 'string' || ip.length === 0) return false;
  if (ip.indexOf(':') !== -1) {
    if (compiled.v6.length === 0) return false;
    const ipBn = parseIpv6ToBigInt(ip);
    return ipBn !== null && searchIpv6(compiled.v6, ipBn);
  }
  if (compiled.v4.length === 0) return false;
  const ipNum = parseIpv4ToUint32(ip);
  return ipNum !== null && searchIpv4(compiled.v4, ipNum);
}

/** Test raw 4-byte IPv4 or 16-byte IPv6 address bytes against precompiled CIDR intervals in `O(log N)`. */
export function matchCompiledBytes(
  bytes: readonly number[] | Uint8Array,
  compiled: CompiledCidrs,
): boolean {
  const len = bytes.length;
  if (len === 4) {
    return compiled.v4.length > 0 && searchIpv4(compiled.v4, ipv4BytesToUint32(bytes));
  }
  if (len === 16) {
    return compiled.v6.length > 0 && searchIpv6(compiled.v6, ipv6BytesToBigInt(bytes));
  }
  return false;
}

/** Lazy CIDR matcher that compiles on first non-empty lookup and caches the disjoint intervals. */
export class LazyCidrMatcher implements CidrMatcher {
  private readonly raw: readonly string[];
  private compiledCache: CompiledCidrs | null = null;

  constructor(cidrs: readonly string[]) {
    this.raw = cidrs;
  }

  get compiled(): CompiledCidrs {
    let cached = this.compiledCache;
    if (cached === null) {
      cached = compileCidrs(this.raw);
      this.compiledCache = cached;
    }
    return cached;
  }

  has(ip: string): boolean {
    if (this.raw.length === 0) return false;
    return matchCompiledIp(ip, this.compiled);
  }

  hasBytes(bytes: readonly number[] | Uint8Array): boolean {
    if (this.raw.length === 0) return false;
    const len = bytes.length;
    if (len !== 4 && len !== 16) return false;
    return matchCompiledBytes(bytes, this.compiled);
  }
}

/** Create a lazy CIDR matcher from a CIDR array. */
export function createCidrMatcher(cidrs: readonly string[]): CidrMatcher {
  return new LazyCidrMatcher(cidrs);
}
