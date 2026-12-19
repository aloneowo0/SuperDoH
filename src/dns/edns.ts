/**
 * EDNS(0) / ECS query builders, upstream DNS response validation, error/IP wire builders,
 * and shared IP/ECS formatting & masking helpers.
 */

import {
  inspect,
  ip,
  query,
  reply,
  type DnsPacketView,
  type ExtractedIp,
} from '@superdoh/dns';
import { matchCompiledBytes } from '../infra/cidr.js';
import type { CompiledCidrs, EvaluatedUpstreamResponse } from '../types.js';

export const ECS_PREFIX4 = 24;
export const ECS_PREFIX6 = 56;

/**
 * Precompiled RFC 6890 non-global bogon response CIDRs (leaving RFC 5737/3849
 * documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 unblocked).
 */
export const BLOCKED_CIDRS: CompiledCidrs = {
  v4: new Uint32Array([
    0x00000000, 0x00ffffff,
    0x0a000000, 0x0affffff,
    0x64400000, 0x647fffff,
    0x7f000000, 0x7fffffff,
    0xa9fe0000, 0xa9feffff,
    0xac100000, 0xac1fffff,
    0xc0a80000, 0xc0a8ffff,
    0xc6120000, 0xc613ffff,
    0xe0000000, 0xffffffff,
  ]),
  v6: [
    [0x0n, 0x1n],
    [0xffff00000000n, 0xffffffffffffn],
    [0xfc000000000000000000000000000000n, 0xfdffffffffffffffffffffffffffffffn],
    [0xfe800000000000000000000000000000n, 0xfebfffffffffffffffffffffffffffffn],
    [0xff000000000000000000000000000000n, 0xffffffffffffffffffffffffffffffffn],
  ],
};

const UDP_PAYLOAD_SIZE = 4096;

function randomQueryId(): number {
  const buf = new Uint16Array(1);
  crypto.getRandomValues(buf);
  return buf[0]!;
}

/** Clamp a numeric duration in seconds to `[min, max]`, falling back to `min` for non-finite values. */
export function clampSeconds(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  const rounded = Math.floor(value);
  if (rounded < min) return min;
  if (rounded > max) return max;
  return rounded;
}

/** Encode arbitrary raw bytes as lowercase hexadecimal. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    out += (b >>> 4).toString(16) + (b & 0xf).toString(16);
  }
  return out;
}

/** Format 4 raw IPv4 bytes as dotted-quad string. */
export function formatIpv4(bytes: Uint8Array): string {
  return `${bytes[0]!}.${bytes[1]!}.${bytes[2]!}.${bytes[3]!}`;
}

/** Format 16 raw IPv6 bytes as colon-separated hex hextets. */
export function formatIpv6(bytes: Uint8Array): string {
  const groups = new Array<string>(8);
  for (let g = 0; g < 8; g++) {
    groups[g] = (((bytes[g * 2]! << 8) | bytes[g * 2 + 1]!) >>> 0).toString(16);
  }
  return groups.join(':');
}

/** Zero out host bits of raw IPv4/IPv6 bytes beyond `prefixBits`. */
export function maskIpBytes(bytes: Uint8Array, prefixBits: number): Uint8Array {
  const out = new Uint8Array(bytes.length);
  const clamped = Math.max(0, Math.min(bytes.length * 8, prefixBits));
  const fullBytes = clamped >>> 3;
  const remBits = clamped & 7;
  for (let i = 0; i < fullBytes; i++) {
    out[i] = bytes[i]!;
  }
  if (remBits > 0 && fullBytes < bytes.length) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    out[fullBytes] = bytes[fullBytes]! & mask;
  }
  return out;
}

/**
 * Compute a stable masked ECS cache key (`'optout'`, `'none'`, or `<masked-hex>/<prefix>`).
 */
export function computeClientEcsKey(
  clientIP: string | null | undefined,
  clientEcsOptOut: boolean,
  ecsPrefix4: number,
  ecsPrefix6: number,
): string {
  if (clientEcsOptOut) return 'optout';
  if (!clientIP || !ip.isPublic(clientIP)) return 'none';
  const raw = ip.parseBytes(clientIP);
  if (!raw) return 'none';
  const prefix = raw.byteLength === 4 ? ecsPrefix4 : ecsPrefix6;
  return `${bytesToHex(maskIpBytes(raw, prefix))}/${prefix}`;
}

/**
 * Zero-JSON `wire -> wire` EDNS(0) + public-unicast ECS query preparation backed by Rust WASM.
 * Preserves the client's original `DO` bit (`dnssecOk: 'preserve'`),
 * respects `/0` privacy opt-out, clamps/injects public ECS at `/24` & `/56`, and omits ECS for non-public IPs.
 */
export function prepareQuery(
  clientWire: Uint8Array,
  clientIP: string | null | undefined,
  ecsPrefix4: number = ECS_PREFIX4,
  ecsPrefix6: number = ECS_PREFIX6,
): Uint8Array {
  try {
    return query.prepare(clientWire, {
      clientIp: clientIP,
      ipv4Prefix: ecsPrefix4,
      ipv6Prefix: ecsPrefix6,
      udpPayloadSize: UDP_PAYLOAD_SIZE,
      dnssecOk: 'preserve',
    });
  } catch {
    return clientWire;
  }
}

/**
 * Build a `DO=0` DNS query with an explicit EDNS Client Subnet option.
 */
export function buildExplicitEcsQuery(
  qname: string,
  rtype: number,
  ecsIp: string,
  prefixLen?: number,
): Uint8Array {
  const resolvedPrefix = prefixLen ?? (ecsIp.includes(':') ? ECS_PREFIX6 : ECS_PREFIX4);
  return query(qname, rtype, {
    id: randomQueryId(),
    edns: { udpPayloadSize: UDP_PAYLOAD_SIZE, dnssecOk: false },
    ecs: {
      address: ecsIp,
      sourcePrefix: resolvedPrefix,
      scopePrefix: 0,
    },
  });
}

/**
 * Build a `DO=0` DNS query with EDNS(0) (`udpPayloadSize: 4096`) and no ECS option.
 */
export function buildNoEcsQuery(qname: string, rtype: number): Uint8Array {
  return query(qname, rtype, {
    id: randomQueryId(),
    edns: { udpPayloadSize: UDP_PAYLOAD_SIZE, dnssecOk: false },
  });
}

export function evaluateUpstreamResponse(
  responseWire: Uint8Array,
  queryWire: Uint8Array,
  blockedCidrs: CompiledCidrs = BLOCKED_CIDRS,
): EvaluatedUpstreamResponse {
  let pkt: DnsPacketView;
  try {
    pkt = inspect(responseWire, queryWire);
  } catch {
    return {
      passed: false,
      classification: 'invalid',
      reason: 'invalid_response',
      rcode: -1,
      answerCount: 0,
      ips: [],
    };
  }

  if (!pkt.isResponse || pkt.qdcount !== 1 || pkt.opcode !== 0 || pkt.qclass !== 1) {
    return {
      passed: false,
      classification: 'invalid',
      reason: 'invalid_response',
      rcode: -1,
      answerCount: 0,
      ips: [],
    };
  }

  if (pkt.truncated) {
    return {
      passed: false,
      classification: 'invalid',
      reason: 'truncated',
      rcode: pkt.rcode,
      answerCount: pkt.answerCount,
      ips: [],
    };
  }

  const rcode = pkt.rcode;
  const answerCount = pkt.answerCount;

  let classification: 'positive' | 'negative';
  if (rcode === 0 && answerCount > 0) {
    classification = 'positive';
  } else if (rcode === 3 || (rcode === 0 && answerCount === 0)) {
    classification = 'negative';
  } else {
    return {
      passed: false,
      classification: 'invalid',
      reason: 'error_rcode',
      rcode,
      answerCount,
      ips: [],
    };
  }

  let ips: readonly ExtractedIp[] = [];
  if (answerCount > 0) {
    try {
      ips = pkt.ips;
    } catch {
      return {
        passed: false,
        classification: 'invalid',
        reason: 'invalid_response',
        rcode: -1,
        answerCount: 0,
        ips: [],
      };
    }

    for (let i = 0; i < ips.length; i++) {
      if (matchCompiledBytes(ips[i]!.bytes, blockedCidrs)) {
        return {
          passed: false,
          classification,
          reason: 'blocked_ip',
          rcode,
          answerCount,
          ips,
        };
      }
    }
  }

  return {
    passed: true,
    classification,
    reason: null,
    rcode,
    answerCount,
    ips,
  };
}

export function buildServfailWire(
  clientWire: Uint8Array,
  edeCode: number = 0,
  edeText: string = '',
  clientHadOpt: boolean = false,
): Uint8Array {
  return reply.servfail(clientWire, {
    ...(edeCode > 0 && clientHadOpt
      ? { edeCode, ...(edeText ? { edeText } : {}) }
      : {}),
    udpPayloadSize: UDP_PAYLOAD_SIZE,
  });
}

export function buildIpResponseWire(
  clientWire: Uint8Array,
  rtype: number,
  ipBytesList: readonly Uint8Array[],
  ttl: number,
  rcode: number = 0,
): Uint8Array {
  return reply.ips(clientWire, ipBytesList, { rtype, ttl, rcode });
}
