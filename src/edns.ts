import {
  EDNS_OPTIONS,
  FLAGS,
  TYPES,
  createMessage,
  encodeMessage,
  extractIps,
  getEdns,
  getEdnsOption,
  matchResponse,
  setEcs,
  setEde,
  setEdns,
  setRcode,
  type DnsRecord,
  type ExtractedIp,
  type ParsedMessage,
  type Validation,
} from '@superdoh/dns';
import { BLOCKED_RANGES, ECS_PREFIX4, ECS_PREFIX6 } from './generated/config.js';
import type { BlockedRange, EvaluatedUpstreamResponse } from './types.js';

const UDP_PAYLOAD_SIZE = 4096;
const EDNS_DO_BIT = 0x8000;

interface PublicIp {
  readonly family: 4 | 6;
  readonly normalized: string;
}

function formatIpv6Bytes(bytes: Uint8Array): string {
  const groups = new Array<string>(8);
  for (let i = 0; i < 8; i++) {
    const hi = bytes[i * 2]!;
    const lo = bytes[i * 2 + 1]!;
    groups[i] = ((hi << 8) | lo).toString(16);
  }
  return groups.join(':');
}

function parsePublicIpv4(ip: string): PublicIp | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;

  const octets = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const part = parts[i]!;
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    octets[i] = n;
  }

  const a = octets[0]!;
  const b = octets[1]!;
  const c = octets[2]!;
  const d = octets[3]!;

  // Reject non-public IPv4 blocks:
  // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
  // 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16,
  // 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4 (and >=240 reserved).
  if (a === 0 || a === 10 || a === 127 || a >= 224) return null;
  if (a === 100 && b >= 64 && b <= 127) return null;
  if (a === 169 && b === 254) return null;
  if (a === 172 && b >= 16 && b <= 31) return null;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return null;
  if (a === 192 && b === 88 && c === 99) return null;
  if (a === 192 && b === 168) return null;
  if (a === 198 && (b === 18 || b === 19)) return null;
  if (a === 198 && b === 51 && c === 100) return null;
  if (a === 203 && b === 0 && c === 113) return null;

  return {
    family: 4,
    normalized: `${a}.${b}.${c}.${d}`,
  };
}

function parsePublicIpv6(ip: string): PublicIp | null {
  if (ip.includes('%') || ip.includes('.')) return null;

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  let groups: string[];
  if (halves.length === 1) {
    if (ip.startsWith(':') || ip.endsWith(':')) return null;
    groups = ip.split(':');
    if (groups.length !== 8) return null;
  } else {
    const leftRaw = halves[0]!;
    const rightRaw = halves[1]!;
    if (
      leftRaw.startsWith(':') ||
      leftRaw.endsWith(':') ||
      rightRaw.startsWith(':') ||
      rightRaw.endsWith(':')
    ) {
      return null;
    }
    const left = leftRaw.length === 0 ? [] : leftRaw.split(':');
    const right = rightRaw.length === 0 ? [] : rightRaw.split(':');
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  }

  const addr = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const group = groups[i]!;
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    const val = Number.parseInt(group, 16);
    if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
    addr[i * 2] = (val >>> 8) & 0xff;
    addr[i * 2 + 1] = val & 0xff;
  }

  // Reject :: (unspecified) and ::1 (loopback)
  let first15Zero = true;
  for (let i = 0; i < 15; i++) {
    if (addr[i] !== 0) {
      first15Zero = false;
      break;
    }
  }
  if (first15Zero && (addr[15] === 0 || addr[15] === 1)) return null;

  // Reject ::ffff:0:0/96 (IPv4-mapped)
  let first10Zero = true;
  for (let i = 0; i < 10; i++) {
    if (addr[i] !== 0) {
      first10Zero = false;
      break;
    }
  }
  if (first10Zero && addr[10] === 0xff && addr[11] === 0xff) return null;

  const b0 = addr[0]!;
  const b1 = addr[1]!;

  // fc00::/7 (unique local)
  if ((b0 & 0xfe) === 0xfc) return null;
  // fe80::/10 (link-local)
  if (b0 === 0xfe && (b1 & 0xc0) === 0x80) return null;
  // ff00::/8 (multicast)
  if (b0 === 0xff) return null;
  // 2001:db8::/32 (documentation)
  if (b0 === 0x20 && b1 === 0x01 && addr[2] === 0x0d && addr[3] === 0xb8) return null;

  return {
    family: 6,
    normalized: formatIpv6Bytes(addr),
  };
}

function parsePublicIp(clientIP: string | null | undefined): PublicIp | null {
  if (typeof clientIP !== 'string') return null;
  const trimmed = clientIP.trim();
  if (trimmed.length === 0) return null;
  return trimmed.includes(':') ? parsePublicIpv6(trimmed) : parsePublicIpv4(trimmed);
}

function matchesPrefix(
  bytes: readonly number[],
  target: readonly number[] | undefined,
  mask: number,
): boolean {
  let bits = mask;
  for (let i = 0; i < bytes.length && bits > 0; i++) {
    const take = bits < 8 ? bits : 8;
    const byteMask = (0xff << (8 - take)) & 0xff;
    const expected = target?.[i] ?? 0;
    if (((bytes[i] ?? 0) & byteMask) !== (expected & byteMask)) {
      return false;
    }
    bits -= take;
  }
  return bits <= 0;
}

function isBlockedIp(
  bytes: readonly number[],
  blockedRanges: readonly BlockedRange[],
): boolean {
  const family: 4 | 6 | null = bytes.length === 4 ? 4 : bytes.length === 16 ? 6 : null;
  if (family === null) return false;
  for (let i = 0; i < blockedRanges.length; i++) {
    const range = blockedRanges[i]!;
    if (range.family === family && matchesPrefix(bytes, range.addr, range.mask)) {
      return true;
    }
  }
  return false;
}

function isFirstQuestionClassIn(wire: Uint8Array): boolean {
  let off = 12;
  const len = wire.byteLength;
  while (off < len) {
    const labelLen = wire[off]!;
    if (labelLen === 0) {
      return off + 4 < len && wire[off + 3] === 0 && wire[off + 4] === 1;
    }
    if ((labelLen & 0xc0) === 0xc0) {
      return off + 5 < len && wire[off + 4] === 0 && wire[off + 5] === 1;
    }
    if ((labelLen & 0xc0) !== 0) {
      return false;
    }
    off += 1 + labelLen;
  }
  return false;
}

export function prepareQuery(
  clientQuery: ParsedMessage,
  clientWire: Uint8Array,
  clientIP: string | null | undefined,
  ecsPrefix4: number = ECS_PREFIX4,
  ecsPrefix6: number = ECS_PREFIX6,
): Uint8Array {
  try {
    const publicIp = parsePublicIp(clientIP);
    const existingEdns = getEdns(clientQuery);
    const needEcs =
      publicIp !== null && getEdnsOption(clientQuery, EDNS_OPTIONS.ECS) === null;
    const targetFlags = (existingEdns?.flags ?? 0) | EDNS_DO_BIT;

    if (
      !needEcs &&
      existingEdns !== null &&
      existingEdns.udp_payload_size === UDP_PAYLOAD_SIZE &&
      (existingEdns.flags & EDNS_DO_BIT) !== 0
    ) {
      return clientWire;
    }

    const msg = createMessage({
      id: clientQuery.id,
      flags: clientQuery.flags,
      questions: clientQuery.questions,
      answers: clientQuery.answers,
      authority: clientQuery.authority,
      additional: clientQuery.additional.map((rr) =>
        'Opt' in rr.rdata
          ? { ...rr, rdata: { Opt: { options: [...rr.rdata.Opt.options] } } }
          : { ...rr },
      ),
    });

    setEdns(msg, {
      udp_payload_size: UDP_PAYLOAD_SIZE,
      flags: targetFlags,
    });

    if (needEcs) {
      setEcs(msg, {
        address: publicIp.normalized,
        source_prefix: publicIp.family === 4 ? ecsPrefix4 : ecsPrefix6,
        scope_prefix: 0,
      });
    }

    return encodeMessage(msg);
  } catch {
    return clientWire;
  }
}

export function evaluateUpstreamResponse(
  responseWire: Uint8Array,
  queryWire: Uint8Array,
  blockedRanges: readonly BlockedRange[] = BLOCKED_RANGES,
): EvaluatedUpstreamResponse {
  let validation: Validation;
  try {
    validation = matchResponse(responseWire, queryWire);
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

  if (
    !validation.is_response ||
    validation.question_count !== 1 ||
    responseWire.byteLength < 12 ||
    (responseWire[2]! & 0x78) !== 0 ||
    !isFirstQuestionClassIn(queryWire)
  ) {
    return {
      passed: false,
      classification: 'invalid',
      reason: 'invalid_response',
      rcode: -1,
      answerCount: 0,
      ips: [],
    };
  }

  const rcode = validation.rcode;
  const answerCount = validation.answer_count;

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

  let ips: ExtractedIp[] = [];
  if (answerCount > 0) {
    try {
      ips = extractIps(responseWire);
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
      if (isBlockedIp(ips[i]!.bytes, blockedRanges)) {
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
  clientQuery: ParsedMessage | null,
  clientWire: Uint8Array | null,
  edeCode: number = 0,
  edeText: string = '',
  clientHadOpt: boolean = false,
): Uint8Array {
  if (clientQuery !== null) {
    try {
      const msg = createMessage({
        id: clientQuery.id,
        flags: FLAGS.QR | FLAGS.RA | (clientQuery.flags & (FLAGS.RD | FLAGS.CD)),
        questions: clientQuery.questions.map((q) => ({ ...q })),
      });
      setRcode(msg, 2);
      if (edeCode > 0 && clientHadOpt) {
        setEdns(msg, { udp_payload_size: UDP_PAYLOAD_SIZE });
        setEde(msg, edeText ? { code: edeCode, text: edeText } : { code: edeCode });
      }
      return encodeMessage(msg);
    } catch {
      // Fall back to minimal 12-byte SERVFAIL header below.
    }
  }

  const fallback = new Uint8Array(12);
  if (clientWire !== null && clientWire.byteLength >= 2) {
    fallback[0] = clientWire[0]!;
    fallback[1] = clientWire[1]!;
  }
  const rdHigh = clientWire !== null && clientWire.byteLength >= 3 ? clientWire[2]! & 0x01 : 0;
  const cdLow = clientWire !== null && clientWire.byteLength >= 4 ? clientWire[3]! & 0x10 : 0;
  fallback[2] = 0x80 | rdHigh;
  fallback[3] = 0x82 | cdLow;
  return fallback;
}

export function buildIpResponseWire(
  clientQuery: ParsedMessage,
  rtype: number,
  ipBytesList: readonly Uint8Array[],
  ttl: number,
  rcode: number = 0,
): Uint8Array {
  const ownerName = clientQuery.questions[0]?.name ?? '.';
  const answers: DnsRecord[] = [];

  for (let i = 0; i < ipBytesList.length; i++) {
    const b = ipBytesList[i]!;
    if (rtype === TYPES.A) {
      if (b.byteLength !== 4) continue;
      answers.push({
        name: ownerName,
        rtype: TYPES.A,
        class: 1,
        ttl,
        rdata: { A: { addr: `${b[0]!}.${b[1]!}.${b[2]!}.${b[3]!}` } },
      });
    } else if (rtype === TYPES.AAAA) {
      if (b.byteLength !== 16) continue;
      answers.push({
        name: ownerName,
        rtype: TYPES.AAAA,
        class: 1,
        ttl,
        rdata: { Aaaa: { addr: formatIpv6Bytes(b) } },
      });
    } else {
      answers.push({
        name: ownerName,
        rtype,
        class: 1,
        ttl,
        rdata: { Raw: b },
      });
    }
  }

  const msg = createMessage({
    id: clientQuery.id,
    flags: FLAGS.QR | FLAGS.RA | (clientQuery.flags & (FLAGS.RD | FLAGS.CD)),
    questions: clientQuery.questions.map((q) => ({ ...q })),
    answers,
  });

  if (rcode !== 0) {
    setRcode(msg, rcode);
  }

  return encodeMessage(msg);
}
