/**
 * EDNS(0) / ECS query builders, upstream DNS response validation, and error/IP wire builders.
 */

import {
  encode,
  inspect,
  query,
  reply,
  type DnsPacketView,
  type ExtractedIp,
  type ParsedMessage,
} from '@superdoh/dns';
import { matchCompiledBytes } from './cidr.js';
import { BLOCKED_CIDRS, ECS_PREFIX4, ECS_PREFIX6 } from './config.js';
import type { CompiledCidrs, EvaluatedUpstreamResponse } from './types.js';

const UDP_PAYLOAD_SIZE = 4096;

function randomQueryId(): number {
  const buf = new Uint16Array(1);
  crypto.getRandomValues(buf);
  return buf[0]!;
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

/**
 * Zero-JSON `wire -> wire` EDNS(0) + public-unicast ECS query preparation backed by Rust WASM.
 * Preserves the client's original `DO` bit (`dnssecOk: false` computes `existing_opt_ttl | 0`),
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
      dnssecOk: false,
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

  if (
    !pkt.isResponse ||
    pkt.questionCount !== 1 ||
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

  if ((responseWire[2]! & 0x02) !== 0) {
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

  let ips: ExtractedIp[] = [];
  if (answerCount > 0) {
    try {
      ips = [...pkt.ips];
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
  clientQuery: ParsedMessage | null,
  clientWire: Uint8Array | null,
  edeCode: number = 0,
  edeText: string = '',
  clientHadOpt: boolean = false,
): Uint8Array {
  const sourceWire =
    clientWire ?? (clientQuery !== null ? encode(clientQuery) : new Uint8Array(0));
  return reply.servfail(sourceWire, {
    ...(edeCode > 0 && clientHadOpt
      ? { edeCode, ...(edeText ? { edeText } : {}) }
      : {}),
    udpPayloadSize: UDP_PAYLOAD_SIZE,
    requireClientOptForEde: false,
  });
}

export function buildIpResponseWire(
  queryOrWire: ParsedMessage | Uint8Array,
  rtype: number,
  ipBytesList: readonly Uint8Array[],
  ttl: number,
  rcode: number = 0,
): Uint8Array {
  return reply.ips(queryOrWire, ipBytesList, { rtype, ttl, rcode });
}
