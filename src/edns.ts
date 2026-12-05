import {
  buildErrorResponse,
  buildIpResponse,
  encodeMessage,
  extractIps,
  matchResponse,
  prepareQueryWire,
  type ExtractedIp,
  type ParsedMessage,
  type Validation,
} from '@superdoh/dns';
import { matchCompiledBytes } from './cidr.js';
import { BLOCKED_CIDRS, ECS_PREFIX4, ECS_PREFIX6 } from './config.js';
import type { CompiledCidrs, EvaluatedUpstreamResponse } from './types.js';

const UDP_PAYLOAD_SIZE = 4096;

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
 */
export function prepareQuery(
  _clientQuery: ParsedMessage | null,
  clientWire: Uint8Array,
  clientIP: string | null | undefined,
  ecsPrefix4: number = ECS_PREFIX4,
  ecsPrefix6: number = ECS_PREFIX6,
): Uint8Array {
  try {
    return prepareQueryWire(clientWire, {
      clientIp: clientIP,
      ipv4Prefix: ecsPrefix4,
      ipv6Prefix: ecsPrefix6,
      udpPayloadSize: UDP_PAYLOAD_SIZE,
      dnssecOk: true,
    });
  } catch {
    return clientWire;
  }
}

export function evaluateUpstreamResponse(
  responseWire: Uint8Array,
  queryWire: Uint8Array,
  blockedCidrs: CompiledCidrs = BLOCKED_CIDRS,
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
    clientWire ?? (clientQuery !== null ? encodeMessage(clientQuery) : new Uint8Array(0));
  return buildErrorResponse(sourceWire, {
    rcode: 2,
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
  const rawQuery = queryOrWire instanceof Uint8Array ? queryOrWire : encodeMessage(queryOrWire);
  return buildIpResponse(rawQuery, ipBytesList, { rtype, ttl, rcode });
}
