/**
 * Pure DNS wire rewriting helpers (`A` / `AAAA` / `HTTPS(65)` single-pass editing,
 * passthrough ID alignment, and H3 IPv6 hint synthesis).
 */

import { TYPES, edit, reply, type DnsEditor } from '@superdoh/dns';
import { inspectHttps } from '@superdoh/dns/ech';
import type { AddressSet, CachedEchConfig, DnsFlowResult, ParsedBinaryDohRequest } from '../types.js';
import { buildIpResponseWire, buildServfailWire, formatIpv4, formatIpv6 } from './edns.js';

export interface HttpsEchOverride {
  readonly config: CachedEchConfig;
  readonly forceAlpn: boolean;
}

export interface ApplyAddressSetOptions {
  readonly preserveEmptyV6?: boolean | undefined;
  readonly h3Ipv6OnlyHint?: boolean | undefined;
  readonly echOverride?: HttpsEchOverride | null | undefined;
}

const EMPTY_IP_BYTES = new Uint8Array(0);

/** Build a standardized `SERVFAIL` response with RFC 8914 EDE for unreachable or filtered upstreams. */
export function buildUpstreamFailureResult(
  clientReq: ParsedBinaryDohRequest,
  filtered: boolean,
): DnsFlowResult {
  const edeCode = filtered ? 17 : 22;
  const edeText = filtered ? 'Filtered' : 'No reachable upstream';
  return {
    wire: buildServfailWire(
      clientReq.wire,
      edeCode,
      edeText,
      clientReq.clientHadOpt,
    ),
    rcode: 2,
    answerCount: 0,
    stage: 'error',
    group: 'none',
    upstream: 'none',
  };
}

function concatIpBytes(list: readonly Uint8Array[], stride: 4 | 16): Uint8Array {
  if (list.length === 0) return EMPTY_IP_BYTES;
  const out = new Uint8Array(list.length * stride);
  for (let i = 0; i < list.length; i++) {
    out.set(list[i]!, i * stride);
  }
  return out;
}

export function alignPassthroughWire(
  responseWire: Uint8Array,
  clientReq: ParsedBinaryDohRequest,
  rcode: number,
): Uint8Array {
  let editor: DnsEditor | undefined;
  try {
    editor = edit(responseWire);
    editor.id(clientReq.id);
    const aligned = editor.toResponseWire(clientReq.wire);
    if (aligned !== null) {
      return aligned;
    }
  } catch {
    // Fall back to empty rcode wire below if alignment fails.
  } finally {
    editor?.dispose();
  }
  return buildIpResponseWire(clientReq.wire, clientReq.qtype, [], 300, rcode);
}

export function safeHttpsAnswerCount(wire: Uint8Array): number {
  try {
    return inspectHttps(wire).answerCount;
  } catch {
    return 0;
  }
}

export function hasServiceModeHttpsRecord(wire: Uint8Array | null): boolean {
  if (wire === null) return false;
  try {
    return inspectHttps(wire).serviceModeCount > 0;
  } catch {
    return false;
  }
}

/**
 * Synthesize a clean flattened ServiceMode `HTTPS(65)` record (`1 . alpn="h3,h2" ipv6hint=...`)
 * without ECH or `ipv4hint`. Returns a clean empty `NOERROR` `HTTPS` wire when `v6Bytes` is empty.
 */
export function buildH3Ipv6HttpsWire(
  clientWire: Uint8Array,
  qname: string,
  v6Bytes: readonly Uint8Array[],
  ttl: number = 300,
): Uint8Array {
  const emptyWire = reply.nodata(clientWire, { ttl });
  if (v6Bytes.length === 0) {
    return emptyWire;
  }
  let editor: DnsEditor | undefined;
  try {
    editor = edit(emptyWire);
    editor.https(qname, {
      priority: 1,
      target: '.',
      ttl,
      alpn: ['h3', 'h2'],
      ipv6Hint: v6Bytes.map(formatIpv6),
    });
    return editor.toResponseWire(clientWire) ?? emptyWire;
  } catch {
    return emptyWire;
  } finally {
    editor?.dispose();
  }
}

/**
 * Synchronously apply an `AddressSet` (and optional `HTTPS(65)` ECH config) across `A`, `AAAA`,
 * and `HTTPS(65)` responses in a single zero-JSON `WasmPacket` pass:
 * - `A`: flat `A` response with `addressSet.v4`.
 * - `AAAA`: flat `AAAA` response with `addressSet.v6` (empty `NOERROR` when `v6` is empty).
 * - `HTTPS(65)`: flattens CNAME/AliasMode to `qname`, injects optional ECH/ALPN, updates `ipv4hint`/`ipv6hint`
 *   (automatically pruning `mandatory` keys 2/4/6 in WASM), or strips CNAME/AliasMode to clean empty `NOERROR`.
 *   When `h3Ipv6OnlyHint` is true, synthesizes `1 . alpn="h3,h2" ipv6hint=<v6>` (or empty `NOERROR` if `v6` is empty).
 */
export function applyAddressSetToResponse(
  responseWire: Uint8Array | null,
  clientReq: ParsedBinaryDohRequest,
  addressSet: AddressSet,
  options?: ApplyAddressSetOptions,
): Uint8Array {
  const preserveEmptyV6 = options?.preserveEmptyV6 ?? false;
  const h3Ipv6OnlyHint = options?.h3Ipv6OnlyHint ?? false;
  const echOverride = options?.echOverride ?? null;

  if (clientReq.qtype === TYPES.A) {
    return buildIpResponseWire(clientReq.wire, TYPES.A, addressSet.v4, addressSet.ttl, 0);
  }

  if (clientReq.qtype === TYPES.AAAA) {
    return buildIpResponseWire(clientReq.wire, TYPES.AAAA, addressSet.v6, addressSet.ttl, 0);
  }

  if (clientReq.qtype !== TYPES.HTTPS) {
    return responseWire ?? reply.nodata(clientReq.wire, { ttl: addressSet.ttl });
  }

  if (h3Ipv6OnlyHint) {
    return buildH3Ipv6HttpsWire(clientReq.wire, clientReq.qname, addressSet.v6, addressSet.ttl);
  }

  const synthesizeWithEch = (): Uint8Array => {
    const emptyWire = reply.nodata(clientReq.wire, { ttl: addressSet.ttl });
    if (echOverride === null) {
      return emptyWire;
    }
    const alpn = echOverride.config.alpn.length > 0 ? echOverride.config.alpn : ['h2'];
    const v4Strings = addressSet.v4.length > 0 ? addressSet.v4.map(formatIpv4) : undefined;
    const v6Strings = addressSet.v6.length > 0 ? addressSet.v6.map(formatIpv6) : undefined;
    let synthEditor: DnsEditor | undefined;
    try {
      synthEditor = edit(emptyWire);
      synthEditor.https(clientReq.qname, {
        priority: 1,
        target: '.',
        ttl: addressSet.ttl,
        alpn,
        ech: echOverride.config.base64,
        ...(v4Strings !== undefined ? { ipv4Hint: v4Strings } : {}),
        ...(v6Strings !== undefined ? { ipv6Hint: v6Strings } : {}),
      });
      return synthEditor.toResponseWire(clientReq.wire) ?? emptyWire;
    } catch {
      return emptyWire;
    } finally {
      synthEditor?.dispose();
    }
  };

  if (responseWire === null) {
    return synthesizeWithEch();
  }

  let editor: DnsEditor | undefined;
  try {
    const summary = inspectHttps(responseWire);
    if (summary.rcode !== 0) {
      return responseWire;
    }

    if (summary.serviceModeCount === 0) {
      if (echOverride !== null) {
        return synthesizeWithEch();
      }
      editor = edit(responseWire);
      editor.alignToQuery(clientReq.wire).flattenHttps(clientReq.qname);
      return (
        editor.toResponseWire(clientReq.wire) ??
        reply.nodata(clientReq.wire, { ttl: addressSet.ttl })
      );
    }

    editor = edit(responseWire);
    editor.alignToQuery(clientReq.wire).flattenHttps(clientReq.qname);

    if (echOverride !== null) {
      const fallbackAlpn = echOverride.config.alpn.length > 0 ? echOverride.config.alpn : ['h2'];
      const effectiveAlpn =
        echOverride.forceAlpn || summary.alpn.length === 0 ? fallbackAlpn : summary.alpn;
      editor.ech(echOverride.config.base64, {
        alpn: effectiveAlpn,
        overrideAlpn: true,
      });
    }

    const v4Packed = concatIpBytes(addressSet.v4, 4);
    const v6Packed = concatIpBytes(addressSet.v6, 16);
    editor.httpsHints({
      ipv4: v4Packed.byteLength > 0 ? v4Packed : null,
      ipv6: v6Packed.byteLength > 0 ? v6Packed : preserveEmptyV6 ? undefined : null,
    });

    return editor.toResponseWire(clientReq.wire) ?? responseWire;
  } catch {
    return responseWire;
  } finally {
    editor?.dispose();
  }
}
