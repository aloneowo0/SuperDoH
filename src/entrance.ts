/**
 * Fail-closed secret RFC 8484 binary DoH entrance, static 404 camouflage,
 * and egress wire hygiene.
 */

import { inspect, normalizeDomainName, type DnsPacketView } from '@superdoh/dns';
import {
  DNS_MEDIA_TYPE,
  createDohResponse,
  decodeDnsBase64Url,
  readDohResponse,
  sanitizeDohResponseWire,
} from '@superdoh/dns/doh';
import type { DnsFlowResult, Env, ParsedBinaryDohRequest } from './types.js';

const MIN_DNS_WIRE_BYTES = 12;
const MAX_DNS_WIRE_BYTES = 65535;
const RESPONSE_PAD_BLOCK_BYTES = 468;
const MAX_CACHE_TTL_SECONDS = 86_400;
const ENTRANCE_PATH_RE = /^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/;

export const DEFAULT_ENTRANCE = '/dns-query';

function acceptsDnsMessage(accept: string | null): boolean {
  if (accept === null) return true;
  let specificity = -1;
  let quality = 0;
  for (const part of accept.split(',')) {
    const segments = part.trim().toLowerCase().split(';');
    const rawType = segments[0];
    if (rawType === undefined) continue;
    const mediaType = rawType.trim();
    const rank =
      mediaType === DNS_MEDIA_TYPE
        ? 2
        : mediaType === 'application/*'
          ? 1
          : mediaType === '*/*'
            ? 0
            : -1;
    if (rank < 0) continue;

    const qParam = segments.slice(1).find((p) => p.trim().startsWith('q='));
    let weight = 1;
    if (qParam !== undefined) {
      const qValue = qParam.trim().slice(2).trim();
      if (qValue.length === 0) return false;
      weight = Number(qValue);
      if (!Number.isFinite(weight) || weight < 0 || weight > 1) return false;
    }
    if (rank > specificity || (rank === specificity && weight > quality)) {
      specificity = rank;
      quality = weight;
    }
  }
  return quality > 0;
}

/**
 * `ENTRANCE` path normalizer:
 * - Returns `DEFAULT_ENTRANCE` (`'/dns-query'`) when `raw` is `undefined`, empty, or whitespace-only.
 * - Fails closed (returns `null`) when `raw` is `'/'`, contains `.` or `..` segments, double slashes,
 *   query/hash, or invalid characters so a misconfigured secret path never silently exposes `/dns-query`.
 */
export function normalizeEntrance(raw?: string): string | null {
  if (raw === undefined) return DEFAULT_ENTRANCE;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed === '') return DEFAULT_ENTRANCE;
  if (trimmed === '/') return null;
  if (trimmed.includes('//')) return null;

  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  const normalized =
    withLeading.length > 1 && withLeading.endsWith('/')
      ? withLeading.slice(0, -1)
      : withLeading;

  if (!ENTRANCE_PATH_RE.test(normalized)) {
    return null;
  }

  const segments = normalized.slice(1).split('/');
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (seg === '.' || seg === '..') {
      return null;
    }
  }

  return normalized;
}

/**
 * Serve the static `404.html` asset via `env.ASSETS` using `GET` or `HEAD`
 * so `POST`/`PUT`/etc. probes receive the exact same `404.html` (`status: 404`)
 * as any missing static path.
 */
export async function serveStatic404(request: Request, env?: Env): Promise<Response> {
  const method = request.method === 'HEAD' ? 'HEAD' : 'GET';
  if (env?.ASSETS !== undefined) {
    try {
      let targetUrl: URL;
      try {
        targetUrl = new URL('/__404__', request.url);
      } catch {
        targetUrl = new URL('https://static.invalid/__404__');
      }
      const assetReq = new Request(targetUrl, { method });
      const assetRes = await env.ASSETS.fetch(assetReq);
      if (assetRes.status === 404) {
        return assetRes;
      }
      return new Response(method === 'HEAD' ? null : assetRes.body, {
        status: 404,
        headers: assetRes.headers,
      });
    } catch {
      // Fall through to minimal 404 response if ASSETS binding fails.
    }
  }

  return new Response(method === 'HEAD' ? null : 'Not Found', {
    status: 404,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

/**
 * Parse and strictly validate an incoming RFC 8484 binary DoH request.
 * Returns `null` (triggering `serveStatic404`) on invalid HTTP method/query/headers,
 * invalid Base64url, read error/oversize, unparseable wire, `QR=1`, or `QDCOUNT === 0`.
 * Populates `protocolErrorRcode` (`16`/`4`/`1`/`5`) for valid wire queries with DNS-level errors.
 */
export async function parseBinaryDohRequest(
  request: Request,
): Promise<ParsedBinaryDohRequest | null> {
  const method = request.method;
  const isHead = method === 'HEAD';
  if (method !== 'POST' && method !== 'GET' && !isHead) {
    return null;
  }

  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return null;
  }

  if (!acceptsDnsMessage(request.headers.get('Accept'))) {
    return null;
  }

  let wire: Uint8Array;
  if (method === 'POST') {
    if (url.search !== '') {
      return null;
    }

    const rawContentType = request.headers.get('Content-Type');
    if (rawContentType === null) {
      return null;
    }
    const mediaType = rawContentType.split(';', 1)[0]?.trim().toLowerCase();
    if (mediaType !== DNS_MEDIA_TYPE) {
      return null;
    }

    const contentLength = request.headers.get('Content-Length');
    if (contentLength !== null) {
      const trimmed = contentLength.trim();
      if (!/^\d+$/.test(trimmed)) {
        return null;
      }
      const declaredLen = Number(trimmed);
      if (!Number.isSafeInteger(declaredLen) || declaredLen > MAX_DNS_WIRE_BYTES) {
        return null;
      }
    }

    try {
      wire = await readDohResponse(request, {
        maxBytes: MAX_DNS_WIRE_BYTES,
        signal: request.signal,
      });
    } catch {
      return null;
    }
  } else {
    const entries = [...url.searchParams];
    if (entries.length !== 1) {
      return null;
    }
    const first = entries[0]!;
    if (first[0] !== 'dns') {
      return null;
    }
    try {
      wire = decodeDnsBase64Url(first[1], MAX_DNS_WIRE_BYTES);
    } catch {
      return null;
    }
  }

  if (wire.byteLength < MIN_DNS_WIRE_BYTES || wire.byteLength > MAX_DNS_WIRE_BYTES) {
    return null;
  }

  let pkt: DnsPacketView;
  try {
    pkt = inspect(wire);
  } catch {
    return null;
  }

  if (
    pkt.isResponse ||
    pkt.qdcount === 0 ||
    pkt.qname === null ||
    pkt.qtype === null ||
    pkt.qclass === null
  ) {
    return null;
  }

  const qname = normalizeDomainName(pkt.qname);
  const qtype = pkt.qtype;
  const qclass = pkt.qclass;
  const opcode = pkt.opcode;
  const clientHadOpt = pkt.hasEdns;
  const ednsVersion = pkt.ednsVersion;
  const ecsInfo = pkt.clientEcs;
  const hasClientEcs = ecsInfo !== null;
  const clientEcsOptOut = ecsInfo !== null && ecsInfo.sourcePrefix === 0;

  let protocolErrorRcode: number | null = null;
  if (ednsVersion !== null && ednsVersion > 0) {
    protocolErrorRcode = 16;
  } else if (opcode !== 0) {
    protocolErrorRcode = 4;
  } else if (
    pkt.qdcount > 1 ||
    pkt.ancount > 0 ||
    pkt.nscount > 0 ||
    pkt.truncated ||
    pkt.rcode !== 0 ||
    pkt.arcount > (pkt.hasEdns ? 1 : 0) ||
    (ecsInfo !== null && ecsInfo.scopePrefix !== 0)
  ) {
    protocolErrorRcode = 1;
  } else if (qclass !== 1) {
    protocolErrorRcode = 5;
  }

  return {
    wire,
    id: pkt.id,
    qname,
    qtype,
    qclass,
    opcode,
    ednsVersion,
    hasClientEcs,
    clientEcsOptOut,
    isHead,
    clientHadOpt,
    protocolErrorRcode,
  };
}

/**
 * Apply egress DNS wire sanitization, 468B EDNS Option 12 or HTTP `X-Padding`,
 * `Cache-Control: private`, and `HEAD` empty-body semantics without internal/CORS headers.
 */
export function createFinalDohResponse(
  flow: DnsFlowResult,
  clientReq: ParsedBinaryDohRequest,
): Response {
  if (flow.stage === 'redirect' && flow.redirectUrl !== undefined) {
    const rem = flow.redirectUrl.length % RESPONSE_PAD_BLOCK_BYTES;
    const padLen =
      rem === 0 ? RESPONSE_PAD_BLOCK_BYTES : RESPONSE_PAD_BLOCK_BYTES - rem;
    return new Response(null, {
      status: 302,
      headers: {
        Location: flow.redirectUrl,
        'Cache-Control': 'private, no-store',
        'Referrer-Policy': 'no-referrer',
        'X-Padding': 'X'.repeat(padLen),
      },
    });
  }

  let sanitized: {
    readonly wire: Uint8Array;
    readonly rcode: number;
    readonly cacheTtl: number | null;
  };
  let ednsPadded = false;

  try {
    sanitized = sanitizeDohResponseWire(flow.wire, clientReq.wire, {
      padBlockSize: clientReq.clientHadOpt ? RESPONSE_PAD_BLOCK_BYTES : null,
    });
    ednsPadded = clientReq.clientHadOpt;
  } catch {
    sanitized = {
      wire: flow.wire,
      rcode: flow.rcode,
      cacheTtl: null,
    };
    ednsPadded = false;
  }

  const headers: Record<string, string> | undefined = !ednsPadded
    ? (() => {
        const rem = sanitized.wire.byteLength % RESPONSE_PAD_BLOCK_BYTES;
        const padLen =
          rem === 0 ? RESPONSE_PAD_BLOCK_BYTES : RESPONSE_PAD_BLOCK_BYTES - rem;
        return { 'X-Padding': 'X'.repeat(padLen) };
      })()
    : undefined;

  const rawTtl = flow.syntheticTtl ?? sanitized.cacheTtl;
  let cacheControl = 'private, no-store';
  if (rawTtl !== null && rawTtl > 0 && (sanitized.rcode === 0 || sanitized.rcode === 3)) {
    const maxAge = Math.min(Math.floor(rawTtl), MAX_CACHE_TTL_SECONDS);
    if (maxAge > 0) {
      cacheControl = `private, max-age=${maxAge}`;
    }
  }

  return createDohResponse(sanitized.wire, {
    format: 'wire',
    status: 200,
    cacheControl,
    isHead: clientReq.isHead,
    ...(headers !== undefined ? { headers } : {}),
  });
}
