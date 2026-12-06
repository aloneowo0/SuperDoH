/**
 * Fail-closed secret RFC 8484 binary DoH entrance, static 404 camouflage,
 * local reserved/private domain matching, and egress wire hygiene.
 */

import {
  TYPES,
  edns,
  normalizeDomainName,
  parse,
  type DecodedEcs,
  type Edns,
  type ParsedMessage,
} from '@superdoh/dns';
import {
  DNS_MEDIA_TYPE,
  createDohResponse,
  decodeDnsBase64Url,
  readDohResponse,
  sanitizeDohResponseWire,
} from '@superdoh/dns/doh';
import type {
  DnsFlowResult,
  EndpointProfile,
  Env,
  ParsedBinaryDohRequest,
} from './types.js';

const MIN_DNS_WIRE_BYTES = 12;
const MAX_DNS_WIRE_BYTES = 65535;
const RESPONSE_PAD_BLOCK_BYTES = 468;
const MAX_CACHE_TTL_SECONDS = 86_400;
const ENTRANCE_PATH_RE = /^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/;

const SYSTEM_AND_PRIVATE_SUFFIXES: readonly string[] = [
  'use-application-dns.net',
  'resolver.arpa',
  'localhost',
  'local',
  'lan',
  'home.arpa',
  'wpad',
];

const RESERVED_PTR_V4_SUFFIXES: readonly string[] = [
  '10.in-addr.arpa',
  '127.in-addr.arpa',
  '254.169.in-addr.arpa',
  '168.192.in-addr.arpa',
  '16.172.in-addr.arpa',
  '17.172.in-addr.arpa',
  '18.172.in-addr.arpa',
  '19.172.in-addr.arpa',
  '20.172.in-addr.arpa',
  '21.172.in-addr.arpa',
  '22.172.in-addr.arpa',
  '23.172.in-addr.arpa',
  '24.172.in-addr.arpa',
  '25.172.in-addr.arpa',
  '26.172.in-addr.arpa',
  '27.172.in-addr.arpa',
  '28.172.in-addr.arpa',
  '29.172.in-addr.arpa',
  '30.172.in-addr.arpa',
  '31.172.in-addr.arpa',
];

const RESERVED_PTR_V6_SUFFIXES: readonly string[] = [
  '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa',
  '8.e.f.ip6.arpa',
  '9.e.f.ip6.arpa',
  'a.e.f.ip6.arpa',
  'b.e.f.ip6.arpa',
  'c.f.ip6.arpa',
  'd.f.ip6.arpa',
];

function matchesDomainOrSubdomain(normalized: string, suffix: string): boolean {
  return normalized === suffix || normalized.endsWith(`.${suffix}`);
}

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
 * Fail-closed `ENTRANCE` path normalizer:
 * Returns `null` whenever `raw` is `undefined`, empty, whitespace-only, `'/'`,
 * contains `.` or `..` segments, double slashes, query/hash, or invalid characters.
 */
export function normalizeEntrance(raw?: string): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed === '/') return null;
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
 * Match an incoming request `pathname` against `ENTRANCE` and resolve its endpoint profile:
 * - `<base>` or `<base>/main` -> `'main'`
 * - `<base>/ytb` -> `'ytb'`
 * Returns `null` when `ENTRANCE` is missing/invalid or `pathname` does not match exactly.
 */
export function matchEntranceProfile(
  pathname: string,
  entrance?: string,
): EndpointProfile | null {
  const base = normalizeEntrance(entrance);
  if (base === null) return null;
  const prefix = base === '/' ? '' : base;
  if (pathname === base || pathname === `${prefix}/main`) {
    return 'main';
  }
  if (pathname === `${prefix}/ytb`) {
    return 'ytb';
  }
  return null;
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

  let queryMsg: ParsedMessage;
  try {
    queryMsg = parse(wire);
  } catch {
    return null;
  }

  if (queryMsg.isResponse || queryMsg.questions.length === 0) {
    return null;
  }

  const q0 = queryMsg.questions[0]!;
  const qname = normalizeDomainName(q0.name);
  const qtype = q0.rtype;
  const qclass = q0.class;
  const opcode = queryMsg.opcode;

  let ednsInfo: Edns | null = null;
  let ecsInfo: DecodedEcs | null = null;
  let ednsMalformed = false;

  for (let i = 0; i < queryMsg.additional.length; i++) {
    const rr = queryMsg.additional[i]!;
    if (rr.rtype === TYPES.OPT && normalizeDomainName(rr.name) !== '.') {
      ednsMalformed = true;
      break;
    }
  }

  if (!ednsMalformed) {
    try {
      ednsInfo = edns.get(queryMsg);
      ecsInfo = ednsInfo !== null ? edns.ecs.get(queryMsg) : null;
    } catch {
      ednsMalformed = true;
    }
  }

  const clientHadOpt =
    ednsInfo !== null || queryMsg.additional.some((rr) => rr.rtype === TYPES.OPT);
  const ednsVersion = ednsInfo !== null ? ednsInfo.version : null;
  const hasClientEcs = ecsInfo !== null;
  const clientEcsOptOut = ecsInfo !== null && ecsInfo.sourcePrefix === 0;

  let protocolErrorRcode: number | null = null;
  if (ednsMalformed) {
    protocolErrorRcode = 1;
  } else if (ednsVersion !== null && ednsVersion > 0) {
    protocolErrorRcode = 16;
  } else if (opcode !== 0) {
    protocolErrorRcode = 4;
  } else if (
    queryMsg.questions.length > 1 ||
    queryMsg.answers.length > 0 ||
    queryMsg.authority.length > 0 ||
    queryMsg.truncated ||
    queryMsg.rcode !== 0 ||
    (ednsInfo !== null && ednsInfo.extendedRcode !== 0) ||
    queryMsg.additional.some((rr) => rr.rtype !== TYPES.OPT) ||
    (ecsInfo !== null && ecsInfo.scopePrefix !== 0)
  ) {
    protocolErrorRcode = 1;
  } else if (qclass !== 1) {
    protocolErrorRcode = 5;
  }

  return {
    wire,
    query: queryMsg,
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
 * Match system-reserved, private-network, and private/loopback/link-local/ULA reverse PTR domains.
 */
export function isLocalReservedDomain(qname: string): boolean {
  const normalized = normalizeDomainName(qname);
  if (normalized === '.' || normalized === '') return false;

  for (let i = 0; i < SYSTEM_AND_PRIVATE_SUFFIXES.length; i++) {
    if (matchesDomainOrSubdomain(normalized, SYSTEM_AND_PRIVATE_SUFFIXES[i]!)) {
      return true;
    }
  }

  if (normalized.endsWith('.in-addr.arpa')) {
    for (let i = 0; i < RESERVED_PTR_V4_SUFFIXES.length; i++) {
      if (matchesDomainOrSubdomain(normalized, RESERVED_PTR_V4_SUFFIXES[i]!)) {
        return true;
      }
    }
    return false;
  }

  if (normalized.endsWith('.ip6.arpa')) {
    for (let i = 0; i < RESERVED_PTR_V6_SUFFIXES.length; i++) {
      if (matchesDomainOrSubdomain(normalized, RESERVED_PTR_V6_SUFFIXES[i]!)) {
        return true;
      }
    }
    return false;
  }

  return false;
}

/**
 * Apply egress DNS wire sanitization, 468B EDNS Option 12 or HTTP `X-Padding`,
 * `Cache-Control: private`, and `HEAD` empty-body semantics without internal/CORS headers.
 */
export function createFinalDohResponse(
  flow: DnsFlowResult,
  clientReq: ParsedBinaryDohRequest,
): Response {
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
