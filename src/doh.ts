import { edns, normalizeDomainName, parse } from '@superdoh/dns';
import {
  DNS_JSON_MEDIA_TYPE,
  DNS_MEDIA_TYPE,
  DohHttpError,
  cancelDohBody,
  decodeDnsBase64Url,
  encodeDnsBase64Url,
  parseDohRequest,
  readDohResponse,
  sanitizeDohResponseWire,
  toDnsJson,
  type ParsedDohRequest,
} from '@superdoh/dns/doh';
import type { DnsFlowResult, ParsedClientDohRequest } from './types.js';

export const MAX_DNS_MESSAGE_BYTES = 65535;
const PAD_BLOCK_BYTES = 468;
const textEncoder = new TextEncoder();

export const DNS_FETCH_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Type': DNS_MEDIA_TYPE,
  Accept: DNS_MEDIA_TYPE,
});

export const JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Type': 'application/json;charset=utf-8',
});

export const CORS_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, HEAD, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept',
  'Access-Control-Expose-Headers': 'Content-Length, Cache-Control',
  'Access-Control-Max-Age': '86400',
});

export { cancelDohBody as cancelDnsResponseBody };

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
}

function computeXPadding(byteLength: number): string {
  const rem = byteLength % PAD_BLOCK_BYTES;
  const padLen = rem === 0 ? PAD_BLOCK_BYTES : PAD_BLOCK_BYTES - rem;
  return 'X'.repeat(padLen);
}

export function jsonError(
  error: string,
  status: number = 400,
  extraHeaders?: Record<string, string>,
): Response {
  const headers: Record<string, string> = extraHeaders
    ? { ...CORS_HEADERS, ...JSON_HEADERS, ...extraHeaders }
    : { ...CORS_HEADERS, ...JSON_HEADERS };
  return new Response(JSON.stringify({ error }), { status, headers });
}

const PARSE_DOH_OPTIONS = {
  allowJson: true,
  negotiateResponseFormat: true,
  randomizeJsonId: true,
  allowBadEdnsVersion: true,
  maxQueryBytes: MAX_DNS_MESSAGE_BYTES,
} as const;

async function tryRecoverNonZeroOpcode(
  request: Request,
  url: URL,
  postClone: Request | null,
): Promise<ParsedDohRequest | null> {
  let origWire: Uint8Array | null = null;
  if ((request.method === 'GET' || request.method === 'HEAD') && url.searchParams.has('dns')) {
    const rawDns = url.searchParams.get('dns');
    if (rawDns !== null) {
      origWire = decodeDnsBase64Url(rawDns, MAX_DNS_MESSAGE_BYTES);
    }
  } else if (request.method === 'POST' && postClone !== null) {
    origWire = await readDohResponse(postClone, {
      maxBytes: MAX_DNS_MESSAGE_BYTES,
      signal: request.signal,
    });
  }

  if (origWire === null || origWire.byteLength < 12 || (origWire[2]! & 0x78) === 0) {
    return null;
  }

  const normWire = new Uint8Array(origWire);
  normWire[2] = origWire[2]! & ~0x78;

  let normReq: Request;
  if (request.method === 'POST') {
    normReq = new Request(request.url, {
      method: 'POST',
      headers: request.headers,
      body: toBodyInit(normWire),
    });
  } else {
    const normUrl = new URL(url.href);
    normUrl.searchParams.set('dns', encodeDnsBase64Url(normWire));
    normReq = new Request(normUrl.toString(), {
      method: request.method,
      headers: request.headers,
    });
  }

  const normParsed = await parseDohRequest(normReq, PARSE_DOH_OPTIONS);
  const origQuery = parse(origWire);
  return {
    ...normParsed,
    wire: origWire,
    query: origQuery,
  };
}

export async function parseClientDohRequest(
  request: Request,
): Promise<
  | { ok: true; data: ParsedClientDohRequest }
  | { ok: false; response: Response; wantsJson: boolean }
> {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return {
      ok: false,
      response: jsonError('invalid_dns_query', 400),
      wantsJson: false,
    };
  }

  if (
    (request.method === 'GET' || request.method === 'HEAD') &&
    url.searchParams.has('dns') &&
    url.searchParams.has('name')
  ) {
    return {
      ok: false,
      response: jsonError('ambiguous_query', 400),
      wantsJson: true,
    };
  }

  let postClone: Request | null = null;
  if (request.method === 'POST' && !request.signal?.aborted && url.search.length === 0) {
    const ct = request.headers.get('Content-Type')?.split(';', 1)[0]?.trim().toLowerCase();
    const cl = request.headers.get('Content-Length')?.trim() ?? null;
    const clOk = cl === null || (/^\d+$/.test(cl) && Number(cl) <= MAX_DNS_MESSAGE_BYTES);
    if (ct === DNS_MEDIA_TYPE && clOk) {
      try {
        postClone = request.clone();
      } catch {
        postClone = null;
      }
    }
  }

  try {
    let parsed: ParsedDohRequest;
    try {
      parsed = await parseDohRequest(request, PARSE_DOH_OPTIONS);
    } catch (err) {
      if (err instanceof DohHttpError && err.code === 'INVALID_DNS_QUERY') {
        const cloneToRead = postClone;
        postClone = null;
        try {
          const recovered = await tryRecoverNonZeroOpcode(request, url, cloneToRead);
          if (recovered !== null) {
            parsed = recovered;
          } else {
            throw err;
          }
        } finally {
          if (cloneToRead !== null) {
            cancelDohBody(cloneToRead);
          }
        }
      } else {
        throw err;
      }
    }

    const q = parsed.query.questions[0];
    if (parsed.query.questions.length !== 1 || q === undefined) {
      return {
        ok: false,
        response: jsonError('invalid_dns_query', 400),
        wantsJson: parsed.format === 'json',
      };
    }

    return {
      ok: true,
      data: {
        wire: parsed.wire,
        query: parsed.query,
        format: parsed.format,
        qname: normalizeDomainName(q.name),
        qtype: q.rtype,
        qclass: q.class,
        opcode: (parsed.query.flags >>> 11) & 0x0f,
        ednsVersion: parsed.ednsVersion,
        hasClientEcs: parsed.hasClientEcs,
        clientEcsOptOut: parsed.clientEcsOptOut,
        isHead: parsed.isHead === true,
        clientHadOpt: edns.get(parsed.query) !== null,
      },
    };
  } catch (err) {
    if (err instanceof DohHttpError) {
      const wantsJson = err.format === 'json';
      if (
        err.code === 'PAYLOAD_TOO_LARGE' ||
        (err.code === 'URI_TOO_LONG' && url.searchParams.has('dns'))
      ) {
        return { ok: false, response: jsonError('dns_message_too_large', 413), wantsJson };
      }
      if (err.status === 405) {
        return {
          ok: false,
          response: jsonError('method_not_allowed', 405, { Allow: 'GET, HEAD, POST, OPTIONS' }),
          wantsJson,
        };
      }
      if (err.status === 415) {
        return { ok: false, response: jsonError('unsupported_media_type', 415), wantsJson };
      }
      if (err.status === 406) {
        return { ok: false, response: jsonError('not_acceptable', 406), wantsJson };
      }
      if (err.status === 408) {
        return { ok: false, response: jsonError('request_timeout', 408), wantsJson };
      }
      if (err.status === 414) {
        return { ok: false, response: jsonError('uri_too_long', 414), wantsJson };
      }
      return { ok: false, response: jsonError('invalid_dns_query', 400), wantsJson };
    }

    return { ok: false, response: jsonError('invalid_dns_query', 400), wantsJson: false };
  } finally {
    if (postClone !== null) {
      cancelDohBody(postClone);
    }
  }
}

export function readDnsResponseBody(response: Pick<Response, 'headers' | 'body'>): Promise<Uint8Array> {
  return readDohResponse(response, { maxBytes: MAX_DNS_MESSAGE_BYTES });
}

export function createFinalDohResponse(
  flow: DnsFlowResult,
  clientReq: Pick<ParsedClientDohRequest, 'wire' | 'format' | 'clientHadOpt' | 'isHead'>,
): Response {
  let sanitized: { wire: Uint8Array; rcode: number; cacheTtl: number | null };
  try {
    sanitized = sanitizeDohResponseWire(flow.wire, clientReq.wire, {
      padBlockSize: clientReq.format === 'wire' && clientReq.clientHadOpt ? PAD_BLOCK_BYTES : null,
    });
  } catch {
    sanitized = { wire: flow.wire, rcode: flow.rcode, cacheTtl: null };
  }

  const rawTtl =
    sanitized.cacheTtl ??
    (sanitized.rcode === 0 || sanitized.rcode === 3 ? (flow.syntheticTtl ?? null) : null);
  const cacheControl =
    rawTtl !== null && rawTtl > 0
      ? `private, max-age=${Math.min(rawTtl, 86400)}`
      : 'private, no-store';

  const headers: Record<string, string> = {
    ...CORS_HEADERS,
    'Cache-Control': cacheControl,
    Vary: 'Accept',
  };

  if (clientReq.format === 'json') {
    let bodyBytes: Uint8Array;
    try {
      const dnsJson = toDnsJson(sanitized.wire);
      bodyBytes = textEncoder.encode(JSON.stringify(dnsJson));
    } catch {
      return jsonError('invalid_dns_response', 502);
    }
    headers['Content-Type'] = `${DNS_JSON_MEDIA_TYPE};charset=utf-8`;
    headers['Content-Length'] = String(bodyBytes.byteLength);
    headers['X-Padding'] = computeXPadding(bodyBytes.byteLength);
    return new Response(clientReq.isHead ? null : toBodyInit(bodyBytes), {
      status: 200,
      headers,
    });
  }

  const bodyBytes = sanitized.wire;
  headers['Content-Type'] = DNS_MEDIA_TYPE;
  headers['Content-Length'] = String(bodyBytes.byteLength);
  if (!clientReq.clientHadOpt) {
    headers['X-Padding'] = computeXPadding(bodyBytes.byteLength);
  }
  return new Response(clientReq.isHead ? null : toBodyInit(bodyBytes), {
    status: 200,
    headers,
  });
}
