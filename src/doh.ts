import { getEdns, normalizeDomainName } from '@superdoh/dns';
import {
  DNS_JSON_MEDIA_TYPE,
  DNS_MEDIA_TYPE,
  DohHttpError,
  parseDohRequest,
  toDnsJson,
  type DohFormat,
} from '@superdoh/dns/doh';
import { logRequestEnd } from './logger.js';
import type { DnsFlowResult, ParsedClientDohRequest, RequestContext } from './types.js';

export const MAX_DNS_MESSAGE_BYTES = 65535;

export const DNS_FETCH_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Type': DNS_MEDIA_TYPE,
  Accept: DNS_MEDIA_TYPE,
});

export const JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Type': 'application/json;charset=utf-8',
});

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
}

function prefersDnsJsonByAccept(accept: string | null): boolean {
  if (!accept) return false;
  let jsonQuality = -1;
  let wireQuality = -1;

  for (const part of accept.split(',')) {
    const segments = part.trim().toLowerCase().split(';');
    const media = segments[0]?.trim();
    if (media !== DNS_JSON_MEDIA_TYPE && media !== DNS_MEDIA_TYPE) continue;

    let weight = 1;
    const qSegment = segments.slice(1).find((s) => s.trim().startsWith('q='));
    if (qSegment !== undefined) {
      const qStr = qSegment.trim().slice(2).trim();
      if (qStr.length === 0) continue;
      weight = Number(qStr);
      if (!Number.isFinite(weight) || weight < 0 || weight > 1) continue;
    }

    if (media === DNS_JSON_MEDIA_TYPE && weight > jsonQuality) {
      jsonQuality = weight;
    } else if (media === DNS_MEDIA_TYPE && weight > wireQuality) {
      wireQuality = weight;
    }
  }

  return jsonQuality > 0 && jsonQuality >= wireQuality;
}

function withAcceptHeader(request: Request, acceptValue: string): Request {
  const headers = new Headers(request.headers);
  headers.set('Accept', acceptValue);
  if (request.method === 'GET' || request.method === 'HEAD') {
    return new Request(request.url, {
      method: request.method,
      headers,
      signal: request.signal,
    });
  }
  return {
    url: request.url,
    method: request.method,
    headers,
    body: request.body,
    signal: request.signal,
  } as unknown as Request;
}

export function jsonError(
  error: string,
  status: number = 400,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = extraHeaders ? { ...JSON_HEADERS, ...extraHeaders } : JSON_HEADERS;
  return new Response(JSON.stringify({ error }), { status, headers });
}

export async function parseClientDohRequest(
  request: Request,
): Promise<
  | { ok: true; data: ParsedClientDohRequest }
  | { ok: false; response: Response; wantsJson: boolean }
> {
  const wantsJsonByAccept = prefersDnsJsonByAccept(request.headers.get('Accept'));

  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return {
      ok: false,
      response: jsonError('invalid_dns_query', 400),
      wantsJson: wantsJsonByAccept,
    };
  }

  if (request.method === 'GET' && url.searchParams.has('dns') && url.searchParams.has('name')) {
    return {
      ok: false,
      response: jsonError('ambiguous_query', 400),
      wantsJson: wantsJsonByAccept,
    };
  }

  const isWireInputWithJsonAccept =
    wantsJsonByAccept &&
    (request.method === 'POST' || (request.method === 'GET' && url.searchParams.has('dns')));

  const effectiveReq = isWireInputWithJsonAccept
    ? withAcceptHeader(request, DNS_MEDIA_TYPE)
    : request;

  try {
    const parsed = await parseDohRequest(effectiveReq, {
      allowJson: true,
      maxQueryBytes: MAX_DNS_MESSAGE_BYTES,
    });

    const wire = parsed.wire;
    const query = parsed.query;

    if (parsed.format === 'json') {
      const idArray = new Uint16Array(1);
      crypto.getRandomValues(idArray);
      const id = idArray[0]!;
      new DataView(wire.buffer, wire.byteOffset, 2).setUint16(0, id);
      query.id = id;
    }

    const effectiveFormat: DohFormat = wantsJsonByAccept ? 'json' : parsed.format;
    const q = query.questions[0];
    if (query.questions.length !== 1 || q === undefined || q.class !== 1) {
      return {
        ok: false,
        response: jsonError('invalid_dns_query', 400),
        wantsJson: effectiveFormat === 'json',
      };
    }

    return {
      ok: true,
      data: {
        wire,
        query,
        format: effectiveFormat,
        qname: normalizeDomainName(q.name),
        qtype: q.rtype,
        clientHadOpt: getEdns(query) !== null,
        forcedOwner: null,
      },
    };
  } catch (err) {
    if (err instanceof DohHttpError) {
      const errWantsJson = wantsJsonByAccept || err.format === 'json';
      if (
        err.code === 'PAYLOAD_TOO_LARGE' ||
        (err.code === 'URI_TOO_LONG' && url.searchParams.has('dns'))
      ) {
        return {
          ok: false,
          response: jsonError('dns_message_too_large', 413),
          wantsJson: errWantsJson,
        };
      }
      if (err.status === 405) {
        return {
          ok: false,
          response: jsonError('method_not_allowed', 405, { Allow: 'GET, POST' }),
          wantsJson: errWantsJson,
        };
      }
      if (err.status === 415) {
        return {
          ok: false,
          response: jsonError('unsupported_media_type', 415),
          wantsJson: errWantsJson,
        };
      }
      if (err.status === 406) {
        return {
          ok: false,
          response: jsonError('not_acceptable', 406),
          wantsJson: errWantsJson,
        };
      }
      if (err.status === 408) {
        return {
          ok: false,
          response: jsonError('request_timeout', 408),
          wantsJson: errWantsJson,
        };
      }
      if (err.status === 414) {
        return {
          ok: false,
          response: jsonError('uri_too_long', 414),
          wantsJson: errWantsJson,
        };
      }
      return {
        ok: false,
        response: jsonError('invalid_dns_query', 400),
        wantsJson: errWantsJson,
      };
    }

    return {
      ok: false,
      response: jsonError('invalid_dns_query', 400),
      wantsJson: wantsJsonByAccept,
    };
  }
}

export function cancelDnsResponseBody(
  response: { readonly body?: ReadableStream<Uint8Array> | null | undefined } | null | undefined,
): void {
  if (!response?.body) return;
  try {
    void response.body.cancel().catch(() => undefined);
  } catch {
    // Ignore synchronous stream cancellation failures.
  }
}

export async function readDnsResponseBody(
  response: Pick<Response, 'headers' | 'body'>,
): Promise<Uint8Array> {
  const cl = response.headers.get('Content-Length');
  if (cl !== null) {
    const trimmed = cl.trim();
    if (/^\d+$/.test(trimmed) && Number(trimmed) > MAX_DNS_MESSAGE_BYTES) {
      cancelDnsResponseBody(response);
      throw new RangeError('DNS response exceeds 65535 bytes');
    }
  }

  if (!response.body) {
    return new Uint8Array(0);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      const chunk = next.value;
      if (total + chunk.byteLength > MAX_DNS_MESSAGE_BYTES) {
        try {
          void reader.cancel().catch(() => undefined);
        } catch {
          // Ignore synchronous cancel error.
        }
        throw new RangeError('DNS response exceeds 65535 bytes');
      }
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore if lock release fails during cancellation.
    }
  }

  if (chunks.length === 1) {
    return chunks[0]!;
  }

  const output = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < chunks.length; i++) {
    const chunk = chunks[i]!;
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

export function createFinalDohResponse(
  flow: DnsFlowResult,
  format: DohFormat,
  ctx: RequestContext,
): Response {
  const headers: Record<string, string> = {
    'Cache-Control': 'no-store',
    Vary: 'Accept',
    'X-DoH-Request-ID': ctx.requestId,
  };
  if (flow.upstreamTime !== undefined) {
    headers['X-Upstream-Time'] = String(flow.upstreamTime);
  }

  if (format === 'json') {
    try {
      const dnsJson = toDnsJson(flow.wire);
      headers['Content-Type'] = `${DNS_JSON_MEDIA_TYPE};charset=utf-8`;
      return new Response(JSON.stringify(dnsJson), { status: 200, headers });
    } catch {
      return jsonError('invalid_dns_response', 502, {
        'X-DoH-Request-ID': ctx.requestId,
      });
    }
  }

  headers['Content-Type'] = DNS_MEDIA_TYPE;
  return new Response(toBodyInit(flow.wire), { status: 200, headers });
}

export function finishHttpError(
  ctx: RequestContext,
  response: Response,
  result: string,
  extra?: Record<string, unknown>,
): Response {
  let out = response;
  try {
    out.headers.set('X-DoH-Request-ID', ctx.requestId);
  } catch {
    const headers = new Headers(out.headers);
    headers.set('X-DoH-Request-ID', ctx.requestId);
    out = new Response(out.body, {
      status: out.status,
      statusText: out.statusText,
      headers,
    });
  }

  logRequestEnd(ctx, {
    result,
    rcode: -1,
    answerCount: 0,
    httpStatus: out.status,
    ...(extra ?? {}),
  });

  return out;
}
