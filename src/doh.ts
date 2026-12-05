import { getEdns, normalizeDomainName } from '@superdoh/dns';
import {
  DNS_JSON_MEDIA_TYPE,
  DNS_MEDIA_TYPE,
  DohHttpError,
  cancelDohBody,
  parseDohRequest,
  readDohResponse,
  toDnsJson,
  type DohFormat,
} from '@superdoh/dns/doh';
import type { DnsFlowResult, ParsedClientDohRequest } from './types.js';

export const MAX_DNS_MESSAGE_BYTES = 65535;

export const DNS_FETCH_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Type': DNS_MEDIA_TYPE,
  Accept: DNS_MEDIA_TYPE,
});

export const JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Type': 'application/json;charset=utf-8',
});

export { cancelDohBody as cancelDnsResponseBody };

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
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

  if (request.method === 'GET' && url.searchParams.has('dns') && url.searchParams.has('name')) {
    return {
      ok: false,
      response: jsonError('ambiguous_query', 400),
      wantsJson: true,
    };
  }

  try {
    const parsed = await parseDohRequest(request, {
      allowJson: true,
      negotiateResponseFormat: true,
      randomizeJsonId: true,
      maxQueryBytes: MAX_DNS_MESSAGE_BYTES,
    });

    const q = parsed.query.questions[0];
    if (parsed.query.questions.length !== 1 || q === undefined || q.class !== 1) {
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
        clientHadOpt: getEdns(parsed.query) !== null,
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
          response: jsonError('method_not_allowed', 405, { Allow: 'GET, POST' }),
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
  }
}

export function readDnsResponseBody(response: Pick<Response, 'headers' | 'body'>): Promise<Uint8Array> {
  return readDohResponse(response, { maxBytes: MAX_DNS_MESSAGE_BYTES });
}

export function createFinalDohResponse(flow: DnsFlowResult, format: DohFormat): Response {
  const headers: Record<string, string> = {
    'Cache-Control': 'no-store',
    Vary: 'Accept',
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
      return jsonError('invalid_dns_response', 502);
    }
  }

  headers['Content-Type'] = DNS_MEDIA_TYPE;
  return new Response(toBodyInit(flow.wire), { status: 200, headers });
}
