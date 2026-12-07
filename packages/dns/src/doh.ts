/**
 * Pure Sans-I/O RFC 8484 DNS-over-HTTPS (DoH) and DNS-JSON helpers, plus high-level `serveDoh`.
 * Zero network I/O and zero Node-only APIs; relies solely on standard Web Fetch & Encoding APIs.
 */

import { getWasm } from './binding.js';
import {
  FLAGS,
  TYPES,
  encode,
  getEcs,
  getEdns,
  isDnsMessage,
  normalizeDomainName,
  pad,
  parse,
  parseIpBytes,
  query,
  resolveWireBytes,
  toDnsJson,
  toError,
  typeCode,
  typeName,
  type DnsPacketView,
} from './core.js';
import type { DnsEditor } from './editor.js';
import type {
  Bytes,
  DnsJson,
  DnsMessage,
  DnsQuestion,
  Ecs,
  EncodeOptions,
  ParsedMessage,
  PrepareQueryOptions,
} from './types.js';

export { toDnsJson };
export type { DnsJson };

/** RFC 8484 wire-format media type. */
export const DNS_MEDIA_TYPE = 'application/dns-message' as const;

/** DNS-over-HTTPS JSON media type. */
export const DNS_JSON_MEDIA_TYPE = 'application/dns-json' as const;

const DEFAULT_MAX_QUERY_BYTES = 4096;
const DEFAULT_MAX_RESPONSE_BYTES = 65535;
const MAX_DNS_WIRE_BYTES = 65535;
const MIN_DNS_WIRE_BYTES = 12;

export type DohFormat = 'wire' | 'json';

export type DohErrorCode =
  | 'INVALID_HTTP'
  | 'INVALID_DNS_QUERY'
  | 'INVALID_BASE64URL'
  | 'INVALID_PARAMETER'
  | 'DUPLICATE_PARAMETER'
  | 'INVALID_NAME'
  | 'INVALID_TYPE'
  | 'JSON_DISABLED'
  | 'METHOD_NOT_ALLOWED'
  | 'NOT_ACCEPTABLE'
  | 'REQUEST_TIMEOUT'
  | 'PAYLOAD_TOO_LARGE'
  | 'URI_TOO_LONG'
  | 'UNSUPPORTED_MEDIA_TYPE';

/** Typed HTTP-layer error thrown by RFC 8484 / DNS-JSON request parsing and base64url decoding. */
export class DohHttpError extends Error {
  /** HTTP status code suitable for returning to the DoH client (e.g. 400, 404, 405, 406, 408, 413, 414, 415). */
  readonly status: number;
  /** Stable machine-readable error code. */
  readonly code: DohErrorCode;
  /** Response format associated with the failed request (`'wire'` or `'json'`). */
  readonly format: DohFormat;

  constructor(
    status: number,
    code: DohErrorCode,
    message: string,
    options?: (ErrorOptions & { format?: DohFormat | undefined }) | undefined,
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'DohHttpError';
    this.status = status;
    this.code = code;
    this.format = options?.format ?? 'wire';
  }
}

export interface CreateDohRequestOptions {
  /** HTTP method to use. Default `'POST'`. */
  method?: 'POST' | 'GET' | 'HEAD' | undefined;
  /** Optional extra headers to merge onto the constructed `Request`. */
  headers?: HeadersInit | undefined;
}

export interface ParseDohRequestOptions {
  /** Maximum DNS query wire size in bytes (1..65535). Default 4096. */
  maxQueryBytes?: number | undefined;
  /** Opt in to GET/HEAD DNS-JSON (`?name=&type=&cd=&do=&edns_client_subnet=&ct=&random_padding=`) requests. Default `false` (`true` in `serveDoh`). */
  allowJson?: boolean | undefined;
  /**
   * When `true` (and `allowJson: true`), allow wire-format requests (`POST` or `GET`/`HEAD` `?dns=`)
   * carrying `Accept: application/dns-json` and report `format: 'json'` as the negotiated output format.
   */
  negotiateResponseFormat?: boolean | undefined;
  /** Assign a random 16-bit DNS transaction ID to GET/HEAD DNS-JSON queries instead of `0`. Default `false` (`true` in `serveDoh`). */
  randomizeJsonId?: boolean | undefined;
  /**
   * When `true`, allow client EDNS `OPT` records with `version !== 0` instead of rejecting with HTTP `400`,
   * surfacing `ednsVersion` on `ParsedDohRequest` so callers can reply with DNS `BADVERS (16)`.
   * Default `false`.
   */
  allowBadEdnsVersion?: boolean | undefined;
  /** Optional `AbortSignal` to cancel streaming POST body reads. */
  signal?: AbortSignal | undefined;
}

export interface ReadDohResponseOptions {
  /** Maximum accepted DNS response size in bytes (1..65535). Default `65535`. */
  maxBytes?: number | undefined;
  /** Optional `AbortSignal` to cancel streaming response body reads. */
  signal?: AbortSignal | undefined;
}

export interface ParsedDohRequest {
  /** Validated DNS query wire bytes. */
  wire: Uint8Array;
  /** Negotiated response format (`'wire'` or `'json'`). */
  format: DohFormat;
  /** Parsed DNS query message. */
  query: ParsedMessage;
  /** `true` when the incoming HTTP method was `'HEAD'`. */
  readonly isHead?: boolean | undefined;
  /** Client EDNS `OPT` version (`0..255`), or `null` when no `OPT` record was present. */
  readonly ednsVersion: number | null;
  /** `true` when the client query carried an EDNS Client Subnet (`ECS`, Option `8`). */
  readonly hasClientEcs: boolean;
  /** `true` when the client sent an `ECS` privacy opt-out (`sourcePrefix === 0`, e.g. `0.0.0.0/0` or `::/0`). */
  readonly clientEcsOptOut: boolean;
}

export interface CreateDohResponseOptions {
  /** Output format: `'wire'` (`application/dns-message`) or `'json'` (`application/dns-json`). Default `'wire'`. */
  format?: DohFormat | undefined;
  /** HTTP status code (200..599). Default `200`. */
  status?: number | undefined;
  /** `Cache-Control` header value. Default `'no-store'`. */
  cacheControl?: string | undefined;
  /** Optional extra headers to merge onto the constructed `Response`. */
  headers?: HeadersInit | undefined;
  /** When `true`, emit `Content-Type`, `Cache-Control`, and `Content-Length` with a `null` HTTP `HEAD` body (RFC 9110 §9.3.2). */
  isHead?: boolean | undefined;
}

export interface SanitizeDohResponseOptions {
  /** Optional RFC 8467 response block padding size (`1..65535`, e.g. `468`), or `null`/`undefined` to disable padding. */
  padBlockSize?: number | null | undefined;
}

export interface SanitizedDohResponse {
  /** Sanitized (and optionally RFC 8467 padded) DNS response wire bytes. */
  readonly wire: Uint8Array;
  /** Full 12-bit extended DNS RCODE (`0..4095`). */
  readonly rcode: number;
  /** RFC 8484 §5.1 / RFC 2308 §5 HTTP cache TTL in seconds, or `null` when uncacheable. */
  readonly cacheTtl: number | null;
}

export interface FinalizeResponseOptions {
  /** Maximum serialized DNS response size in bytes (1..65535). Default `65535`. */
  maxResponseBytes?: number | undefined;
  /** Strip TSIG/SIG(0) authentication records before encoding. Default `true`. */
  stripAuth?: boolean | undefined;
  /** Specific RRsets modified after upstream receipt whose RRSIGs (and AD) must be invalidated. */
  invalidateRrsets?: readonly DnsQuestion[] | undefined;
  /** Apply RFC 8467 EDNS(0) block padding in a single encode pass (`1..65535`). */
  padBlockSize?: number | undefined;
  /** Optional EDNS UDP payload size when `padBlockSize` creates or updates OPT. */
  padUdpPayloadSize?: number | undefined;
}

export interface DohContext {
  /** Incoming HTTP `Request`. */
  readonly request: Request;
  /** Validated DNS query wire bytes. */
  readonly wire: Uint8Array;
  /** Negotiated output format (`'wire'` or `'json'`). */
  readonly format: DohFormat;
  /** Parsed DNS query message. */
  readonly query: ParsedMessage;
  /** Normalized ASCII-lowercase question owner name (without trailing dot). */
  readonly name: string;
  /** Question numeric RR type code (e.g. `1`, `28`, `65`). */
  readonly rtype: number;
  /** Question RR type mnemonic (e.g. `'A'`, `'AAAA'`, `'HTTPS'`). */
  readonly typeName: string;
  /** `true` if the client query included an EDNS `OPT` record. */
  readonly hasEdns: boolean;
  /** `true` when the incoming HTTP method was `'HEAD'`. */
  readonly isHead: boolean;
  /** Client EDNS `OPT` version (`0..255`), or `null` when no `OPT` record was present. */
  readonly ednsVersion: number | null;
  /** `true` when the client query carried an EDNS Client Subnet (`ECS`, Option `8`). */
  readonly hasClientEcs: boolean;
  /** `true` when the client sent an `ECS` privacy opt-out (`sourcePrefix === 0`). */
  readonly clientEcsOptOut: boolean;
  /** Prepare upstream query wire (EDNS(0) + optional masked public ECS + optional TCP framing). */
  prepare(options?: PrepareQueryOptions): Uint8Array;
}

export type DohHandlerResult =
  | Uint8Array
  | DnsMessage
  | Response
  | {
      wire: Uint8Array | DnsMessage;
      status?: number | undefined;
      cacheControl?: string | undefined;
      headers?: HeadersInit | undefined;
      stripAuth?: boolean | undefined;
      invalidateRrsets?: readonly DnsQuestion[] | undefined;
      padBlockSize?: number | undefined;
    };

export interface ServeDohOptions extends ParseDohRequestOptions {
  /** Maximum serialized DNS response size in bytes (`1..65535`). Default `65535`. */
  maxResponseBytes?: number | undefined;
  /** Default `Cache-Control` header on generated `Response`s. Default `'no-store'`. */
  cacheControl?: string | undefined;
  /** Default extra headers merged onto generated `Response`s. */
  headers?: HeadersInit | undefined;
  /** Align returned `DnsMessage` responses against the client query via `finalizeResponse`. Default `true`. */
  finalizeMessages?: boolean | undefined;
  /** Override `HEAD` response body omission (`null` body + `Content-Length`). Defaults to `request.method === 'HEAD'`. */
  isHead?: boolean | undefined;
  /** Enable CORS (`OPTIONS` `204` preflight + `Access-Control-Allow-Origin: *` on responses). Default `false`. */
  cors?: boolean | undefined;
  /** Custom error handler invoked when `parseDohRequest` throws `DohHttpError` or `handler` throws. */
  onError?: ((error: unknown, request: Request) => Response | Promise<Response>) | undefined;
}

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
}

/**
 * Encode DNS wire bytes into canonical unpadded Base64url (RFC 4648 Section 5 / RFC 8484 Section 6)
 * via native Rust `base64` (`URL_SAFE_NO_PAD`).
 */
export function encodeDnsBase64Url(wire: Bytes | DnsPacketView | DnsEditor): string {
  return getWasm().encodeDnsBase64Url(resolveWireBytes(wire));
}

/**
 * Decode a strict canonical unpadded Base64url string (RFC 8484 Section 6) into DNS wire bytes
 * via native Rust `base64` (`URL_SAFE_NO_PAD`).
 */
export function decodeDnsBase64Url(
  value: string,
  maxBytes: number = MAX_DNS_WIRE_BYTES,
): Uint8Array {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new RangeError('maxBytes must be a positive safe integer.');
  }
  if (typeof value !== 'string') {
    throw new DohHttpError(400, 'INVALID_BASE64URL', 'Base64url DNS payload must be a string.');
  }
  try {
    return getWasm().decodeDnsBase64Url(value, Math.min(maxBytes, 0xffffffff));
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    if (msg.startsWith('URI_TOO_LONG:')) {
      throw new DohHttpError(414, 'URI_TOO_LONG', msg.slice('URI_TOO_LONG:'.length));
    }
    throw new DohHttpError(
      400,
      'INVALID_BASE64URL',
      msg.startsWith('INVALID_BASE64URL:') ? msg.slice('INVALID_BASE64URL:'.length) : msg,
    );
  }
}

/**
 * Construct an RFC 8484 DoH `Request` without performing any network I/O.
 * Uses `POST` with `Content-Type: application/dns-message` by default, or `GET` with `?dns=`.
 */
export function createDohRequest(
  url: string | URL,
  queryWire: Bytes | DnsPacketView | DnsEditor,
  options: CreateDohRequestOptions = {},
): Request {
  const wireBytes = resolveWireBytes(queryWire);
  if (wireBytes.byteLength < MIN_DNS_WIRE_BYTES || wireBytes.byteLength > MAX_DNS_WIRE_BYTES) {
    throw new RangeError('DNS query wire message must be in 12..65535 bytes.');
  }
  const method = options.method ?? 'POST';
  if (method !== 'POST' && method !== 'GET' && method !== 'HEAD') {
    throw new RangeError("DoH request method must be 'POST', 'GET', or 'HEAD'.");
  }

  const headers = new Headers(options.headers);
  if (!headers.has('Accept')) {
    headers.set('Accept', DNS_MEDIA_TYPE);
  }

  if (method === 'GET' || method === 'HEAD') {
    const target = url instanceof URL ? new URL(url.href) : new URL(url);
    headers.delete('Content-Type');
    target.searchParams.set('dns', encodeDnsBase64Url(wireBytes));
    return new Request(target.toString(), { method, headers });
  }

  const targetUrl = url instanceof URL ? url.href : url;
  headers.set('Content-Type', DNS_MEDIA_TYPE);
  return new Request(targetUrl, { method: 'POST', headers, body: toBodyInit(wireBytes) });
}

function toAsciiLowerCase(value: string): string {
  const len = value.length;
  let firstUpper = -1;
  for (let i = 0; i < len; i++) {
    const code = value.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      firstUpper = i;
      break;
    }
  }
  if (firstUpper === -1) return value;
  let out = value.slice(0, firstUpper);
  for (let i = firstUpper; i < len; i++) {
    const code = value.charCodeAt(i);
    out += code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : value.charAt(i);
  }
  return out;
}

function acceptsMediaType(accept: string | null, expected: string): boolean {
  if (accept === null) return true;
  let specificity = -1;
  let quality = 0;
  for (const part of accept.split(',')) {
    const segments = toAsciiLowerCase(part.trim()).split(';');
    const rawType = segments[0];
    if (rawType === undefined) continue;
    const type = rawType.trim();
    const rank = type === expected ? 2 : type === 'application/*' ? 1 : type === '*/*' ? 0 : -1;
    if (rank < 0) continue;
    const params = segments.slice(1);
    const qParam = params.find((p) => p.trim().startsWith('q='));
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

const ALLOWED_JSON_PARAMS = new Set([
  'name',
  'type',
  'cd',
  'do',
  'edns_client_subnet',
  'ct',
  'random_padding',
]);

function hasJsonIntent(request: Request, url: URL): boolean {
  if (url.searchParams.has('dns')) return false;
  if (
    url.searchParams.has('name') ||
    url.searchParams.has('type') ||
    url.searchParams.has('cd') ||
    url.searchParams.has('do') ||
    url.searchParams.has('edns_client_subnet') ||
    url.searchParams.has('ct') ||
    url.searchParams.has('random_padding')
  ) {
    return true;
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') return false;
  const accept = request.headers.get('Accept');
  if (!accept) return false;
  const mentionsJson = accept.split(',').some((part) => {
    const media = part.split(';', 1)[0];
    return media !== undefined && toAsciiLowerCase(media.trim()) === DNS_JSON_MEDIA_TYPE;
  });
  return mentionsJson;
}

function combineSignals(
  a?: AbortSignal | null | undefined,
  b?: AbortSignal | null | undefined,
): { signal: AbortSignal | undefined; cleanup: () => void } {
  const noop = () => {};
  if (a && b) {
    if (typeof AbortSignal.any === 'function') {
      return { signal: AbortSignal.any([a, b]), cleanup: noop };
    }
    const controller = new AbortController();
    const cleanup = () => {
      a.removeEventListener('abort', onAbort);
      b.removeEventListener('abort', onAbort);
    };
    const onAbort = () => {
      cleanup();
      controller.abort(a.aborted ? a.reason : b.reason);
    };
    if (a.aborted || b.aborted) {
      controller.abort(a.aborted ? a.reason : b.reason);
      return { signal: controller.signal, cleanup: noop };
    }
    a.addEventListener('abort', onAbort, { once: true });
    b.addEventListener('abort', onAbort, { once: true });
    return { signal: controller.signal, cleanup };
  }
  return { signal: a ?? b ?? undefined, cleanup: noop };
}

function cancelReader(reader: ReadableStreamDefaultReader<Uint8Array>): void {
  try {
    void reader.cancel().catch(() => {});
  } catch {
    // Best-effort stream cancellation.
  }
}

function abortErrorForSignal(signal: AbortSignal): unknown {
  return signal.reason !== undefined
    ? signal.reason
    : new DOMException('The operation was aborted.', 'AbortError');
}

async function readBoundedBody(
  body: ReadableStream<Uint8Array> | null,
  maximum: number,
  signal: AbortSignal | undefined,
  mode: 'request' | 'response' = 'request',
): Promise<Uint8Array> {
  if (body === null) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let pendingRead: Promise<ReadableStreamReadResult<Uint8Array>> | undefined;
  let readSettled = true;
  let lockReleased = false;
  const releaseLock = () => {
    if (lockReleased) return;
    lockReleased = true;
    try {
      reader.releaseLock();
    } catch {
      // Cancellation may still be settling.
    }
  };
  const makeAbortError = (s?: AbortSignal | undefined, cause?: unknown): unknown => {
    if (mode === 'response') {
      return s !== undefined
        ? abortErrorForSignal(s)
        : new DOMException('The operation was aborted.', 'AbortError');
    }
    return new DohHttpError(
      408,
      'REQUEST_TIMEOUT',
      'DoH request body read was cancelled.',
      cause !== undefined ? { cause } : undefined,
    );
  };

  try {
    while (true) {
      if (signal?.aborted) {
        throw makeAbortError(signal);
      }

      const read = reader.read();
      pendingRead = read;
      readSettled = false;
      const markSettled = () => {
        readSettled = true;
      };
      void read.then(markSettled, markSettled);

      let result: ReadableStreamReadResult<Uint8Array>;
      if (signal !== undefined) {
        let onAbort: (() => void) | undefined;
        const cancelled = new Promise<never>((_resolve, reject) => {
          onAbort = () => reject(makeAbortError(signal));
          signal.addEventListener('abort', onAbort, { once: true });
          if (signal.aborted) onAbort();
        });
        try {
          result = await Promise.race([read, cancelled]);
        } finally {
          if (onAbort !== undefined) {
            signal.removeEventListener('abort', onAbort);
          }
        }
      } else {
        result = await read;
      }

      pendingRead = undefined;
      if (signal?.aborted) {
        throw makeAbortError(signal);
      }
      if (result.done) break;

      const chunk = result.value;
      total += chunk.byteLength;
      if (total > maximum) {
        cancelReader(reader);
        if (mode === 'response') {
          throw new RangeError(`DNS response exceeds ${maximum} bytes.`);
        }
        throw new DohHttpError(
          413,
          'PAYLOAD_TOO_LARGE',
          'DoH request payload exceeds the configured byte limit.',
        );
      }
      chunks.push(chunk);
    }

    const output = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      output.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return output;
  } catch (error) {
    if (signal?.aborted) {
      cancelReader(reader);
    }
    if (mode === 'request' && error instanceof DohHttpError) throw error;
    if (mode === 'response' && error instanceof RangeError && total > maximum) throw error;
    if (signal?.aborted) {
      throw makeAbortError(signal, error);
    }
    if (mode === 'response') {
      throw new Error('Failed to read DoH response body.', { cause: error });
    }
    throw new DohHttpError(400, 'INVALID_HTTP', 'Failed to read DoH request body.', {
      cause: error,
    });
  } finally {
    if (readSettled) {
      releaseLock();
    } else if (pendingRead !== undefined) {
      void pendingRead.then(releaseLock, releaseLock);
    }
  }
}

function parseJsonBooleanParam(raw: string, name: string): boolean {
  const lower = toAsciiLowerCase(raw);
  if (lower === 'true' || lower === '1') return true;
  if (lower === 'false' || lower === '0' || lower === '') return false;
  throw new DohHttpError(
    400,
    'INVALID_PARAMETER',
    `The ${name} parameter must be true, false, 1, or 0.`,
    { format: 'json' },
  );
}

function parseJsonEcsParam(raw: string): Ecs {
  if (raw.length === 0 || /\s/.test(raw)) {
    throw new DohHttpError(400, 'INVALID_PARAMETER', 'Invalid edns_client_subnet parameter.', {
      format: 'json',
    });
  }
  const slashIdx = raw.indexOf('/');
  if (slashIdx !== -1 && raw.indexOf('/', slashIdx + 1) !== -1) {
    throw new DohHttpError(400, 'INVALID_PARAMETER', 'Invalid edns_client_subnet parameter.', {
      format: 'json',
    });
  }
  const addrPart = slashIdx === -1 ? raw : raw.slice(0, slashIdx);
  const prefixPart = slashIdx === -1 ? undefined : raw.slice(slashIdx + 1);
  if (addrPart.length === 0) {
    throw new DohHttpError(400, 'INVALID_PARAMETER', 'Invalid edns_client_subnet parameter.', {
      format: 'json',
    });
  }
  const ipBytes = parseIpBytes(addrPart);
  if (ipBytes === null) {
    throw new DohHttpError(400, 'INVALID_PARAMETER', 'Invalid edns_client_subnet IP address.', {
      format: 'json',
    });
  }
  const maxPrefix = ipBytes.byteLength === 4 ? 32 : 128;
  let sourcePrefix = maxPrefix;
  if (prefixPart !== undefined) {
    if (!/^\d+$/.test(prefixPart)) {
      throw new DohHttpError(
        400,
        'INVALID_PARAMETER',
        'Invalid edns_client_subnet prefix length.',
        { format: 'json' },
      );
    }
    sourcePrefix = Number(prefixPart);
    if (!Number.isSafeInteger(sourcePrefix) || sourcePrefix < 0 || sourcePrefix > maxPrefix) {
      throw new DohHttpError(
        400,
        'INVALID_PARAMETER',
        'edns_client_subnet prefix length exceeds address width.',
        { format: 'json' },
      );
    }
  }
  return { address: addrPart, sourcePrefix, scopePrefix: 0 };
}

function buildJsonQueryWire(
  url: URL,
  maxQueryBytes: number,
  accept: string | null,
): { wire: Uint8Array; format: DohFormat } {
  if (url.search.length > Math.min(2048, Math.ceil((maxQueryBytes * 4) / 3) + 16)) {
    throw new DohHttpError(414, 'URI_TOO_LONG', 'DNS JSON query parameters exceed the allowed size.', {
      format: 'json',
    });
  }

  const values = new Map<string, string>();
  for (const [key, value] of url.searchParams) {
    if (!ALLOWED_JSON_PARAMS.has(key)) {
      throw new DohHttpError(400, 'INVALID_PARAMETER', 'Unknown DNS JSON query parameter.', {
        format: 'json',
      });
    }
    if (values.has(key)) {
      throw new DohHttpError(400, 'DUPLICATE_PARAMETER', 'Duplicate DNS JSON query parameter.', {
        format: 'json',
      });
    }
    values.set(key, value);
  }

  let outFormat: DohFormat = 'json';
  const rawCt = values.get('ct');
  if (rawCt !== undefined && rawCt !== '') {
    const normCt = toAsciiLowerCase(rawCt.trim());
    if (normCt === DNS_JSON_MEDIA_TYPE) {
      outFormat = 'json';
    } else if (normCt === DNS_MEDIA_TYPE) {
      outFormat = 'wire';
    } else {
      throw new DohHttpError(
        415,
        'UNSUPPORTED_MEDIA_TYPE',
        'Unsupported ct content type parameter.',
        { format: 'json' },
      );
    }
  }

  const expectedMedia = outFormat === 'wire' ? DNS_MEDIA_TYPE : DNS_JSON_MEDIA_TYPE;
  if (!acceptsMediaType(accept, expectedMedia)) {
    throw new DohHttpError(
      406,
      'NOT_ACCEPTABLE',
      'The requested response format is not acceptable.',
      { format: outFormat },
    );
  }

  const name = values.get('name');
  if (
    typeof name !== 'string' ||
    name.length === 0 ||
    name.length > 254 ||
    /[\s\x00-\x1f\x7f]/.test(name)
  ) {
    throw new DohHttpError(400, 'INVALID_NAME', 'A valid DNS name is required.', {
      format: outFormat,
    });
  }

  let rtype = 1;
  const rawType = values.get('type');
  if (rawType !== undefined) {
    if (/^\d+$/.test(rawType)) {
      rtype = Number(rawType);
      if (!Number.isSafeInteger(rtype) || rtype < 1 || rtype > 65535) {
        throw new DohHttpError(
          400,
          'INVALID_TYPE',
          'DNS type must be a valid decimal code (1..65535) or type name.',
          { format: outFormat },
        );
      }
    } else {
      try {
        rtype = typeCode(rawType);
      } catch (error) {
        throw new DohHttpError(
          400,
          'INVALID_TYPE',
          'DNS type must be a valid decimal code or type name.',
          { format: outFormat, cause: error },
        );
      }
      if (rtype < 1 || rtype > 65535) {
        throw new DohHttpError(
          400,
          'INVALID_TYPE',
          'DNS type must be in 1..65535.',
          { format: outFormat },
        );
      }
    }
  }

  const rawCd = values.get('cd');
  const cd = rawCd !== undefined ? parseJsonBooleanParam(rawCd, 'cd') : false;

  const rawDo = values.get('do');
  const doFlag = rawDo !== undefined ? parseJsonBooleanParam(rawDo, 'do') : false;

  const rawEcs = values.get('edns_client_subnet');
  const ecsOption = rawEcs !== undefined ? parseJsonEcsParam(rawEcs) : undefined;

  const needOpt = doFlag || ecsOption !== undefined;

  let wire: Uint8Array;
  try {
    wire = query(toAsciiLowerCase(name), rtype, {
      id: 0,
      flags: FLAGS.RD | (cd ? FLAGS.CD : 0),
      ...(needOpt ? { edns: { udpPayloadSize: 4096, dnssecOk: doFlag } } : {}),
      ...(ecsOption !== undefined ? { ecs: ecsOption } : {}),
    });
  } catch (error) {
    throw new DohHttpError(400, 'INVALID_NAME', 'DNS JSON query name or type is invalid.', {
      format: outFormat,
      cause: error,
    });
  }

  if (wire.byteLength > maxQueryBytes) {
    throw new DohHttpError(414, 'URI_TOO_LONG', 'DNS JSON query exceeds the configured query size.', {
      format: outFormat,
    });
  }
  return { wire, format: outFormat };
}

interface ValidatedQueryInfo {
  readonly parsed: ParsedMessage;
  readonly ednsVersion: number | null;
  readonly hasClientEcs: boolean;
  readonly clientEcsOptOut: boolean;
}

function validateQueryWire(
  wire: Uint8Array,
  format: DohFormat,
  allowBadEdnsVersion: boolean,
): ValidatedQueryInfo {
  let parsed: ParsedMessage;
  try {
    parsed = parse(wire);
  } catch (error) {
    throw new DohHttpError(400, 'INVALID_DNS_QUERY', 'The DNS query wire payload is invalid.', {
      format,
      cause: error,
    });
  }

  const ednsInfo = getEdns(parsed);
  const badVersion = ednsInfo !== null && ednsInfo.version !== 0 && !allowBadEdnsVersion;
  if (
    badVersion ||
    (ednsInfo !== null && ednsInfo.extendedRcode !== 0) ||
    parsed.isResponse ||
    parsed.opcode !== 0 ||
    parsed.truncated ||
    parsed.rcode !== 0 ||
    parsed.questions.length !== 1 ||
    parsed.answers.length > 0 ||
    parsed.authority.length > 0 ||
    parsed.additional.some((rr) => rr.rtype !== TYPES.OPT)
  ) {
    throw new DohHttpError(400, 'INVALID_DNS_QUERY', 'The DNS query message is invalid.', {
      format,
    });
  }

  const clientEcs = ednsInfo !== null ? getEcs(parsed) : null;
  if (clientEcs !== null && clientEcs.scopePrefix !== 0) {
    throw new DohHttpError(
      400,
      'INVALID_DNS_QUERY',
      'ECS query scope prefix-length must be 0.',
      { format },
    );
  }

  return {
    parsed,
    ednsVersion: ednsInfo !== null ? ednsInfo.version : null,
    hasClientEcs: clientEcs !== null,
    clientEcsOptOut: clientEcs !== null && clientEcs.sourcePrefix === 0,
  };
}

function prefersDnsJson(accept: string | null): boolean {
  if (!accept) return false;
  let jsonQuality = -1;
  let wireQuality = -1;
  for (const part of accept.split(',')) {
    const segments = toAsciiLowerCase(part.trim()).split(';');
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

/**
 * Parse and validate an incoming RFC 8484 DoH request (GET `?dns=`, POST `application/dns-message`)
 * or opt-in GET DNS-JSON request (`?name=&type=&cd=` when `allowJson: true`).
 * Throws `DohHttpError` with an RFC-appropriate HTTP `.status` and `.code` on failure.
 */
export async function parseDohRequest(
  request: Request,
  options: ParseDohRequestOptions = {},
): Promise<ParsedDohRequest> {
  const maxQueryBytes = options.maxQueryBytes ?? DEFAULT_MAX_QUERY_BYTES;
  if (!Number.isInteger(maxQueryBytes) || maxQueryBytes < 1 || maxQueryBytes > MAX_DNS_WIRE_BYTES) {
    throw new RangeError('maxQueryBytes must be an integer in 1..65535.');
  }
  const allowJson = options.allowJson === true;
  const negotiate = allowJson && options.negotiateResponseFormat === true;
  const allowBadEdnsVersion = options.allowBadEdnsVersion === true;
  if (options.signal?.aborted) {
    throw new DohHttpError(408, 'REQUEST_TIMEOUT', 'DoH request was cancelled.');
  }

  let url: URL;
  try {
    url = new URL(request.url);
  } catch (error) {
    throw new DohHttpError(400, 'INVALID_HTTP', 'Invalid request URL.', { cause: error });
  }

  const isHead = request.method === 'HEAD';
  const isGetOrHead = request.method === 'GET' || isHead;

  if (isGetOrHead && url.searchParams.has('dns') && url.searchParams.has('name')) {
    throw new DohHttpError(400, 'INVALID_PARAMETER', 'Ambiguous DoH query parameters.');
  }

  const acceptHeader = request.headers.get('Accept');
  const wantsJsonOutput = negotiate && prefersDnsJson(acceptHeader);

  const isJson = hasJsonIntent(request, url);
  if (isJson) {
    if (!allowJson) {
      throw new DohHttpError(404, 'JSON_DISABLED', 'DNS JSON queries are disabled.', {
        format: 'json',
      });
    }
    if (!isGetOrHead) {
      throw new DohHttpError(405, 'METHOD_NOT_ALLOWED', 'DNS JSON queries require GET or HEAD.', {
        format: 'json',
      });
    }
    const { wire, format: jsonOutFormat } = buildJsonQueryWire(url, maxQueryBytes, acceptHeader);
    if (options.randomizeJsonId === true) {
      const idBuf = new Uint16Array(1);
      crypto.getRandomValues(idBuf);
      const id = idBuf[0]!;
      wire[0] = (id >>> 8) & 0xff;
      wire[1] = id & 0xff;
    }
    const info = validateQueryWire(wire, jsonOutFormat, allowBadEdnsVersion);
    return {
      wire,
      format: jsonOutFormat,
      query: info.parsed,
      isHead,
      ednsVersion: info.ednsVersion,
      hasClientEcs: info.hasClientEcs,
      clientEcsOptOut: info.clientEcsOptOut,
    };
  }

  if (!isGetOrHead && request.method !== 'POST') {
    throw new DohHttpError(405, 'METHOD_NOT_ALLOWED', 'DoH requests require GET, HEAD, or POST.');
  }
  const acceptableWireOrNegotiated =
    acceptsMediaType(acceptHeader, DNS_MEDIA_TYPE) ||
    (negotiate && acceptsMediaType(acceptHeader, DNS_JSON_MEDIA_TYPE));
  if (!acceptableWireOrNegotiated) {
    throw new DohHttpError(
      406,
      'NOT_ACCEPTABLE',
      'The requested response media type is not acceptable.',
    );
  }

  let wire: Uint8Array;
  if (isGetOrHead) {
    if (url.search.length > Math.ceil((maxQueryBytes * 4) / 3) + 5) {
      throw new DohHttpError(414, 'URI_TOO_LONG', 'DoH GET query exceeds the allowed size.');
    }
    const entries = [...url.searchParams];
    if (entries.length === 0) {
      throw new DohHttpError(400, 'INVALID_PARAMETER', 'Missing required dns query parameter.');
    }
    if (entries.length > 1) {
      const duplicateDns = entries.filter(([key]) => key === 'dns').length > 1;
      throw new DohHttpError(
        400,
        duplicateDns ? 'DUPLICATE_PARAMETER' : 'INVALID_PARAMETER',
        duplicateDns
          ? 'Duplicate dns query parameter.'
          : 'Unexpected query parameters in DoH GET request.',
      );
    }
    const first = entries[0];
    if (first === undefined || first[0] !== 'dns') {
      throw new DohHttpError(400, 'INVALID_PARAMETER', 'Missing required dns query parameter.');
    }
    wire = decodeDnsBase64Url(first[1], maxQueryBytes);
  } else {
    if (url.search.length > 0) {
      throw new DohHttpError(
        400,
        'INVALID_PARAMETER',
        'Unexpected query parameters on DoH POST request.',
      );
    }
    const rawContentType = request.headers.get('Content-Type');
    const rawMedia = rawContentType?.split(';', 1)[0];
    const mediaType = rawMedia !== undefined ? toAsciiLowerCase(rawMedia.trim()) : undefined;
    if (mediaType !== DNS_MEDIA_TYPE) {
      throw new DohHttpError(
        415,
        'UNSUPPORTED_MEDIA_TYPE',
        'POST DoH requests require Content-Type: application/dns-message.',
      );
    }
    const contentLength = request.headers.get('Content-Length');
    if (contentLength !== null) {
      const trimmed = contentLength.trim();
      if (!/^\d+$/.test(trimmed)) {
        throw new DohHttpError(400, 'INVALID_HTTP', 'Invalid Content-Length header.');
      }
      if (Number(trimmed) > maxQueryBytes) {
        throw new DohHttpError(
          413,
          'PAYLOAD_TOO_LARGE',
          'DoH request payload exceeds the configured byte limit.',
        );
      }
    }
    const { signal, cleanup } = combineSignals(request.signal, options.signal);
    try {
      wire = await readBoundedBody(request.body, maxQueryBytes, signal);
    } finally {
      cleanup();
    }
  }

  const outFormat: DohFormat = wantsJsonOutput ? 'json' : 'wire';
  const info = validateQueryWire(wire, outFormat, allowBadEdnsVersion);
  return {
    wire,
    format: outFormat,
    query: info.parsed,
    isHead,
    ednsVersion: info.ednsVersion,
    hasClientEcs: info.hasClientEcs,
    clientEcsOptOut: info.clientEcsOptOut,
  };
}

/** Safely cancel an unread HTTP `Response` body stream without unhandled rejections. */
export function cancelDohBody(
  response: { readonly body?: ReadableStream<Uint8Array> | null | undefined } | null | undefined,
): void {
  if (!response?.body) return;
  try {
    void response.body.cancel().catch(() => {});
  } catch {
    // Best-effort cancellation.
  }
}

/**
 * Read a bounded DNS wire-format `Response` body (single pass, zero `Response.clone()`, default `<= 65535` bytes).
 * Rejects early on `Content-Length` overflow and cancels the stream immediately on limit violation or abort.
 */
export async function readDohResponse(
  response: Pick<Response, 'headers' | 'body'>,
  options: ReadDohResponseOptions = {},
): Promise<Uint8Array> {
  const maxBytes = options.maxBytes ?? MAX_DNS_WIRE_BYTES;
  if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_DNS_WIRE_BYTES) {
    throw new RangeError('maxBytes must be an integer in 1..65535.');
  }
  if (options.signal?.aborted) {
    cancelDohBody(response);
    throw abortErrorForSignal(options.signal);
  }
  const cl = response.headers.get('Content-Length');
  if (cl !== null) {
    const trimmed = cl.trim();
    if (/^\d+$/.test(trimmed)) {
      const declared = Number(trimmed);
      if (declared > maxBytes) {
        cancelDohBody(response);
        throw new RangeError(`DNS response exceeds ${maxBytes} bytes.`);
      }
      if (declared < MIN_DNS_WIRE_BYTES) {
        cancelDohBody(response);
        throw new RangeError(`DNS response must be at least ${MIN_DNS_WIRE_BYTES} bytes.`);
      }
    }
  }
  const bytes = await readBoundedBody(response.body, maxBytes, options.signal, 'response');
  if (bytes.byteLength < MIN_DNS_WIRE_BYTES) {
    throw new RangeError(`DNS response must be at least ${MIN_DNS_WIRE_BYTES} bytes.`);
  }
  return bytes;
}

/**
 * Construct an RFC 8484 wire or DNS-JSON `Response` from DNS response wire bytes.
 */
export function createDohResponse(
  wire: Bytes | DnsPacketView | DnsEditor,
  options: CreateDohResponseOptions = {},
): Response {
  const wireBytes = resolveWireBytes(wire);
  const format = options.format ?? 'wire';
  if (format !== 'wire' && format !== 'json') {
    throw new RangeError("DoH response format must be 'wire' or 'json'.");
  }
  const status = options.status ?? 200;
  if (!Number.isInteger(status) || status < 200 || status > 599) {
    throw new RangeError('HTTP status must be an integer in 200..599.');
  }

  const headers = new Headers(options.headers);
  headers.set('Content-Type', format === 'json' ? DNS_JSON_MEDIA_TYPE : DNS_MEDIA_TYPE);
  if (options.cacheControl !== undefined) {
    headers.set('Cache-Control', options.cacheControl);
  } else if (!headers.has('Cache-Control')) {
    headers.set('Cache-Control', 'no-store');
  }

  if (format === 'json') {
    const jsonBody = JSON.stringify(toDnsJson(wireBytes));
    if (options.isHead === true) {
      const byteLength = new TextEncoder().encode(jsonBody).byteLength;
      headers.set('Content-Length', String(byteLength));
      return new Response(null, { status, headers });
    }
    return new Response(jsonBody, { status, headers });
  }
  if (options.isHead === true) {
    headers.set('Content-Length', String(wireBytes.byteLength));
    return new Response(null, { status, headers });
  }
  return new Response(toBodyInit(wireBytes), { status, headers });
}

/**
 * Single-pass WASM DoH response wire sanitizer, DNSSEC `DO=0` stripper, EDNS/ECS privacy filter,
 * RFC 8467 block padder, and RFC 8484 §5.1 + RFC 2308 §5 `cacheTtl` calculator.
 */
export function sanitizeDohResponseWire(
  responseWire: Bytes | DnsPacketView | DnsEditor,
  queryWire: Bytes | DnsPacketView | DnsEditor,
  options?: SanitizeDohResponseOptions,
): SanitizedDohResponse {
  const rawResp = resolveWireBytes(responseWire);
  const rawQuery = resolveWireBytes(queryWire);
  const rawPad = options?.padBlockSize;
  let padBlock: number | undefined;
  if (rawPad !== undefined && rawPad !== null) {
    if (!Number.isInteger(rawPad) || rawPad < 0 || rawPad > MAX_DNS_WIRE_BYTES) {
      throw new RangeError('padBlockSize must be an integer in 0..65535.');
    }
    padBlock = rawPad > 0 ? rawPad : undefined;
  }
  try {
    const res = getWasm().sanitizeDohResponseWire(rawResp, rawQuery, padBlock) as {
      wire: Uint8Array;
      rcode: number;
      cacheTtl: number | null | undefined;
    };
    return {
      wire: res.wire,
      rcode: res.rcode,
      cacheTtl: res.cacheTtl ?? null,
    };
  } catch (error) {
    throw toError(error);
  }
}

function questionsEqual(a: readonly DnsQuestion[], b: readonly DnsQuestion[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const qa = a[i];
    const qb = b[i];
    if (qa === undefined || qb === undefined) return false;
    if (
      qa.rtype !== qb.rtype ||
      qa.class !== qb.class ||
      normalizeDomainName(qa.name) !== normalizeDomainName(qb.name)
    ) {
      return false;
    }
  }
  return true;
}

/**
 * Align a DNS response envelope to the original client query, enforce DNSSEC signature safety
 * when the question differed, and encode bounded wire bytes verified against `originalWire`.
 */
export function finalizeResponse(
  response: DnsMessage,
  originalQuery: DnsMessage,
  originalWire: Bytes | DnsPacketView | DnsEditor,
  options: FinalizeResponseOptions = {},
): Uint8Array {
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (
    !Number.isInteger(maxResponseBytes) ||
    maxResponseBytes < 1 ||
    maxResponseBytes > MAX_DNS_WIRE_BYTES
  ) {
    throw new RangeError('maxResponseBytes must be an integer in 1..65535.');
  }

  const questionDiffered = !questionsEqual(response.questions, originalQuery.questions);
  let flags =
    (response.flags & ~(FLAGS.RD | FLAGS.CD)) | (originalQuery.flags & (FLAGS.RD | FLAGS.CD));
  if (questionDiffered) {
    flags &= ~FLAGS.AD;
  }

  const output: DnsMessage = {
    id: originalQuery.id,
    flags,
    questions: originalQuery.questions.map((q) => ({
      name: q.name,
      rtype: q.rtype,
      class: q.class,
    })),
    answers: questionDiffered
      ? response.answers.filter((rr) => rr.rtype !== TYPES.RRSIG)
      : response.answers,
    authority: questionDiffered
      ? response.authority.filter((rr) => rr.rtype !== TYPES.RRSIG)
      : response.authority,
    additional: questionDiffered
      ? response.additional.filter((rr) => rr.rtype !== TYPES.RRSIG)
      : response.additional,
  };

  const encodeOptions: EncodeOptions = {
    stripAuth: options.stripAuth ?? true,
    ...(options.invalidateRrsets !== undefined && options.invalidateRrsets.length > 0
      ? { invalidateRrsets: options.invalidateRrsets }
      : {}),
    ...(options.padBlockSize !== undefined ? { padBlockSize: options.padBlockSize } : {}),
    ...(options.padUdpPayloadSize !== undefined
      ? { padUdpPayloadSize: options.padUdpPayloadSize }
      : {}),
  };

  const wire = encode.response(output, originalWire, maxResponseBytes, encodeOptions);
  if (wire === null) {
    throw new RangeError(`Finalized DNS response exceeds maximum size of ${maxResponseBytes} bytes.`);
  }
  return wire;
}

function applyCorsHeader(headers: Headers, cors: boolean): Headers {
  if (cors && !headers.has('Access-Control-Allow-Origin')) {
    headers.set('Access-Control-Allow-Origin', '*');
  }
  return headers;
}

function defaultPlainErrorResponse(
  status: number,
  message: string,
  baseHeaders?: HeadersInit | undefined,
  cors: boolean = false,
  isHead: boolean = false,
  extraAllow?: string | undefined,
): Response {
  const headers = applyCorsHeader(new Headers(baseHeaders), cors);
  headers.set('Cache-Control', 'no-store');
  headers.set('Content-Type', 'text/plain; charset=utf-8');
  if (extraAllow !== undefined && !headers.has('Allow')) {
    headers.set('Allow', extraAllow);
  }
  if (isHead) {
    const byteLength = new TextEncoder().encode(message).byteLength;
    headers.set('Content-Length', String(byteLength));
    return new Response(null, { status, headers });
  }
  return new Response(message, { status, headers });
}

function defaultDohHttpErrorResponse(
  error: DohHttpError,
  baseHeaders?: HeadersInit | undefined,
  cors: boolean = false,
  isHead: boolean = false,
): Response {
  let allowHeader: string | undefined;
  if (error.status === 405) {
    const allow = error.format === 'json' ? 'GET, HEAD' : 'GET, HEAD, POST';
    allowHeader = cors ? `${allow}, OPTIONS` : allow;
  }
  return defaultPlainErrorResponse(
    error.status,
    error.message,
    baseHeaders,
    cors,
    isHead,
    allowHeader,
  );
}

function mergeHeaders(
  baseHeaders?: HeadersInit | undefined,
  overrideHeaders?: HeadersInit | undefined,
  cors: boolean = false,
): Headers | undefined {
  if (baseHeaders === undefined && overrideHeaders === undefined && !cors) return undefined;
  const merged = new Headers(baseHeaders);
  if (overrideHeaders !== undefined) {
    const extra = new Headers(overrideHeaders);
    extra.forEach((v, k) => merged.set(k, v));
  }
  return applyCorsHeader(merged, cors);
}

/**
 * High-level Fetch handler for RFC 8484 DoH + Google/Cloudflare DNS-JSON endpoints.
 *
 * Parses GET/HEAD (`?dns=` or `?name=`), POST (`application/dns-message`), negotiates `Accept`,
 * passes a rich `DohContext` to `handler`, and serializes `Uint8Array`, `DnsMessage`, or `Response` results.
 */
export async function serveDoh(
  request: Request,
  handler: (ctx: DohContext) => DohHandlerResult | Promise<DohHandlerResult>,
  options: ServeDohOptions = {},
): Promise<Response> {
  const cors = options.cors === true;
  if (cors && request.method === 'OPTIONS') {
    const preflightHeaders = applyCorsHeader(new Headers(options.headers), true);
    if (!preflightHeaders.has('Access-Control-Allow-Methods')) {
      preflightHeaders.set('Access-Control-Allow-Methods', 'GET, HEAD, POST, OPTIONS');
    }
    if (!preflightHeaders.has('Access-Control-Allow-Headers')) {
      preflightHeaders.set('Access-Control-Allow-Headers', 'Content-Type, Accept');
    }
    if (!preflightHeaders.has('Access-Control-Max-Age')) {
      preflightHeaders.set('Access-Control-Max-Age', '86400');
    }
    return new Response(null, { status: 204, headers: preflightHeaders });
  }

  let parsed: ParsedDohRequest;
  try {
    parsed = await parseDohRequest(request, {
      maxQueryBytes: options.maxQueryBytes,
      allowJson: options.allowJson ?? true,
      negotiateResponseFormat: options.negotiateResponseFormat ?? true,
      randomizeJsonId: options.randomizeJsonId ?? true,
      allowBadEdnsVersion: options.allowBadEdnsVersion,
      signal: options.signal,
    });
  } catch (error) {
    if (options.onError !== undefined) {
      const custom = await options.onError(error, request);
      if (cors && !custom.headers.has('Access-Control-Allow-Origin')) {
        const h = applyCorsHeader(new Headers(custom.headers), true);
        return new Response(custom.body, {
          status: custom.status,
          statusText: custom.statusText,
          headers: h,
        });
      }
      return custom;
    }
    if (error instanceof DohHttpError) {
      return defaultDohHttpErrorResponse(
        error,
        options.headers,
        cors,
        options.isHead ?? request.method === 'HEAD',
      );
    }
    throw error;
  }

  const effectiveIsHead = options.isHead ?? parsed.isHead === true;
  const q0 = parsed.query.questions[0]!;
  const ctx: DohContext = {
    request,
    wire: parsed.wire,
    format: parsed.format,
    query: parsed.query,
    name: normalizeDomainName(q0.name),
    rtype: q0.rtype,
    typeName: typeName(q0.rtype),
    hasEdns: parsed.ednsVersion !== null,
    isHead: effectiveIsHead,
    ednsVersion: parsed.ednsVersion,
    hasClientEcs: parsed.hasClientEcs,
    clientEcsOptOut: parsed.clientEcsOptOut,
    prepare(prepOptions?: PrepareQueryOptions): Uint8Array {
      return query.prepare(parsed.wire, prepOptions);
    },
  };

  try {
    const result = await handler(ctx);

    if (result instanceof Response) {
      if (!cors && !effectiveIsHead) {
        return result;
      }
      const h = applyCorsHeader(new Headers(result.headers), cors);
      if (effectiveIsHead && result.body !== null) {
        cancelDohBody(result);
        return new Response(null, {
          status: result.status,
          statusText: result.statusText,
          headers: h,
        });
      }
      return cors !== result.headers.has('Access-Control-Allow-Origin')
        ? new Response(result.body, {
            status: result.status,
            statusText: result.statusText,
            headers: h,
          })
        : result;
    }

    const finalizeMessages = options.finalizeMessages ?? true;

    if (result instanceof Uint8Array) {
      return createDohResponse(result, {
        format: parsed.format,
        cacheControl: options.cacheControl,
        headers: mergeHeaders(options.headers, undefined, cors),
        isHead: effectiveIsHead,
      });
    }

    if (isDnsMessage(result)) {
      const wire = finalizeMessages
        ? finalizeResponse(result, parsed.query, parsed.wire, {
            maxResponseBytes: options.maxResponseBytes,
          })
        : encode(result);
      return createDohResponse(wire, {
        format: parsed.format,
        cacheControl: options.cacheControl,
        headers: mergeHeaders(options.headers, undefined, cors),
        isHead: effectiveIsHead,
      });
    }

    let wire: Uint8Array;
    if (isDnsMessage(result.wire)) {
      wire = finalizeMessages
        ? finalizeResponse(result.wire, parsed.query, parsed.wire, {
            maxResponseBytes: options.maxResponseBytes,
            stripAuth: result.stripAuth,
            invalidateRrsets: result.invalidateRrsets,
            padBlockSize: result.padBlockSize,
          })
        : encode(result.wire, {
            stripAuth: result.stripAuth,
            invalidateRrsets: result.invalidateRrsets,
            padBlockSize: result.padBlockSize,
          });
    } else {
      wire =
        result.padBlockSize !== undefined ? pad(result.wire, result.padBlockSize) : result.wire;
    }

    return createDohResponse(wire, {
      format: parsed.format,
      status: result.status,
      cacheControl: result.cacheControl ?? options.cacheControl,
      headers: mergeHeaders(options.headers, result.headers, cors),
      isHead: effectiveIsHead,
    });
  } catch (error) {
    if (options.onError !== undefined) {
      const custom = await options.onError(error, request);
      if (cors && !custom.headers.has('Access-Control-Allow-Origin')) {
        const h = applyCorsHeader(new Headers(custom.headers), true);
        return new Response(custom.body, {
          status: custom.status,
          statusText: custom.statusText,
          headers: h,
        });
      }
      return custom;
    }
    if (error instanceof DohHttpError) {
      return defaultDohHttpErrorResponse(error, options.headers, cors, effectiveIsHead);
    }
    return defaultPlainErrorResponse(
      500,
      'Internal Server Error',
      options.headers,
      cors,
      effectiveIsHead,
    );
  }
}

/** Cohesive RFC 8484 DoH + DNS-JSON toolkit (`doh.*`). */
export const doh = Object.freeze({
  MEDIA_TYPE: DNS_MEDIA_TYPE,
  JSON_MEDIA_TYPE: DNS_JSON_MEDIA_TYPE,
  serve: serveDoh,
  request: createDohRequest,
  parse: parseDohRequest,
  read: readDohResponse,
  cancel: cancelDohBody,
  response: createDohResponse,
  finalize: finalizeResponse,
  sanitizeResponse: sanitizeDohResponseWire,
  encodeBase64Url: encodeDnsBase64Url,
  decodeBase64Url: decodeDnsBase64Url,
  toJson: toDnsJson,
});
