import { getWasm } from './binding.js';
import type {
  BuildErrorResponseOptions,
  BuildIpResponseOptions,
  BuildQueryOptions,
  BuildResponseOptions,
  Bytes,
  DecodedEcs,
  DecodedEde,
  DnsJson,
  DnsMessage,
  DnsQuestion,
  DnsRecord,
  Ecs,
  Ede,
  Edns,
  EdnsCookie,
  EdnsInput,
  EncodeOptions,
  ExtractedIp,
  MessageSection,
  ParsedMessage,
  ParseOptions,
  PrepareQueryWireOptions,
  Rdata,
  RecordFilter,
  RewriteQueryInput,
  ServiceBinding,
  SvcParamDecodedMap,
  SvcParamInputMap,
  TcpKeepalive,
  Validation,
} from './types.js';

export const FLAGS = Object.freeze({
  QR: 0x8000,
  AA: 0x0400,
  TC: 0x0200,
  RD: 0x0100,
  RA: 0x0080,
  AD: 0x0020,
  CD: 0x0010,
} as const);

export const TYPES = Object.freeze({
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  SIG: 24,
  AAAA: 28,
  SRV: 33,
  DNAME: 39,
  OPT: 41,
  DS: 43,
  RRSIG: 46,
  NSEC: 47,
  DNSKEY: 48,
  NSEC3: 50,
  TLSA: 52,
  SVCB: 64,
  HTTPS: 65,
  TSIG: 250,
  ANY: 255,
  CAA: 257,
} as const);

export const EDNS_OPTIONS = Object.freeze({
  ECS: 8,
  COOKIE: 10,
  TCP_KEEPALIVE: 11,
  PADDING: 12,
  EDE: 15,
} as const);

export const SVC_PARAMS = Object.freeze({
  MANDATORY: 0,
  ALPN: 1,
  NO_DEFAULT_ALPN: 2,
  PORT: 3,
  IPV4HINT: 4,
  ECH: 5,
  IPV6HINT: 6,
  DOHPATH: 7,
  OHTTP: 8,
  TLS_SUPPORTED_GROUPS: 9,
} as const);

const SECTIONS: readonly MessageSection[] = ['answers', 'authority', 'additional'];
const EMPTY_OPTIONS_JSON = '{}';
const DEFAULT_RESPONSE_OPTIONS_JSON = '{"strip_message_authentication":true}';

function integer(value: unknown, max: number, label: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > max) {
    throw new RangeError(`${label} must be an integer in 0..${max}`);
  }
  return value;
}

function u16(value: unknown, label: string): number {
  return integer(value, 65535, label);
}

function u32(value: unknown, label: string): number {
  return integer(value, 0xffffffff, label);
}

function isBinaryView(value: unknown): value is ArrayBuffer | ArrayBufferView {
  return value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

function toBytes(value: Bytes): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      integer(value[i], 255, 'byte');
    }
    return Uint8Array.from(value);
  }
  throw new TypeError('expected an ArrayBuffer, byte view or byte array');
}

function toError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

function rdataHasBinaryView(rdata: Rdata): boolean {
  const rec = rdata as Record<string, unknown>;
  if ('Raw' in rec) return isBinaryView(rec.Raw);
  if ('Opt' in rec) {
    const opts = (rec.Opt as { options?: ReadonlyArray<{ data?: unknown }> } | undefined)?.options;
    if (!opts) return false;
    for (let i = 0; i < opts.length; i++) {
      if (isBinaryView(opts[i]!.data)) return true;
    }
    return false;
  }
  if ('Svcb' in rec || 'Https' in rec) {
    const svc = (rec.Svcb ?? rec.Https) as
      | { params?: ReadonlyArray<{ data?: unknown }> }
      | undefined;
    const params = svc?.params;
    if (!params) return false;
    for (let i = 0; i < params.length; i++) {
      if (isBinaryView(params[i]!.data)) return true;
    }
    return false;
  }
  if ('Sshfp' in rec) return isBinaryView((rec.Sshfp as { fingerprint?: unknown })?.fingerprint);
  if ('Ipseckey' in rec) return isBinaryView((rec.Ipseckey as { key?: unknown })?.key);
  if ('Tlsa' in rec) return isBinaryView((rec.Tlsa as { data?: unknown })?.data);
  if ('Openpgpkey' in rec) return isBinaryView((rec.Openpgpkey as { key?: unknown })?.key);
  if ('Zonemd' in rec) return isBinaryView((rec.Zonemd as { digest?: unknown })?.digest);
  if ('Caa' in rec) return isBinaryView((rec.Caa as { value?: unknown })?.value);
  return false;
}

function sectionHasBinaryView(records: readonly DnsRecord[] | undefined): boolean {
  if (!records) return false;
  for (let i = 0; i < records.length; i++) {
    const rdata = records[i]!.rdata;
    if (rdata && rdataHasBinaryView(rdata)) return true;
  }
  return false;
}

function messageHasBinaryView(msg: DnsMessage): boolean {
  return (
    sectionHasBinaryView(msg.answers) ||
    sectionHasBinaryView(msg.authority) ||
    sectionHasBinaryView(msg.additional)
  );
}

function normalizeBinaryViews(value: unknown): unknown {
  if (isBinaryView(value)) return Array.from(toBytes(value));
  if (Array.isArray(value)) {
    let changed = false;
    const out = new Array<unknown>(value.length);
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      const next =
        isBinaryView(item) || (typeof item === 'object' && item !== null)
          ? normalizeBinaryViews(item)
          : item;
      if (next !== item) changed = true;
      out[i] = next;
    }
    return changed ? out : value;
  }
  if (typeof value === 'object' && value !== null) {
    const src = value as Record<string, unknown>;
    let out: Record<string, unknown> | undefined;
    for (const key in src) {
      const item = src[key];
      const next =
        isBinaryView(item) || (typeof item === 'object' && item !== null)
          ? normalizeBinaryViews(item)
          : item;
      if (next !== item) {
        if (out === undefined) out = { ...src };
        out[key] = next;
      }
    }
    return out ?? value;
  }
  return value;
}

/** Serialize a `DnsMessage` on V8's fast-path `JSON.stringify` (zero allocations when no typed-array views exist). */
function serializeMessage(msg: DnsMessage): string {
  return messageHasBinaryView(msg)
    ? JSON.stringify(normalizeBinaryViews(msg))
    : JSON.stringify(msg);
}

function serializeRdata(value: Rdata): string {
  return value && typeof value === 'object' && rdataHasBinaryView(value)
    ? JSON.stringify(normalizeBinaryViews(value))
    : JSON.stringify(value);
}

function serializeCookie(value: EdnsCookie): string {
  if (!isBinaryView(value.client) && (value.server === undefined || !isBinaryView(value.server))) {
    return JSON.stringify(value);
  }
  return JSON.stringify(
    value.server === undefined
      ? { client: Array.from(toBytes(value.client)) }
      : {
          client: Array.from(toBytes(value.client)),
          server: Array.from(toBytes(value.server)),
        },
  );
}

function serializeSvcParamValue(key: number, value: unknown): string {
  if (key === 1 && Array.isArray(value)) {
    let hasView = false;
    for (let i = 0; i < value.length; i++) {
      if (isBinaryView(value[i])) {
        hasView = true;
        break;
      }
    }
    if (!hasView) return JSON.stringify(value);
    const out = new Array<unknown>(value.length);
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      out[i] = isBinaryView(item) ? Array.from(toBytes(item)) : item;
    }
    return JSON.stringify(out);
  }
  if (isBinaryView(value)) {
    return JSON.stringify(Array.from(toBytes(value)));
  }
  return JSON.stringify(value);
}

function resolveRtype(rtype: number | string): number {
  if (typeof rtype === 'string') return typeCode(rtype);
  return u16(rtype, 'rtype');
}

function isDnsMessage(value: unknown): value is DnsMessage {
  return (
    typeof value === 'object' &&
    value !== null &&
    Array.isArray((value as DnsMessage).questions)
  );
}

function attachHeaderFields(message: DnsMessage): ParsedMessage {
  const out = message as DnsMessage & {
    is_response: boolean;
    opcode: number;
    rcode: number;
    truncated: boolean;
  };
  const f = out.flags;
  out.is_response = (f & FLAGS.QR) !== 0;
  out.opcode = (f >>> 11) & 15;
  out.rcode = f & 15;
  out.truncated = (f & FLAGS.TC) !== 0;
  return out;
}

/** Normalize a DNS domain name for case-insensitive canonical comparison (ASCII lowercase, strips unescaped trailing `.`, preserves root `.`). */
export function normalizeDomainName(name: string): string {
  if (typeof name !== 'string') {
    throw new TypeError('domain name must be a string');
  }
  const len = name.length;
  if (len === 0) return '.';
  if (len === 1 && name.charCodeAt(0) === 46) return '.';

  let end = len;
  if (name.charCodeAt(len - 1) === 46) {
    let backslashes = 0;
    for (let i = len - 2; i >= 0 && name.charCodeAt(i) === 92; i--) {
      backslashes++;
    }
    if ((backslashes & 1) === 0) {
      end = len - 1;
      if (end === 0) return '.';
    }
  }

  let hasUpper = false;
  for (let i = 0; i < end; i++) {
    const c = name.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      hasUpper = true;
      break;
    }
  }

  if (!hasUpper) {
    return end === len ? name : name.slice(0, end);
  }

  let out = '';
  let start = 0;
  for (let i = 0; i < end; i++) {
    const c = name.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      if (i > start) out += name.slice(start, i);
      out += String.fromCharCode(c + 32);
      start = i + 1;
    }
  }
  if (start < end) out += name.slice(start, end);
  return out;
}

/** Create a new plain `DnsMessage` with empty defaults. */
export function createMessage(options: Partial<DnsMessage> = {}): DnsMessage {
  return {
    id: options.id ?? 0,
    flags: options.flags ?? 0,
    questions: options.questions ?? [],
    answers: options.answers ?? [],
    authority: options.authority ?? [],
    additional: options.additional ?? [],
  };
}

/** Parse a DNS wire-format message into a structured `ParsedMessage`. */
export function parseMessage(wire: Bytes, options?: ParseOptions): ParsedMessage {
  const raw = toBytes(wire);
  const includeDisplay = options?.includeDisplay === true;
  let jsonStr: string;
  try {
    jsonStr = getWasm().parseMessageJson(raw, includeDisplay);
  } catch (error) {
    throw toError(error);
  }
  return attachHeaderFields(JSON.parse(jsonStr) as DnsMessage);
}

/** Encode a `DnsMessage` into DNS wire format in a single pass. */
export function encodeMessage(msg: DnsMessage, options?: EncodeOptions): Uint8Array {
  const input = serializeMessage(msg);
  const encodedOptions = options === undefined ? EMPTY_OPTIONS_JSON : JSON.stringify(options);
  try {
    return getWasm().encodeMessageJson(input, encodedOptions);
  } catch (error) {
    throw toError(error);
  }
}

/**
 * Encode a response, enforce `maxBytes`, and verify query identity on wire.
 * Defaults to `{ strip_message_authentication: true }` when `options` is omitted.
 * Returns `null` if the encoded wire size exceeds `maxBytes`.
 */
export function encodeResponse(
  msg: DnsMessage,
  query: Bytes,
  maxBytes: number,
  options?: EncodeOptions,
): Uint8Array | null {
  u32(maxBytes, 'maximum response bytes');
  const input = serializeMessage(msg);
  const original = toBytes(query);
  const encodedOptions =
    options === undefined ? DEFAULT_RESPONSE_OPTIONS_JSON : JSON.stringify(options);
  try {
    return getWasm().encodeResponseJson(input, original, maxBytes, encodedOptions);
  } catch (error) {
    if (error === null) return null;
    throw toError(error);
  }
}

/** Build a DNS query wire packet directly without intermediate JSON serialization. */
export function buildQuery(
  name: string,
  rtype: number | string = TYPES.A,
  id = 0,
  options?: BuildQueryOptions,
): Uint8Array {
  if (typeof name !== 'string') throw new TypeError('name must be a string');
  const resolvedType = resolveRtype(rtype);
  u16(id, 'id');
  const flags = u16(options?.flags ?? FLAGS.RD, 'flags');
  const qclass = u16(options?.class ?? 1, 'class');
  try {
    return getWasm().buildQuery(name, resolvedType, id, flags, qclass);
  } catch (error) {
    throw toError(error);
  }
}

/** Build a DNS response wire packet echoing query ID, questions, opcode, RD, and CD flags. */
export function buildResponse(
  query: Bytes | DnsMessage,
  options: BuildResponseOptions = {},
): Uint8Array {
  const q = isDnsMessage(query) ? query : parseMessage(query);
  const { rcode, udp_payload_size, id, flags, questions, answers, authority, additional } = options;
  const message = createMessage({
    id: id ?? q.id,
    flags: flags ?? ((q.flags & 0x7910) | FLAGS.QR),
    questions: questions ?? q.questions.map((v) => ({ ...v })),
    answers: answers ?? [],
    authority: authority ?? [],
    additional: additional ?? [],
  });
  if (rcode !== undefined) {
    setRcode(message, rcode, udp_payload_size);
  }
  return encodeMessage(message);
}

/** Decode raw RDATA bytes for a given RR type into structured `Rdata`. */
export function decodeRdata(rtype: number | string, bytes: Bytes): Rdata {
  const resolved = resolveRtype(rtype);
  const raw = toBytes(bytes);
  try {
    return JSON.parse(getWasm().decodeRdataJson(resolved, raw)) as Rdata;
  } catch (error) {
    throw toError(error);
  }
}

/** Encode structured `Rdata` for a given RR type into raw wire RDATA bytes. */
export function encodeRdata(rtype: number | string, value: Rdata): Uint8Array {
  const resolved = resolveRtype(rtype);
  const encoded = serializeRdata(value);
  try {
    return getWasm().encodeRdataJson(resolved, encoded);
  } catch (error) {
    throw toError(error);
  }
}

/** Fast zero-copy structural wire validation of a DNS message. */
export function validateMessage(wire: Bytes): Validation {
  const raw = toBytes(wire);
  try {
    return JSON.parse(getWasm().validateMessageJson(raw)) as Validation;
  } catch (error) {
    throw toError(error);
  }
}

/** Validate a DNS response wire message and verify QR, ID, opcode, and questions match `query`. */
export function matchResponse(response: Bytes, query: Bytes): Validation {
  const rawResp = toBytes(response);
  const rawQuery = toBytes(query);
  try {
    return JSON.parse(getWasm().matchResponseJson(rawResp, rawQuery)) as Validation;
  } catch (error) {
    throw toError(error);
  }
}

/** Fast zero-copy extraction of A/AAAA records from the Answer section. */
export function extractIps(wire: Bytes, rtype?: number | string): ExtractedIp[] {
  const raw = toBytes(wire);
  const resolved = rtype === undefined ? undefined : resolveRtype(rtype);
  try {
    const output =
      resolved === undefined
        ? getWasm().extractIpsJson(raw)
        : getWasm().extractIpsJson(raw, resolved);
    return JSON.parse(output) as ExtractedIp[];
  } catch (error) {
    throw toError(error);
  }
}

/** Convert a DNS wire message directly into Google/Cloudflare DNS-JSON format. */
export function toDnsJson(wire: Bytes): DnsJson {
  const raw = toBytes(wire);
  try {
    return JSON.parse(getWasm().toDnsJson(raw)) as DnsJson;
  } catch (error) {
    throw toError(error);
  }
}

/** Resolve a DNS record type mnemonic (e.g. `'HTTPS'`, `'TYPE65280'`) to its numeric type code. */
export function typeCode(name: string): number {
  if (typeof name !== 'string') throw new TypeError('type name must be a string');
  let hasLower = false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c >= 97 && c <= 122) {
      hasLower = true;
      break;
    }
  }
  let normalized = name;
  if (hasLower) {
    let out = '';
    let start = 0;
    for (let i = 0; i < name.length; i++) {
      const c = name.charCodeAt(i);
      if (c >= 97 && c <= 122) {
        if (i > start) out += name.slice(start, i);
        out += String.fromCharCode(c - 32);
        start = i + 1;
      }
    }
    if (start < name.length) out += name.slice(start);
    normalized = out;
  }
  try {
    return getWasm().typeCode(normalized);
  } catch (error) {
    throw toError(error);
  }
}

/** Convert a numeric DNS record type code to its mnemonic string (e.g. `65 -> 'HTTPS'`). */
export function typeName(code: number): string {
  const validated = u16(code, 'rtype');
  try {
    return getWasm().typeName(validated);
  } catch (error) {
    throw toError(error);
  }
}

/**
 * Parse an IPv4 or IPv6 literal string (including compressed and embedded-IPv4 notations)
 * into raw 4-byte or 16-byte network-order octets via Rust `core::net::IpAddr`, or `null` if invalid.
 */
export function parseIpBytes(ip: string): Uint8Array | null {
  if (typeof ip !== 'string') return null;
  const parsed = getWasm().parseIpBytes(ip);
  return parsed ?? null;
}

/**
 * Return `true` if `ip` is a valid globally routable public IPv4 or IPv6 unicast address
 * suitable for RFC 7871 EDNS Client Subnet (ECS) forwarding.
 */
export function isPublicIp(ip: string): boolean {
  if (typeof ip !== 'string') return false;
  return getWasm().isPublicIp(ip);
}

/**
 * Zero-JSON `wire -> wire` upstream query preparation:
 * Ensures EDNS(0) (`udpPayloadSize` default 4096, `DO` bit default `true`), injects masked
 * public ECS when `clientIp` is globally routable and no ECS option is present, and optionally
 * prefixes the RFC 1035 2-byte TCP length header via `domain::base::StreamTarget`.
 */
export function prepareQueryWire(queryWire: Bytes, options: PrepareQueryWireOptions = {}): Uint8Array {
  const raw = toBytes(queryWire);
  const ipv4Prefix = integer(options.ipv4Prefix ?? 24, 32, 'ipv4Prefix');
  const ipv6Prefix = integer(options.ipv6Prefix ?? 56, 128, 'ipv6Prefix');
  const udpPayloadSize = u16(options.udpPayloadSize ?? 4096, 'udpPayloadSize');
  const dnssecOk = options.dnssecOk ?? true;
  const tcpFramed = options.tcpFramed === true;
  const clientIp = typeof options.clientIp === 'string' ? options.clientIp : undefined;
  try {
    return getWasm().prepareQueryWire(
      raw,
      clientIp,
      ipv4Prefix,
      ipv6Prefix,
      udpPayloadSize,
      dnssecOk,
      tcpFramed,
    );
  } catch (error) {
    throw toError(error);
  }
}

/**
 * Zero-JSON `wire -> wire` DNS error response builder (`SERVFAIL`, `NXDOMAIN`, `REFUSED`, etc.)
 * with optional RFC 8914 Extended DNS Error (`EDE`) and graceful 12-byte header fallback.
 */
export function buildErrorResponse(
  queryWire: Bytes,
  options: BuildErrorResponseOptions = {},
): Uint8Array {
  const raw = toBytes(queryWire);
  const rcode = integer(options.rcode ?? 2, 4095, 'rcode');
  const edeCode = options.edeCode === undefined ? undefined : u16(options.edeCode, 'edeCode');
  const edeText = options.edeText;
  const udpPayloadSize = u16(options.udpPayloadSize ?? 4096, 'udpPayloadSize');
  const requireClientOpt = options.requireClientOptForEde ?? true;
  try {
    return getWasm().buildErrorResponseWire(
      raw,
      rcode,
      edeCode,
      edeText,
      udpPayloadSize,
      requireClientOpt,
    );
  } catch (error) {
    throw toError(error);
  }
}

/**
 * Zero-JSON `wire -> wire` `A` / `AAAA` response builder with `StaticCompressor` owner-name pointer compression.
 * Accepts IP strings or raw 4-byte / 16-byte byte views (or an empty array for `NODATA` / `NXDOMAIN`).
 */
export function buildIpResponse(
  queryWire: Bytes,
  ips: readonly (string | Bytes)[],
  options: BuildIpResponseOptions = {},
): Uint8Array {
  const rawQuery = toBytes(queryWire);
  const ttl = u32(options.ttl ?? 60, 'ttl');
  const rcode = integer(options.rcode ?? 0, 4095, 'rcode');

  const byteList: Uint8Array[] = [];
  for (let i = 0; i < ips.length; i++) {
    const item = ips[i]!;
    if (typeof item === 'string') {
      const parsed = parseIpBytes(item);
      if (!parsed) throw new TypeError(`Invalid IP address literal: ${item}`);
      byteList.push(parsed);
    } else {
      byteList.push(toBytes(item));
    }
  }

  const inferredType =
    options.rtype !== undefined
      ? resolveRtype(options.rtype)
      : byteList[0]?.byteLength === 16
        ? TYPES.AAAA
        : TYPES.A;
  const stride = inferredType === TYPES.AAAA ? 16 : 4;
  const packed = new Uint8Array(byteList.length * stride);
  let offset = 0;
  for (let i = 0; i < byteList.length; i++) {
    const b = byteList[i]!;
    if (b.byteLength !== stride) {
      throw new RangeError(`Expected ${stride}-byte IP octets for rtype ${inferredType}, got ${b.byteLength}`);
    }
    packed.set(b, offset);
    offset += stride;
  }

  try {
    return getWasm().buildIpResponseWire(rawQuery, inferredType, packed, ttl, rcode);
  } catch (error) {
    throw toError(error);
  }
}

/** Single-pass RFC 8467 EDNS(0) block padding directly on wire bytes without JSON roundtrips. */
export function padMessageWire(
  wire: Bytes,
  blockSize?: number,
  udpPayloadSize?: number,
): Uint8Array {
  const raw = toBytes(wire);
  if (blockSize !== undefined) {
    if (!Number.isInteger(blockSize) || blockSize < 1 || blockSize > 65535) {
      throw new RangeError('blockSize must be an integer in 1..65535');
    }
  }
  const validatedPayload =
    udpPayloadSize === undefined ? undefined : u16(udpPayloadSize, 'udpPayloadSize');
  try {
    return getWasm().padMessageWire(raw, blockSize, validatedPayload);
  } catch (error) {
    throw toError(error);
  }
}

// ---------------------------------------------------------------------------
// EDNS(0) helpers
// ---------------------------------------------------------------------------

interface OptRecord extends DnsRecord {
  rdata: { Opt: { options: Array<{ code: number; data: number[] | Uint8Array }> } };
}

function optRecord(message: DnsMessage): OptRecord | undefined {
  let found: DnsRecord | undefined;
  const additional = message.additional;
  for (let i = 0; i < additional.length; i++) {
    const rr = additional[i]!;
    if (rr.rtype === TYPES.OPT) {
      if (found !== undefined) throw new Error('multiple OPT records');
      found = rr;
    }
  }
  if (found !== undefined) {
    if (!found.rdata || !('Opt' in found.rdata)) {
      throw new Error('expected parsed Opt RDATA; decode raw RDATA first');
    }
    return found as OptRecord;
  }
  return undefined;
}

/** Read parsed EDNS(0) metadata and options from a message's OPT record, or `null` if absent. */
export function getEdns(message: DnsMessage): Edns | null {
  const rr = optRecord(message);
  if (!rr) return null;
  return {
    udp_payload_size: rr.class,
    extended_rcode: rr.ttl >>> 24,
    version: (rr.ttl >>> 16) & 255,
    flags: rr.ttl & 65535,
    options: rr.rdata.Opt.options,
  };
}

/** Create or update the EDNS(0) OPT record on `message`. `udp_payload_size` is required when creating OPT. */
export function setEdns<T extends DnsMessage>(message: T, value: EdnsInput): T {
  const old = optRecord(message);
  if (!old && value.udp_payload_size === undefined) {
    throw new Error('udp_payload_size is required when creating OPT');
  }
  const current = getEdns(message) ?? {
    udp_payload_size: 0,
    extended_rcode: 0,
    version: 0,
    flags: 0,
    options: [],
  };
  const payload = u16(value.udp_payload_size ?? old?.class, 'udp_payload_size');
  const ext = integer(value.extended_rcode ?? current.extended_rcode, 255, 'extended_rcode');
  const version = integer(value.version ?? current.version, 255, 'version');
  const flags = u16(value.flags ?? current.flags, 'EDNS flags');
  const options =
    value.options === undefined
      ? current.options
      : value.options.map((v) => ({
          code: u16(v.code, 'option code'),
          data: Array.from(toBytes(v.data)),
        }));
  const rr: DnsRecord = {
    name: '.',
    rtype: TYPES.OPT,
    class: payload,
    ttl: ((ext << 24) | (version << 16) | flags) >>> 0,
    rdata: { Opt: { options } },
  };
  if (old) {
    const idx = message.additional.indexOf(old);
    message.additional[idx] = rr;
  } else {
    message.additional.push(rr);
  }
  return message;
}

/** Remove any EDNS(0) OPT record from `message.additional`. */
export function removeEdns<T extends DnsMessage>(message: T): T {
  message.additional = message.additional.filter((r) => r.rtype !== TYPES.OPT);
  return message;
}

/** Get the raw payload bytes of an EDNS option by code, or `null` if not present. */
export function getEdnsOption(message: DnsMessage, code: number): Uint8Array | null {
  u16(code, 'option code');
  const item = getEdns(message)?.options.find((v) => v.code === code);
  return item ? toBytes(item.data) : null;
}

/** Set (or replace) an EDNS option on an existing OPT record. */
export function setEdnsOption<T extends DnsMessage>(
  message: T,
  code: number,
  data: Bytes,
): T {
  const rr = optRecord(message);
  if (!rr) throw new Error('create OPT explicitly with setEdns first');
  u16(code, 'option code');
  const option = { code, data: Array.from(toBytes(data)) };
  rr.rdata.Opt.options = [...rr.rdata.Opt.options.filter((v) => v.code !== code), option];
  return message;
}

/** Remove all occurrences of an EDNS option by code from `message`. */
export function removeEdnsOption<T extends DnsMessage>(message: T, code: number): T {
  u16(code, 'option code');
  const rr = optRecord(message);
  if (rr) {
    rr.rdata.Opt.options = rr.rdata.Opt.options.filter((v) => v.code !== code);
  }
  return message;
}

export function encodeEcs(value: Ecs): Uint8Array {
  try {
    return getWasm().encodeEcsJson(JSON.stringify(value));
  } catch (error) {
    throw toError(error);
  }
}

export function decodeEcs(value: Bytes): DecodedEcs {
  const raw = toBytes(value);
  try {
    return JSON.parse(getWasm().decodeEcsJson(raw)) as DecodedEcs;
  } catch (error) {
    throw toError(error);
  }
}

export function getEcs(message: DnsMessage): DecodedEcs | null {
  const raw = getEdnsOption(message, EDNS_OPTIONS.ECS);
  return raw ? decodeEcs(raw) : null;
}

export function setEcs<T extends DnsMessage>(message: T, value: Ecs): T {
  return setEdnsOption(message, EDNS_OPTIONS.ECS, encodeEcs(value));
}

export function encodeEde(value: Ede): Uint8Array {
  try {
    return getWasm().encodeEdeJson(JSON.stringify(value));
  } catch (error) {
    throw toError(error);
  }
}

export function decodeEde(value: Bytes): DecodedEde {
  const raw = toBytes(value);
  try {
    return JSON.parse(getWasm().decodeEdeJson(raw)) as DecodedEde;
  } catch (error) {
    throw toError(error);
  }
}

export function getEde(message: DnsMessage): DecodedEde | null {
  const raw = getEdnsOption(message, EDNS_OPTIONS.EDE);
  return raw ? decodeEde(raw) : null;
}

export function setEde<T extends DnsMessage>(message: T, value: Ede): T {
  return setEdnsOption(message, EDNS_OPTIONS.EDE, encodeEde(value));
}

export function encodeCookie(value: EdnsCookie): Uint8Array {
  try {
    return getWasm().encodeCookieJson(serializeCookie(value));
  } catch (error) {
    throw toError(error);
  }
}

export function decodeCookie(value: Bytes): EdnsCookie {
  const raw = toBytes(value);
  try {
    return JSON.parse(getWasm().decodeCookieJson(raw)) as EdnsCookie;
  } catch (error) {
    throw toError(error);
  }
}

export function getCookie(message: DnsMessage): EdnsCookie | null {
  const raw = getEdnsOption(message, EDNS_OPTIONS.COOKIE);
  return raw ? decodeCookie(raw) : null;
}

export function setCookie<T extends DnsMessage>(message: T, value: EdnsCookie): T {
  return setEdnsOption(message, EDNS_OPTIONS.COOKIE, encodeCookie(value));
}

export function encodeKeepalive(value: TcpKeepalive = {}): Uint8Array {
  try {
    return getWasm().encodeKeepaliveJson(JSON.stringify(value));
  } catch (error) {
    throw toError(error);
  }
}

export function decodeKeepalive(value: Bytes): TcpKeepalive {
  const raw = toBytes(value);
  try {
    return JSON.parse(getWasm().decodeKeepaliveJson(raw)) as TcpKeepalive;
  } catch (error) {
    throw toError(error);
  }
}

export function getTcpKeepalive(message: DnsMessage): TcpKeepalive | null {
  const raw = getEdnsOption(message, EDNS_OPTIONS.TCP_KEEPALIVE);
  return raw ? decodeKeepalive(raw) : null;
}

export function setTcpKeepalive<T extends DnsMessage>(
  message: T,
  value: TcpKeepalive = {},
): T {
  return setEdnsOption(message, EDNS_OPTIONS.TCP_KEEPALIVE, encodeKeepalive(value));
}

export function encodePadding(length: number): Uint8Array {
  const validated = u16(length, 'padding length');
  try {
    return getWasm().encodePadding(validated);
  } catch (error) {
    throw toError(error);
  }
}

export function decodePadding(value: Bytes): number {
  const raw = toBytes(value);
  try {
    return getWasm().decodePadding(raw);
  } catch (error) {
    throw toError(error);
  }
}

export function getPadding(message: DnsMessage): number | null {
  const raw = getEdnsOption(message, EDNS_OPTIONS.PADDING);
  return raw ? decodePadding(raw) : null;
}

export function setPadding<T extends DnsMessage>(message: T, length: number): T {
  return setEdnsOption(message, EDNS_OPTIONS.PADDING, encodePadding(length));
}

/**
 * Apply RFC 8467 EDNS(0) block padding to `message` in-place so its encoded wire length is an exact multiple of `blockSize`.
 * Defaults `blockSize` to 128 for queries and 468 for responses. Creates OPT with `udpPayloadSize ?? 1232` if absent.
 * For single-pass wire encoding without mutating the message object, prefer `encodeMessage(msg, { pad_block_size })` or `editMessage(wire).pad().toWire()`.
 */
export function padMessage<T extends DnsMessage>(
  message: T,
  blockSize?: number,
  udpPayloadSize?: number,
): T {
  const isResponse = (message.flags & FLAGS.QR) !== 0;
  const targetBlock = blockSize ?? (isResponse ? 468 : 128);
  if (!Number.isInteger(targetBlock) || targetBlock < 1 || targetBlock > 65535) {
    throw new RangeError('blockSize must be an integer in 1..65535');
  }
  const existingOpt = optRecord(message);
  if (!existingOpt) {
    setEdns(message, { udp_payload_size: udpPayloadSize ?? 1232 });
  } else if (udpPayloadSize !== undefined) {
    setEdns(message, { udp_payload_size: udpPayloadSize });
  }
  setPadding(message, 0);
  const baseLength = encodeMessage(message).byteLength;
  const remainder = baseLength % targetBlock;
  const padLength = remainder === 0 ? 0 : targetBlock - remainder;
  if (baseLength + padLength > 65535) {
    throw new RangeError('padded DNS message exceeds 65535 bytes');
  }
  if (padLength > 0) {
    setPadding(message, padLength);
  }
  return message;
}

/** Read the full 12-bit RCODE (header 4-bit RCODE combined with EDNS extended 8-bit RCODE). */
export function getRcode(message: DnsMessage): number {
  return (message.flags & 15) | ((getEdns(message)?.extended_rcode ?? 0) << 4);
}

/** Set the full 12-bit RCODE (updating OPT extended RCODE when needed or when OPT already exists). */
export function setRcode<T extends DnsMessage>(
  message: T,
  rcode: number,
  udpPayloadSize?: number,
): T {
  integer(rcode, 4095, 'rcode');
  u16(message.flags, 'flags');
  if (rcode > 15 || optRecord(message)) {
    setEdns(message, {
      extended_rcode: rcode >>> 4,
      ...(udpPayloadSize !== undefined ? { udp_payload_size: udpPayloadSize } : {}),
    });
  }
  message.flags = (message.flags & ~15) | (rcode & 15);
  return message;
}

// ---------------------------------------------------------------------------
// SVCB / HTTPS SvcParam helpers
// ---------------------------------------------------------------------------

function serviceBinding(record: DnsRecord): ServiceBinding {
  if (record.rtype === TYPES.SVCB && 'Svcb' in record.rdata) return record.rdata.Svcb;
  if (record.rtype === TYPES.HTTPS && 'Https' in record.rdata) return record.rdata.Https;
  throw new TypeError('expected structured SVCB or HTTPS RDATA');
}

export function encodeSvcParam<K extends keyof SvcParamInputMap>(
  key: K,
  value: SvcParamInputMap[K],
): Uint8Array;
export function encodeSvcParam(key: number, value: unknown): Uint8Array;
export function encodeSvcParam(key: number, value: unknown): Uint8Array {
  const validatedKey = u16(key, 'key');
  const encoded = serializeSvcParamValue(validatedKey, value);
  try {
    return getWasm().encodeSvcParamJson(validatedKey, encoded);
  } catch (error) {
    throw toError(error);
  }
}

export function decodeSvcParam<K extends keyof SvcParamDecodedMap>(
  key: K,
  value: Bytes,
): SvcParamDecodedMap[K];
export function decodeSvcParam(key: number, value: Bytes): unknown;
export function decodeSvcParam(key: number, value: Bytes): unknown {
  const validatedKey = u16(key, 'key');
  const raw = toBytes(value);
  try {
    return JSON.parse(getWasm().decodeSvcParamJson(validatedKey, raw)) as unknown;
  } catch (error) {
    throw toError(error);
  }
}

export function getSvcParam<K extends keyof SvcParamDecodedMap>(
  record: DnsRecord,
  key: K,
): SvcParamDecodedMap[K] | undefined;
export function getSvcParam(record: DnsRecord, key: number): unknown;
export function getSvcParam(record: DnsRecord, key: number): unknown {
  u16(key, 'key');
  const param = serviceBinding(record).params.find((v) => v.key === key);
  return param ? decodeSvcParam(key, param.data) : undefined;
}

export function setSvcParam<T extends DnsRecord, K extends keyof SvcParamInputMap>(
  record: T,
  key: K,
  value: SvcParamInputMap[K],
): T;
export function setSvcParam<T extends DnsRecord>(record: T, key: number, value: unknown): T;
export function setSvcParam<T extends DnsRecord>(record: T, key: number, value: unknown): T {
  const data = Array.from(encodeSvcParam(key, value));
  const svc = serviceBinding(record);
  svc.params = svc.params.filter((v) => v.key !== key);
  svc.params.push({ key, data });
  svc.params.sort((a, b) => a.key - b.key);
  return record;
}

export function removeSvcParam<T extends DnsRecord>(record: T, key: number): T {
  u16(key, 'key');
  const svc = serviceBinding(record);
  svc.params = svc.params.filter((v) => v.key !== key);
  return record;
}

// ---------------------------------------------------------------------------
// Plain DnsMessage record helpers (with optional RRset invalidation tracking)
// ---------------------------------------------------------------------------

function trackRrset(invalidated: DnsQuestion[] | undefined, record: DnsQuestion): void {
  if (!invalidated || record.rtype === TYPES.OPT) return;
  invalidated.push({
    name: record.name,
    rtype: record.rtype,
    class: record.class,
  });
}

function compileFilter(
  filter: RecordFilter,
  skipOptAndRrsigByDefault: boolean,
): {
  sections: readonly MessageSection[];
  matches: (record: DnsRecord, section: MessageSection) => boolean;
} {
  const sections: readonly MessageSection[] = filter.section ? [filter.section] : SECTIONS;
  const targetName = filter.name === undefined ? undefined : normalizeDomainName(filter.name);
  const targetRtype = filter.rtype === undefined ? undefined : resolveRtype(filter.rtype);
  const targetClass = filter.class === undefined ? undefined : u16(filter.class, 'class');
  const predicate = filter.predicate;

  return {
    sections,
    matches(record: DnsRecord, section: MessageSection): boolean {
      if (skipOptAndRrsigByDefault && targetRtype === undefined) {
        if (record.rtype === TYPES.OPT || record.rtype === TYPES.RRSIG) return false;
      }
      if (targetName !== undefined && normalizeDomainName(record.name) !== targetName) {
        return false;
      }
      if (targetRtype !== undefined && record.rtype !== targetRtype) {
        return false;
      }
      if (targetClass !== undefined && record.class !== targetClass) {
        return false;
      }
      if (predicate !== undefined && !predicate(record, section)) {
        return false;
      }
      return true;
    },
  };
}

function normalizeRecordInput(records: DnsRecord | readonly DnsRecord[]): readonly DnsRecord[] {
  return Array.isArray(records) ? records : [records as DnsRecord];
}

/** Add one or more records to a section of `message`, optionally recording affected RRsets. */
export function addRecords<T extends DnsMessage>(
  message: T,
  records: DnsRecord | readonly DnsRecord[],
  section: MessageSection = 'answers',
  invalidated?: DnsQuestion[],
): T {
  const items = normalizeRecordInput(records);
  const target = message[section];
  for (let i = 0; i < items.length; i++) {
    const record = items[i]!;
    target.push(record);
    trackRrset(invalidated, record);
  }
  return message;
}

/** Remove records matching `filter` from `message`, optionally recording affected RRsets. */
export function removeRecords<T extends DnsMessage>(
  message: T,
  filter: RecordFilter,
  invalidated?: DnsQuestion[],
): T {
  const { sections, matches } = compileFilter(filter, false);
  for (let s = 0; s < sections.length; s++) {
    const section = sections[s]!;
    const list = message[section];
    const kept: DnsRecord[] = [];
    for (let i = 0; i < list.length; i++) {
      const record = list[i]!;
      if (matches(record, section)) {
        trackRrset(invalidated, record);
      } else {
        kept.push(record);
      }
    }
    message[section] = kept;
  }
  return message;
}

/** Replace records matching `filter` with `records`, optionally recording affected RRsets. */
export function replaceRecords<T extends DnsMessage>(
  message: T,
  filter: RecordFilter,
  records: DnsRecord | readonly DnsRecord[],
  invalidated?: DnsQuestion[],
): T {
  const items = normalizeRecordInput(records);
  const { sections, matches } = compileFilter(filter, false);
  let insertSection: MessageSection | undefined = filter.section;
  let insertIndex = -1;

  for (let s = 0; s < sections.length; s++) {
    const section = sections[s]!;
    const list = message[section];
    const kept: DnsRecord[] = [];
    for (let i = 0; i < list.length; i++) {
      const record = list[i]!;
      if (matches(record, section)) {
        if (insertIndex === -1 && (insertSection === undefined || insertSection === section)) {
          insertSection = section;
          insertIndex = kept.length;
        }
        trackRrset(invalidated, record);
      } else {
        kept.push(record);
      }
    }
    message[section] = kept;
  }

  const targetSection: MessageSection = insertSection ?? 'answers';
  const target = message[targetSection];
  if (insertIndex === -1) {
    for (let i = 0; i < items.length; i++) {
      const item = items[i]!;
      target.push(item);
      trackRrset(invalidated, item);
    }
  } else {
    target.splice(insertIndex, 0, ...items);
    for (let i = 0; i < items.length; i++) {
      trackRrset(invalidated, items[i]!);
    }
  }
  return message;
}

/**
 * Update TTL on records matching `filter` (skips OPT and RRSIG unless `filter.rtype` explicitly targets them).
 * Optionally records affected RRsets.
 */
export function setTtl<T extends DnsMessage>(
  message: T,
  ttl: number,
  filter: RecordFilter = {},
  invalidated?: DnsQuestion[],
): T {
  u32(ttl, 'ttl');
  const { sections, matches } = compileFilter(filter, true);
  for (let s = 0; s < sections.length; s++) {
    const section = sections[s]!;
    const list = message[section];
    for (let i = 0; i < list.length; i++) {
      const record = list[i]!;
      if (matches(record, section) && record.ttl !== ttl) {
        record.ttl = ttl;
        trackRrset(invalidated, record);
      }
    }
  }
  return message;
}

/**
 * Rename owner `name` on records matching `filter` (skips OPT and RRSIG unless `filter.rtype` explicitly targets them).
 * Records both old and new RRsets when `invalidated` is supplied.
 */
export function setRecordName<T extends DnsMessage>(
  message: T,
  newName: string,
  filter: RecordFilter = {},
  invalidated?: DnsQuestion[],
): T {
  if (typeof newName !== 'string' || newName.length === 0) {
    throw new TypeError('newName must be a non-empty string');
  }
  const { sections, matches } = compileFilter(filter, true);
  for (let s = 0; s < sections.length; s++) {
    const section = sections[s]!;
    const list = message[section];
    for (let i = 0; i < list.length; i++) {
      const record = list[i]!;
      if (matches(record, section) && record.name !== newName) {
        trackRrset(invalidated, record);
        record.name = newName;
        trackRrset(invalidated, record);
      }
    }
  }
  return message;
}

/** Rewrite a question entry (default index 0) in `message.questions`. */
export function rewriteQuery<T extends DnsMessage>(
  message: T,
  next: RewriteQueryInput,
  index = 0,
): T {
  if (!Number.isInteger(index) || index < 0 || index >= message.questions.length) {
    throw new RangeError(`question index ${index} out of range`);
  }
  const question = message.questions[index]!;
  if (typeof next === 'string') {
    if (next.length === 0) throw new TypeError('question name must be non-empty');
    question.name = next;
  } else {
    if (next.name !== undefined) {
      if (typeof next.name !== 'string' || next.name.length === 0) {
        throw new TypeError('question name must be a non-empty string');
      }
      question.name = next.name;
    }
    if (next.rtype !== undefined) {
      question.rtype = resolveRtype(next.rtype);
    }
    if (next.class !== undefined) {
      question.class = u16(next.class, 'class');
    }
  }
  return message;
}
