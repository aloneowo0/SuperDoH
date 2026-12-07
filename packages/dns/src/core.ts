import { getWasm } from './binding.js';
import type { DnsEditor } from './editor.js';
import type {
  Bytes,
  DecodedEcs,
  DecodedEde,
  DnsEditorOptions,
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
  ErrorReplyOptions,
  ExtractedIp,
  HttpsSummary,
  MessageSection,
  ParsedMessage,
  ParseOptions,
  PrepareQueryOptions,
  QueryOptions,
  Rdata,
  RecordFilter,
  ReplyOptions,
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
const EDNS_DO_BIT = 0x8000;
export const TEXT_DECODER = new TextDecoder();
export const TEXT_ENCODER = new TextEncoder();

export function integer(value: unknown, max: number, label: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > max) {
    throw new RangeError(`${label} must be an integer in 0..${max}`);
  }
  return value;
}

export function u16(value: unknown, label: string): number {
  return integer(value, 65535, label);
}

export function u32(value: unknown, label: string): number {
  return integer(value, 0xffffffff, label);
}

function isBinaryView(value: unknown): value is ArrayBuffer | ArrayBufferView {
  return value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

export function toBytes(value: Bytes): Uint8Array {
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

export function isPacketView(value: unknown): value is DnsPacketView {
  return (
    typeof value === 'object' &&
    value !== null &&
    'valid' in value &&
    'bytes' in value &&
    (value as DnsPacketView).bytes instanceof Uint8Array
  );
}

export function isDnsEditor(value: unknown): value is DnsEditor {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as DnsEditor).toWire === 'function' &&
    typeof (value as DnsEditor).dispose === 'function'
  );
}

export function resolveWireBytes(value: Bytes | DnsPacketView | DnsEditor): Uint8Array {
  if (isPacketView(value)) return value.bytes;
  if (isDnsEditor(value)) return value.toWire();
  return toBytes(value);
}

export function toError(error: unknown): Error {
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

function serializeEncodeOptions(options: EncodeOptions | undefined, defaultStripAuth: boolean): string {
  if (options === undefined) {
    return defaultStripAuth ? DEFAULT_RESPONSE_OPTIONS_JSON : EMPTY_OPTIONS_JSON;
  }
  const stripAuth = options.stripAuth ?? defaultStripAuth;
  const hasInvalidations = options.invalidateRrsets !== undefined && options.invalidateRrsets.length > 0;
  if (
    !stripAuth &&
    !hasInvalidations &&
    options.padBlockSize === undefined &&
    options.padUdpPayloadSize === undefined
  ) {
    return EMPTY_OPTIONS_JSON;
  }
  return JSON.stringify({
    strip_message_authentication: stripAuth,
    ...(hasInvalidations ? { invalidate_rrsets: options.invalidateRrsets } : {}),
    ...(options.padBlockSize !== undefined ? { pad_block_size: options.padBlockSize } : {}),
    ...(options.padUdpPayloadSize !== undefined
      ? { pad_udp_payload_size: options.padUdpPayloadSize }
      : {}),
  });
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

export function resolveRtype(rtype: number | string): number {
  if (typeof rtype === 'string') return typeCode(rtype);
  return u16(rtype, 'rtype');
}

export function isDnsMessage(value: unknown): value is DnsMessage {
  return (
    typeof value === 'object' &&
    value !== null &&
    Array.isArray((value as DnsMessage).questions)
  );
}

function attachHeaderFields(message: DnsMessage): ParsedMessage {
  const out = message as DnsMessage & {
    isResponse: boolean;
    opcode: number;
    rcode: number;
    truncated: boolean;
  };
  const f = out.flags;
  out.isResponse = (f & FLAGS.QR) !== 0;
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
export function parse(wire: Bytes | DnsPacketView | DnsEditor, options?: ParseOptions): ParsedMessage {
  const raw = resolveWireBytes(wire);
  const includeDisplay = options?.includeDisplay === true;
  let jsonStr: string;
  try {
    jsonStr = getWasm().parseMessageJson(raw, includeDisplay);
  } catch (error) {
    throw toError(error);
  }
  return attachHeaderFields(JSON.parse(jsonStr) as DnsMessage);
}

function encodeMessageInternal(msg: DnsMessage, options?: EncodeOptions): Uint8Array {
  const input = serializeMessage(msg);
  const encodedOptions = serializeEncodeOptions(options, false);
  try {
    return getWasm().encodeMessageJson(input, encodedOptions);
  } catch (error) {
    throw toError(error);
  }
}

/**
 * Encode a response `DnsMessage`, enforce `maxBytes`, and verify query identity on wire.
 * Defaults `stripAuth` to `true` when `options` is omitted. Returns `null` if size exceeds `maxBytes`.
 */
export function encodeResponseMessage(
  msg: DnsMessage,
  queryWire: Bytes | DnsPacketView | DnsEditor,
  maxBytes: number = 65535,
  options?: EncodeOptions,
): Uint8Array | null {
  u32(maxBytes, 'maximum response bytes');
  const input = serializeMessage(msg);
  const original = resolveWireBytes(queryWire);
  const encodedOptions = serializeEncodeOptions(options, true);
  try {
    return getWasm().encodeResponseJson(input, original, maxBytes, encodedOptions);
  } catch (error) {
    if (error === null) return null;
    throw toError(error);
  }
}

/**
 * Encode a `DnsMessage` into DNS wire format in a single pass.
 * Use `encode.response(msg, queryWire, maxBytes, options)` for checked response encoding.
 */
export const encode: {
  (msg: DnsMessage, options?: EncodeOptions): Uint8Array;
  readonly response: typeof encodeResponseMessage;
} = Object.assign(encodeMessageInternal, {
  response: encodeResponseMessage,
});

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

/** Convert a DNS wire message directly into Google/Cloudflare DNS-JSON format. */
export function toDnsJson(wire: Bytes | DnsPacketView | DnsEditor): DnsJson {
  const raw = resolveWireBytes(wire);
  try {
    return JSON.parse(getWasm().toDnsJson(raw)) as DnsJson;
  } catch (error) {
    throw toError(error);
  }
}

// ---------------------------------------------------------------------------
// IP & Wire Inspection Helpers (`ip.*` and `inspect()`)
// ---------------------------------------------------------------------------

export function parseIpBytes(ipStr: string): Uint8Array | null {
  if (typeof ipStr !== 'string') return null;
  return getWasm().parseIpBytes(ipStr) ?? null;
}

export function isPublicIp(ipStr: string): boolean {
  if (typeof ipStr !== 'string') return false;
  return getWasm().isPublicIp(ipStr);
}

export function extractIps(
  wire: Bytes | DnsPacketView | DnsEditor,
  rtype?: number | string,
): ExtractedIp[] {
  const raw = resolveWireBytes(wire);
  const resolved = rtype === undefined ? undefined : resolveRtype(rtype);
  let bin: Uint8Array;
  try {
    bin =
      resolved === undefined
        ? getWasm().extractIpsBin(raw)
        : getWasm().extractIpsBin(raw, resolved);
  } catch (error) {
    throw toError(error);
  }
  const view = new DataView(bin.buffer, bin.byteOffset, bin.byteLength);
  const count = view.getUint16(0);
  const out = new Array<ExtractedIp>(count);
  let pos = 2;
  for (let i = 0; i < count; i++) {
    const recType = bin[pos]!;
    pos += 1;
    const ttl = view.getUint32(pos);
    pos += 4;
    const ipLen = recType === 1 ? 4 : 16;
    const ipBytes = bin.slice(pos, pos + ipLen);
    pos += ipLen;
    const nameLen = view.getUint16(pos);
    pos += 2;
    const name = TEXT_DECODER.decode(bin.subarray(pos, pos + nameLen));
    pos += nameLen;
    const addrLen = bin[pos]!;
    pos += 1;
    const address = TEXT_DECODER.decode(bin.subarray(pos, pos + addrLen));
    pos += addrLen;
    out[i] = { name, rtype: recType, address, bytes: ipBytes, ttl };
  }
  return out;
}

export function validateWire(
  wire: Bytes | DnsPacketView | DnsEditor,
  expectedQuery?: Bytes | DnsPacketView | DnsEditor,
): Validation {
  const raw = resolveWireBytes(wire);
  const expectedRaw = expectedQuery === undefined ? undefined : resolveWireBytes(expectedQuery);
  let bin: Uint8Array;
  try {
    bin =
      expectedRaw === undefined
        ? getWasm().inspectWireBin(raw)
        : getWasm().inspectWireBin(raw, expectedRaw);
  } catch (error) {
    throw toError(error);
  }
  const view = new DataView(bin.buffer, bin.byteOffset, bin.byteLength);
  const id = view.getUint16(0);
  const flags = view.getUint16(2);
  const rcode = view.getUint16(4);
  const qdcount = view.getUint16(6);
  const ancount = view.getUint16(8);
  const nscount = view.getUint16(10);
  const arcount = view.getUint16(12);
  const presence = bin[14]!;
  const hasQuestion = (presence & 1) !== 0;
  const hasEdns = (presence & 2) !== 0;
  const ednsDnssecOk = (presence & 4) !== 0;
  const hasClientEcs = (presence & 8) !== 0;
  const hasMinAnswerTtl = (presence & 16) !== 0;
  const ednsVersion = hasEdns ? bin[15]! : null;
  const ednsUdpPayload = hasEdns ? view.getUint16(16) : null;
  const minAnswerTtl = hasMinAnswerTtl ? view.getUint32(18) : null;
  const qtype = hasQuestion ? view.getUint16(22) : null;
  const qclass = hasQuestion ? view.getUint16(24) : null;
  const qnameLen = view.getUint16(26);
  let pos = 28;
  const qname = hasQuestion ? TEXT_DECODER.decode(bin.subarray(pos, pos + qnameLen)) : null;
  pos += qnameLen;

  let clientEcs: DecodedEcs | null = null;
  if (hasClientEcs) {
    const sourcePrefix = bin[pos]!;
    const scopePrefix = bin[pos + 1]!;
    const addrLen = bin[pos + 2]!;
    pos += 3;
    const address = TEXT_DECODER.decode(bin.subarray(pos, pos + addrLen));
    clientEcs = { address, sourcePrefix, scopePrefix };
  }

  return {
    valid: true,
    id,
    flags,
    opcode: (flags >>> 11) & 15,
    isResponse: (flags & FLAGS.QR) !== 0,
    truncated: (flags & FLAGS.TC) !== 0,
    rcode,
    questionCount: qdcount,
    answerCount: ancount,
    qdcount,
    ancount,
    nscount,
    arcount,
    qname,
    qtype,
    qclass,
    hasEdns,
    ednsVersion,
    ednsUdpPayload,
    ednsDnssecOk,
    clientEcs,
    minAnswerTtl,
  };
}

export function inspectHttpsWireInternal(
  responseWire: Bytes | DnsPacketView | DnsEditor,
): HttpsSummary {
  const raw = resolveWireBytes(responseWire);
  let bin: Uint8Array;
  try {
    bin = getWasm().inspectHttpsWireBin(raw);
  } catch (error) {
    throw toError(error);
  }
  const view = new DataView(bin.buffer, bin.byteOffset, bin.byteLength);
  const rcode = view.getUint16(0);
  const answerCount = view.getUint16(2);
  const serviceModeCount = view.getUint16(4);
  const echCount = view.getUint16(6);
  const alpnCount = view.getUint16(8);
  const v4Count = view.getUint16(10);
  const v6Count = view.getUint16(12);
  let pos = 14;

  const echConfigs = new Array<string>(echCount);
  for (let i = 0; i < echCount; i++) {
    const len = view.getUint16(pos);
    pos += 2;
    echConfigs[i] = TEXT_DECODER.decode(bin.subarray(pos, pos + len));
    pos += len;
  }

  const alpn = new Array<string>(alpnCount);
  for (let i = 0; i < alpnCount; i++) {
    const len = bin[pos]!;
    pos += 1;
    alpn[i] = TEXT_DECODER.decode(bin.subarray(pos, pos + len));
    pos += len;
  }

  const ipv4Hints = new Array<Uint8Array>(v4Count);
  for (let i = 0; i < v4Count; i++) {
    ipv4Hints[i] = bin.slice(pos, pos + 4);
    pos += 4;
  }

  const ipv6Hints = new Array<Uint8Array>(v6Count);
  for (let i = 0; i < v6Count; i++) {
    ipv6Hints[i] = bin.slice(pos, pos + 16);
    pos += 16;
  }

  return {
    rcode,
    answerCount,
    serviceModeCount,
    echConfigs,
    alpn,
    ipv4Hints,
    ipv6Hints,
  };
}

/**
 * Rich Python-`requests`-style view over a validated DNS wire packet.
 * Header fields are available immediately; `.ips`, `.https()`, `.json()`, and `.parse()` compute lazily on demand.
 */
export interface DnsPacketView extends Validation {
  /** Validated wire bytes. */
  readonly bytes: Uint8Array;
  /** `true` when `rcode === 0` (`NOERROR`). */
  readonly ok: boolean;
  /** Lazily extracted `A` and `AAAA` answer records (`ExtractedIp[]`). */
  readonly ips: readonly ExtractedIp[];
  /** Lazily extracted `A` and `AAAA` IP address strings (`string[]`). */
  readonly ipStrings: readonly string[];
  /** First `ECHConfigList` Base64 string on a ServiceMode `HTTPS` answer, or `null`. */
  readonly ech: string | null;
  /** Filter extracted `A` (IPv4) answer records. */
  ipv4s(): ExtractedIp[];
  /** Filter extracted `AAAA` (IPv6) answer records. */
  ipv6s(): ExtractedIp[];
  /** Single-pass `HTTPS(65)` summary (`echConfigs`, `alpn`, `ipv4Hints`, `ipv6Hints`). */
  https(): HttpsSummary;
  /** Convert packet into RFC/Google/Cloudflare `application/dns-json` format. */
  json(): DnsJson;
  /** Decode full 38-RR structured `ParsedMessage`. */
  parse(options?: ParseOptions): ParsedMessage;
  /** Open a DNSSEC-safe fluent `DnsEditor` over this packet. */
  edit(options?: DnsEditorOptions): DnsEditor;
}

let editorFactory: ((input: Bytes, options?: DnsEditorOptions) => DnsEditor) | undefined;

export function registerEditorFactory(
  fn: (input: Bytes, options?: DnsEditorOptions) => DnsEditor,
): void {
  editorFactory = fn;
}

/**
 * Validate a DNS wire packet (and optionally verify it matches `expectedQuery` ID/opcode/questions)
 * in a single zero-AST WASM scan, returning a rich `DnsPacketView`.
 */
export function inspect(
  wire: Bytes | DnsPacketView | DnsEditor,
  expectedQuery?: Bytes | DnsPacketView | DnsEditor,
): DnsPacketView {
  const bytes = resolveWireBytes(wire);
  const summary = validateWire(bytes, expectedQuery);
  let cachedIps: ExtractedIp[] | undefined;
  let cachedHttps: HttpsSummary | undefined;

  const getIps = (): ExtractedIp[] => {
    if (cachedIps === undefined) {
      cachedIps = summary.answerCount > 0 ? extractIps(bytes) : [];
    }
    return cachedIps;
  };

  const getHttps = (): HttpsSummary => {
    if (cachedHttps === undefined) {
      cachedHttps = inspectHttpsWireInternal(bytes);
    }
    return cachedHttps;
  };

  return {
    bytes,
    valid: true,
    id: summary.id,
    flags: summary.flags,
    opcode: summary.opcode,
    ok: summary.rcode === 0,
    isResponse: summary.isResponse,
    truncated: summary.truncated,
    rcode: summary.rcode,
    questionCount: summary.questionCount,
    answerCount: summary.answerCount,
    qdcount: summary.qdcount,
    ancount: summary.ancount,
    nscount: summary.nscount,
    arcount: summary.arcount,
    qname: summary.qname,
    qtype: summary.qtype,
    qclass: summary.qclass,
    hasEdns: summary.hasEdns,
    ednsVersion: summary.ednsVersion,
    ednsUdpPayload: summary.ednsUdpPayload,
    ednsDnssecOk: summary.ednsDnssecOk,
    clientEcs: summary.clientEcs,
    minAnswerTtl: summary.minAnswerTtl,
    get ips() {
      return getIps();
    },
    get ipStrings() {
      return getIps().map((item) => item.address);
    },
    get ech() {
      return getHttps().echConfigs[0] ?? null;
    },
    ipv4s() {
      return getIps().filter((item) => item.rtype === TYPES.A);
    },
    ipv6s() {
      return getIps().filter((item) => item.rtype === TYPES.AAAA);
    },
    https: getHttps,
    json() {
      return toDnsJson(bytes);
    },
    parse(options?: ParseOptions) {
      return parse(bytes, options);
    },
    edit(options?: DnsEditorOptions) {
      if (!editorFactory) {
        throw new Error('DnsEditor is not initialized');
      }
      return editorFactory(bytes, options);
    },
  };
}

/** IP & wire address toolkit. */
export const ip = Object.freeze({
  /** Parse an IPv4 or IPv6 literal into 4-byte or 16-byte network-order octets, or `null`. */
  parseBytes: parseIpBytes,
  /** Return `true` if `addr` is a globally routable public unicast IP suitable for ECS. */
  isPublic: isPublicIp,
  /** Fast zero-AST scan extracting `A` and `AAAA` answer records from wire bytes. */
  extract: extractIps,
});

// ---------------------------------------------------------------------------
// EDNS(0) Toolkit (`edns.*`)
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

export function getEdns(message: DnsMessage): Edns | null {
  const rr = optRecord(message);
  if (!rr) return null;
  return {
    udpPayloadSize: rr.class,
    extendedRcode: rr.ttl >>> 24,
    version: (rr.ttl >>> 16) & 255,
    flags: rr.ttl & 65535,
    options: rr.rdata.Opt.options,
  };
}

export function setEdns<T extends DnsMessage>(message: T, value: EdnsInput): T {
  const old = optRecord(message);
  if (!old && value.udpPayloadSize === undefined) {
    throw new Error('udpPayloadSize is required when creating OPT');
  }
  const current = getEdns(message) ?? {
    udpPayloadSize: 0,
    extendedRcode: 0,
    version: 0,
    flags: 0,
    options: [],
  };
  const payload = u16(value.udpPayloadSize ?? old?.class, 'udpPayloadSize');
  const ext = integer(value.extendedRcode ?? current.extendedRcode, 255, 'extendedRcode');
  const version = integer(value.version ?? current.version, 255, 'version');
  let flags = u16(value.flags ?? current.flags, 'EDNS flags');
  if (value.dnssecOk === true) flags |= EDNS_DO_BIT;
  else if (value.dnssecOk === false) flags &= ~EDNS_DO_BIT;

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

export function removeEdns<T extends DnsMessage>(message: T): T {
  message.additional = message.additional.filter((r) => r.rtype !== TYPES.OPT);
  return message;
}

export function getEdnsOption(message: DnsMessage, code: number): Uint8Array | null {
  u16(code, 'option code');
  const item = getEdns(message)?.options.find((v) => v.code === code);
  return item ? toBytes(item.data) : null;
}

export function setEdnsOption<T extends DnsMessage>(
  message: T,
  code: number,
  data: Bytes,
): T {
  const rr = optRecord(message);
  if (!rr) throw new Error('create OPT explicitly with edns.set first');
  u16(code, 'option code');
  const option = { code, data: Array.from(toBytes(data)) };
  rr.rdata.Opt.options = [...rr.rdata.Opt.options.filter((v) => v.code !== code), option];
  return message;
}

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
    return getWasm().encodeEcsJson(
      JSON.stringify({
        address: value.address,
        source_prefix: value.sourcePrefix,
        ...(value.scopePrefix !== undefined ? { scope_prefix: value.scopePrefix } : {}),
      }),
    );
  } catch (error) {
    throw toError(error);
  }
}

export function decodeEcs(value: Bytes): DecodedEcs {
  const raw = toBytes(value);
  try {
    const dto = JSON.parse(getWasm().decodeEcsJson(raw)) as {
      address: string;
      source_prefix: number;
      scope_prefix: number;
    };
    return {
      address: dto.address,
      sourcePrefix: dto.source_prefix,
      scopePrefix: dto.scope_prefix,
    };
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

export function getKeepalive(message: DnsMessage): TcpKeepalive | null {
  const raw = getEdnsOption(message, EDNS_OPTIONS.TCP_KEEPALIVE);
  return raw ? decodeKeepalive(raw) : null;
}

export function setKeepalive<T extends DnsMessage>(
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

export function getRcode(message: DnsMessage): number {
  return (message.flags & 15) | ((getEdns(message)?.extendedRcode ?? 0) << 4);
}

export function setRcode<T extends DnsMessage>(
  message: T,
  rcode: number,
  udpPayloadSize?: number,
): T {
  integer(rcode, 4095, 'rcode');
  u16(message.flags, 'flags');
  if (rcode > 15 || optRecord(message)) {
    setEdns(message, {
      extendedRcode: rcode >>> 4,
      ...(udpPayloadSize !== undefined ? { udpPayloadSize } : {}),
    });
  }
  message.flags = (message.flags & ~15) | (rcode & 15);
  return message;
}

/**
 * Unified RFC 8467 EDNS(0) block padding:
 * - Given `Bytes | DnsPacketView | DnsEditor`, runs single-pass `wire -> wire` WASM padding and returns padded `Uint8Array`.
 * - Given `DnsMessage`, mutates `message` OPT padding in-place and returns `message`.
 */
export function pad(
  wire: Bytes | DnsPacketView | DnsEditor,
  blockSize?: number,
  udpPayloadSize?: number,
): Uint8Array;
export function pad<T extends DnsMessage>(
  message: T,
  blockSize?: number,
  udpPayloadSize?: number,
): T;
export function pad(
  input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  blockSize?: number,
  udpPayloadSize?: number,
): Uint8Array | DnsMessage {
  if (blockSize !== undefined) {
    if (!Number.isInteger(blockSize) || blockSize < 1 || blockSize > 65535) {
      throw new RangeError('blockSize must be an integer in 1..65535');
    }
  }
  const validatedPayload =
    udpPayloadSize === undefined ? undefined : u16(udpPayloadSize, 'udpPayloadSize');

  if (!isDnsMessage(input)) {
    const raw = resolveWireBytes(input);
    try {
      return getWasm().padMessageWire(raw, blockSize, validatedPayload);
    } catch (error) {
      throw toError(error);
    }
  }

  const isResp = (input.flags & FLAGS.QR) !== 0;
  const targetBlock = blockSize ?? (isResp ? 468 : 128);
  const existingOpt = optRecord(input);
  if (!existingOpt) {
    setEdns(input, { udpPayloadSize: validatedPayload ?? 1232 });
  } else if (validatedPayload !== undefined) {
    setEdns(input, { udpPayloadSize: validatedPayload });
  }
  setPadding(input, 0);
  const baseLength = encodeMessageInternal(input).byteLength;
  const remainder = baseLength % targetBlock;
  const padLength = remainder === 0 ? 0 : targetBlock - remainder;
  if (baseLength + padLength > 65535) {
    throw new RangeError('padded DNS message exceeds 65535 bytes');
  }
  if (padLength > 0) {
    setPadding(input, padLength);
  }
  return input;
}

/** Cohesive EDNS(0) toolkit (`edns.*`). */
export const edns = Object.freeze({
  options: EDNS_OPTIONS,
  get: getEdns,
  set: setEdns,
  remove: removeEdns,
  getOption: getEdnsOption,
  setOption: setEdnsOption,
  removeOption: removeEdnsOption,
  getRcode,
  setRcode,
  ecs: Object.freeze({
    encode: encodeEcs,
    decode: decodeEcs,
    get: getEcs,
    set: setEcs,
  }),
  ede: Object.freeze({
    encode: encodeEde,
    decode: decodeEde,
    get: getEde,
    set: setEde,
  }),
  cookie: Object.freeze({
    encode: encodeCookie,
    decode: decodeCookie,
    get: getCookie,
    set: setCookie,
  }),
  keepalive: Object.freeze({
    encode: encodeKeepalive,
    decode: decodeKeepalive,
    get: getKeepalive,
    set: setKeepalive,
  }),
  padding: Object.freeze({
    encode: encodePadding,
    decode: decodePadding,
    get: getPadding,
    set: setPadding,
  }),
});

// ---------------------------------------------------------------------------
// SVCB / HTTPS Parameter Toolkit (`svcb.*`)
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

/** Cohesive RFC 9460 SVCB / HTTPS parameter toolkit (`svcb.*`). */
export const svcb = Object.freeze({
  params: SVC_PARAMS,
  encodeParam: encodeSvcParam,
  decodeParam: decodeSvcParam,
  getParam: getSvcParam,
  setParam: setSvcParam,
  removeParam: removeSvcParam,
});

// ---------------------------------------------------------------------------
// High-Level Intent Verbs: `query()` and `reply()`
// ---------------------------------------------------------------------------

/**
 * Zero-JSON `wire -> wire` upstream query preparation:
 * Ensures EDNS(0) (`udpPayloadSize` default `4096`, `DO` bit default `true`, or `false` to clear, or `'preserve'`),
 * injects masked public ECS when `clientIp` is globally routable, and optionally prefixes the 2-byte TCP length header.
 */
export function prepareQuery(
  queryWire: Bytes | DnsPacketView | DnsEditor,
  options: PrepareQueryOptions = {},
): Uint8Array {
  const raw = resolveWireBytes(queryWire);
  const ipv4Prefix = integer(options.ipv4Prefix ?? 24, 32, 'ipv4Prefix');
  const ipv6Prefix = integer(options.ipv6Prefix ?? 56, 128, 'ipv6Prefix');
  const udpPayloadSize = u16(options.udpPayloadSize ?? 4096, 'udpPayloadSize');
  const rawDnssecOk = options.dnssecOk ?? true;
  let doMode: number;
  if (rawDnssecOk === true) doMode = 1;
  else if (rawDnssecOk === false) doMode = 0;
  else if (rawDnssecOk === 'preserve') doMode = 2;
  else throw new RangeError("dnssecOk must be a boolean or 'preserve'");
  const tcp = options.tcp === true;
  const clientIp = typeof options.clientIp === 'string' ? options.clientIp : undefined;
  try {
    return getWasm().prepareQueryWire(
      raw,
      clientIp,
      ipv4Prefix,
      ipv6Prefix,
      udpPayloadSize,
      doMode,
      tcp,
    );
  } catch (error) {
    throw toError(error);
  }
}

function buildQueryInternal(
  name: string,
  rtype: number | string = TYPES.A,
  options: QueryOptions = {},
): Uint8Array {
  if (typeof name !== 'string') throw new TypeError('name must be a string');
  const resolvedType = resolveRtype(rtype);
  const id = u16(options.id ?? 0, 'id');
  const flags = u16(options.flags ?? FLAGS.RD, 'flags');
  const qclass = u16(options.class ?? 1, 'class');

  const hasPad = options.pad === true || typeof options.pad === 'number';
  const hasEdns =
    Boolean(options.edns) ||
    options.clientIp !== undefined ||
    options.ecs !== undefined ||
    hasPad;
  if (!hasEdns && !options.tcp) {
    try {
      return getWasm().buildQuery(name, resolvedType, id, flags, qclass);
    } catch (error) {
      throw toError(error);
    }
  }

  const ipv4Prefix = integer(options.ipv4Prefix ?? 24, 32, 'ipv4Prefix');
  const ipv6Prefix = integer(options.ipv6Prefix ?? 56, 128, 'ipv6Prefix');
  const ednsCfg =
    typeof options.edns === 'object' && options.edns !== null ? options.edns : undefined;
  const udpPayloadSize = u16(ednsCfg?.udpPayloadSize ?? 4096, 'udpPayloadSize');
  const dnssecOk = ednsCfg?.dnssecOk ?? true;
  const includeEdns = Boolean(options.edns) || hasPad;
  const clientIp = typeof options.clientIp === 'string' ? options.clientIp : undefined;

  let ecsAddr: string | undefined;
  let ecsSrcPrefix = 0;
  let ecsScopePrefix = 0;
  if (options.ecs !== undefined) {
    ecsAddr = options.ecs.address;
    ecsSrcPrefix = integer(options.ecs.sourcePrefix, 128, 'ecs.sourcePrefix');
    ecsScopePrefix = integer(options.ecs.scopePrefix ?? 0, 128, 'ecs.scopePrefix');
  }

  let padBlockSize: number | undefined;
  if (options.pad === true) {
    padBlockSize = 128;
  } else if (typeof options.pad === 'number') {
    if (!Number.isInteger(options.pad) || options.pad < 1 || options.pad > 65535) {
      throw new RangeError('pad block size must be an integer in 1..65535');
    }
    padBlockSize = options.pad;
  }

  try {
    return getWasm().buildQueryWithOptionsWire(
      name,
      resolvedType,
      id,
      flags,
      qclass,
      includeEdns,
      udpPayloadSize,
      dnssecOk,
      clientIp,
      ipv4Prefix,
      ipv6Prefix,
      ecsAddr,
      ecsSrcPrefix,
      ecsScopePrefix,
      padBlockSize,
      options.tcp === true,
    );
  } catch (error) {
    throw toError(error);
  }
}

/**
 * Build a DNS query wire packet (`dns.query('example.com', 'A', options?)`),
 * or prepare an incoming query wire packet via `dns.query.prepare(wire, options?)`.
 */
export const query: {
  (name: string, rtype?: number | string, options?: QueryOptions): Uint8Array;
  readonly prepare: typeof prepareQuery;
} = Object.assign(buildQueryInternal, {
  prepare: prepareQuery,
});

function buildIpReply(
  queryInput: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  ips: readonly (string | Bytes)[],
  options: { rtype?: number | string | undefined; ttl?: number | undefined; rcode?: number | undefined } = {},
): Uint8Array {
  const rawQuery = isDnsMessage(queryInput)
    ? encodeMessageInternal(queryInput)
    : resolveWireBytes(queryInput);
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
      throw new RangeError(
        `Expected ${stride}-byte IP octets for rtype ${inferredType}, got ${b.byteLength}`,
      );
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

function buildErrorReply(
  queryInput: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  rcode: number,
  options: ErrorReplyOptions = {},
): Uint8Array {
  const raw = isDnsMessage(queryInput)
    ? encodeMessageInternal(queryInput)
    : resolveWireBytes(queryInput);
  const validatedRcode = integer(rcode, 4095, 'rcode');
  const edeCode = options.edeCode === undefined ? undefined : u16(options.edeCode, 'edeCode');
  const udpPayloadSize = u16(options.udpPayloadSize ?? 4096, 'udpPayloadSize');
  const requireClientOpt = options.requireClientOptForEde ?? true;
  try {
    return getWasm().buildErrorResponseWire(
      raw,
      validatedRcode,
      edeCode,
      options.edeText,
      udpPayloadSize,
      requireClientOpt,
    );
  } catch (error) {
    throw toError(error);
  }
}

function isDnsRecordItem(value: unknown): value is DnsRecord {
  return (
    typeof value === 'object' &&
    value !== null &&
    'name' in value &&
    'rtype' in value &&
    'rdata' in value
  );
}

function replyInternal(
  queryInput: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  answersOrIps?: readonly (DnsRecord | string | Bytes)[],
  options: ReplyOptions = {},
): Uint8Array {
  const list = answersOrIps ?? [];
  const hasRecords = list.length > 0 && isDnsRecordItem(list[0]);
  const canUseFastIpPath =
    !hasRecords &&
    options.id === undefined &&
    options.flags === undefined &&
    options.ra !== false &&
    options.questions === undefined &&
    options.authority === undefined &&
    options.additional === undefined &&
    options.edeCode === undefined &&
    options.pad === undefined;

  if (canUseFastIpPath) {
    return buildIpReply(queryInput, list as readonly (string | Bytes)[], {
      rtype: options.rtype,
      ttl: options.ttl,
      rcode: options.rcode,
    });
  }

  const q = isDnsMessage(queryInput) ? queryInput : parse(resolveWireBytes(queryInput));
  const raBit = options.ra === false ? 0 : FLAGS.RA;
  const defaultFlags = (q.flags & 0x7910) | FLAGS.QR | raBit;
  const ownerName = q.questions[0]?.name ?? '.';
  const ttl = u32(options.ttl ?? 60, 'ttl');

  const answers: DnsRecord[] = [];
  for (let i = 0; i < list.length; i++) {
    const item = list[i]!;
    if (isDnsRecordItem(item)) {
      answers.push(item);
    } else {
      const octets = typeof item === 'string' ? parseIpBytes(item) : toBytes(item);
      if (!octets || (octets.byteLength !== 4 && octets.byteLength !== 16)) {
        throw new TypeError('Invalid IP answer element');
      }
      if (octets.byteLength === 4) {
        answers.push({
          name: ownerName,
          rtype: TYPES.A,
          class: 1,
          ttl,
          rdata: { A: { addr: `${octets[0]!}.${octets[1]!}.${octets[2]!}.${octets[3]!}` } },
        });
      } else {
        const groups = new Array<string>(8);
        for (let g = 0; g < 8; g++) {
          groups[g] = (((octets[g * 2]! << 8) | octets[g * 2 + 1]!) >>> 0).toString(16);
        }
        answers.push({
          name: ownerName,
          rtype: TYPES.AAAA,
          class: 1,
          ttl,
          rdata: { Aaaa: { addr: groups.join(':') } },
        });
      }
    }
  }

  const message = createMessage({
    id: options.id ?? q.id,
    flags: options.flags ?? defaultFlags,
    questions: options.questions ?? q.questions.map((v) => ({ ...v })),
    answers,
    authority: options.authority ?? [],
    additional: options.additional ?? [],
  });

  if (options.rcode !== undefined) {
    setRcode(message, options.rcode, options.udpPayloadSize);
  }
  if (options.edeCode !== undefined) {
    if (!optRecord(message)) {
      setEdns(message, { udpPayloadSize: options.udpPayloadSize ?? 4096 });
    }
    setEde(
      message,
      options.edeText !== undefined
        ? { code: options.edeCode, text: options.edeText }
        : { code: options.edeCode },
    );
  }

  const padBlockSize =
    options.pad === true ? 468 : typeof options.pad === 'number' ? options.pad : undefined;
  return encodeMessageInternal(message, {
    ...(padBlockSize !== undefined
      ? { padBlockSize, padUdpPayloadSize: options.udpPayloadSize }
      : {}),
  });
}

/**
 * Build a DNS response wire packet echoing query ID, questions, and flags (`dns.reply(query, ['1.1.1.1'])`),
 * with semantic helpers `reply.ips`, `reply.nodata`, `reply.nxdomain`, `reply.servfail`, and `reply.error`.
 */
export const reply: {
  (
    query: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    answersOrIps?: readonly (DnsRecord | string | Bytes)[],
    options?: ReplyOptions,
  ): Uint8Array;
  readonly ips: typeof buildIpReply;
  readonly nodata: (
    query: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    options?: { ttl?: number | undefined },
  ) => Uint8Array;
  readonly nxdomain: (query: Bytes | DnsMessage | DnsPacketView | DnsEditor) => Uint8Array;
  readonly servfail: (
    query: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    options?: ErrorReplyOptions,
  ) => Uint8Array;
  readonly error: typeof buildErrorReply;
} = Object.assign(replyInternal, {
  ips: buildIpReply,
  nodata: (
    queryInput: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    options?: { ttl?: number | undefined },
  ) => buildIpReply(queryInput, [], { rtype: TYPES.A, ttl: options?.ttl ?? 60, rcode: 0 }),
  nxdomain: (queryInput: Bytes | DnsMessage | DnsPacketView | DnsEditor) =>
    buildIpReply(queryInput, [], { rtype: TYPES.A, ttl: 60, rcode: 3 }),
  servfail: (
    queryInput: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    options?: ErrorReplyOptions,
  ) => buildErrorReply(queryInput, 2, options),
  error: buildErrorReply,
});

// ---------------------------------------------------------------------------
// Plain DnsMessage Record Helpers (used by `DnsEditor` and `rr.*`)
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

export function rewriteQuery<T extends DnsMessage>(
  message: T,
  next: RewriteQueryInput,
  index = 0,
): T {
  if (!Number.isInteger(index) || index < 0 || index >= message.questions.length) {
    throw new RangeError(`question index ${index} out of range`);
  }
  const question = message.questions[index]!;
  let changed = false;
  if (typeof next === 'string') {
    if (next.length === 0) throw new TypeError('question name must be non-empty');
    if (normalizeDomainName(question.name) !== normalizeDomainName(next)) {
      changed = true;
    }
    question.name = next;
  } else {
    let nextName = question.name;
    let nextRtype = question.rtype;
    let nextClass = question.class;
    if (next.name !== undefined) {
      if (typeof next.name !== 'string' || next.name.length === 0) {
        throw new TypeError('question name must be a non-empty string');
      }
      if (normalizeDomainName(question.name) !== normalizeDomainName(next.name)) {
        changed = true;
      }
      nextName = next.name;
    }
    if (next.rtype !== undefined) {
      nextRtype = resolveRtype(next.rtype);
      if (nextRtype !== question.rtype) changed = true;
    }
    if (next.class !== undefined) {
      nextClass = u16(next.class, 'class');
      if (nextClass !== question.class) changed = true;
    }
    question.name = nextName;
    question.rtype = nextRtype;
    question.class = nextClass;
  }
  if (changed) {
    message.flags &= ~FLAGS.AD;
  }
  return message;
}
