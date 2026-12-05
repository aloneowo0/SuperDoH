/**
 * Zero-network Encrypted Client Hello (ECH) config parsing, wire inspection, and HTTPS/SVCB record helpers
 * backed by native Rust/WASM (`octseq::Parser`, `base64`, and `domain`).
 */

import { getWasm } from './binding.js';
import { SVC_PARAMS, TYPES, getSvcParam, normalizeDomainName, setSvcParam } from './core.js';
import type { Bytes, DnsMessage, DnsQuestion, DnsRecord, ServiceBinding } from './types.js';

/** RFC 9849 / draft-ietf-tls-esni-18 ECHConfig version identifier (`0xfe0d`). */
export const ECH_VERSION_DRAFT_18 = 0xfe0d as const;

export type EchConfigErrorCode = 'INVALID_BASE64' | 'LIMIT' | 'MALFORMED';

/** Error thrown when an ECHConfigList is malformed, non-canonical, or exceeds wire limits. */
export class EchConfigError extends Error {
  readonly code: EchConfigErrorCode;

  constructor(code: EchConfigErrorCode, message: string, options?: ErrorOptions | undefined) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'EchConfigError';
    this.code = code;
  }
}

export interface EchCipherSuite {
  kdfId: number;
  aeadId: number;
}

export interface EchExtension {
  type: number;
  data: Uint8Array;
}

export interface UnknownEchConfig {
  version: number;
  known: false;
  contents: Uint8Array;
}

export interface KnownEchConfig {
  version: typeof ECH_VERSION_DRAFT_18;
  known: true;
  contents: Uint8Array;
  configId: number;
  kemId: number;
  publicKey: Uint8Array;
  cipherSuites: EchCipherSuite[];
  maximumNameLength: number;
  publicName: string;
  extensions: EchExtension[];
}

export type ParsedEchConfig = KnownEchConfig | UnknownEchConfig;

export interface ParsedEchConfigList {
  /** Independent copy of the raw ECHConfigList wire bytes. */
  bytes: Uint8Array;
  /** Canonical standard Base64 representation suitable for HTTPS/SVCB SvcParam key 5. */
  base64: string;
  /** Decoded ECHConfig entries (version `0xfe0d` parsed in full; unknown versions preserved losslessly). */
  configs: ParsedEchConfig[];
}

export interface ExtractHttpsEchOptions {
  /** Only extract from HTTPS answer records matching this owner name (case-insensitive, trailing dot ignored). */
  name?: string | undefined;
  /** When `true`, parse each extracted ECHConfigList into a `ParsedEchConfigList`. Default `false`. */
  parse?: boolean | undefined;
}

export interface ApplyHttpsEchOptions {
  /** Only update HTTPS answer records matching this owner name (case-insensitive, trailing dot ignored). */
  name?: string | undefined;
  /** Optional predicate invoked for each candidate ServiceMode HTTPS answer record. */
  predicate?: ((record: DnsRecord) => boolean) | undefined;
}

export interface ApplyHttpsEchResult {
  /** Number of ServiceMode HTTPS answer records updated. */
  changed: number;
  /** Deduplicated RRsets modified by the update, for DNSSEC RRSIG/AD invalidation. */
  invalidatedRrsets: DnsQuestion[];
}

export interface HttpsWireSummary {
  /** Full 12-bit RCODE (including extended OPT RCODE). */
  rcode: number;
  /** Total RR count in the Answer section. */
  answerCount: number;
  /** Number of ServiceMode (`priority > 0`) HTTPS records in the Answer section. */
  serviceModeCount: number;
  /** Distinct canonical Base64 ECHConfigList strings found in ServiceMode HTTPS answers. */
  echConfigs: string[];
  /** UTF-8 ALPN protocol IDs from the first ServiceMode HTTPS answer carrying ALPN. */
  alpn: string[];
  /** Raw 4-byte IPv4 hint octets across ServiceMode HTTPS answers. */
  ipv4Hints: Uint8Array[];
  /** Raw 16-byte IPv6 hint octets across ServiceMode HTTPS answers. */
  ipv6Hints: Uint8Array[];
}

export interface RewriteHttpsEchOptions {
  /** Fallback ALPN list injected when synthesizing or when an HTTPS answer lacks ALPN. */
  alpn?: readonly string[] | undefined;
  /** Strip CNAME chains and synthesize a single clean ServiceMode HTTPS record (`priority = 1, target = "."`). */
  stripCname?: boolean | undefined;
  /** TTL (seconds) used when synthesizing a fresh ServiceMode HTTPS record. Default `300`. */
  ttl?: number | undefined;
}

export type RewriteHttpsEchStatus = 'injected' | 'built' | 'rcode_not_noerror' | 'failed';

export interface RewriteHttpsEchResult {
  readonly wire: Uint8Array;
  readonly changed: boolean;
  readonly status: RewriteHttpsEchStatus;
}

interface RawParsedEchDto {
  bytes: number[];
  base64: string;
  configs: Array<
    | {
        version: typeof ECH_VERSION_DRAFT_18;
        known: true;
        contents: number[];
        configId: number;
        kemId: number;
        publicKey: number[];
        cipherSuites: EchCipherSuite[];
        maximumNameLength: number;
        publicName: string;
        extensions: Array<{ type: number; data: number[] }>;
      }
    | {
        version: number;
        known: false;
        contents: number[];
      }
  >;
}

function toBytesView(input: Bytes): Uint8Array {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (Array.isArray(input)) {
    const out = new Uint8Array(input.length);
    for (let i = 0; i < input.length; i++) {
      const byte = input[i];
      if (typeof byte !== 'number' || !Number.isInteger(byte) || byte < 0 || byte > 255) {
        throw new TypeError('Invalid byte array element.');
      }
      out[i] = byte;
    }
    return out;
  }
  throw new TypeError('Expected a Base64 string, ArrayBuffer, ArrayBufferView, or byte array.');
}

function mapWasmEchError(error: unknown): EchConfigError {
  const raw = error instanceof Error ? error.message : String(error);
  if (raw.startsWith('INVALID_BASE64:')) {
    return new EchConfigError('INVALID_BASE64', raw.slice('INVALID_BASE64:'.length));
  }
  if (raw.startsWith('LIMIT:')) {
    return new EchConfigError('LIMIT', raw.slice('LIMIT:'.length));
  }
  if (raw.startsWith('MALFORMED:')) {
    return new EchConfigError('MALFORMED', raw.slice('MALFORMED:'.length));
  }
  return new EchConfigError('MALFORMED', raw);
}

/**
 * Parse an RFC 9849 / draft-18 ECHConfigList from a Base64/Base64url string or raw wire bytes
 * via native Rust `octseq::Parser` and `base64`.
 */
export function parseEchConfigList(input: string | Bytes): ParsedEchConfigList {
  let jsonStr: string;
  if (typeof input === 'string') {
    try {
      jsonStr = getWasm().parseEchConfigListStrJson(input);
    } catch (error) {
      throw mapWasmEchError(error);
    }
  } else {
    const view = toBytesView(input);
    try {
      jsonStr = getWasm().parseEchConfigListBytesJson(view);
    } catch (error) {
      throw mapWasmEchError(error);
    }
  }

  const dto = JSON.parse(jsonStr) as RawParsedEchDto;
  return {
    bytes: Uint8Array.from(dto.bytes),
    base64: dto.base64,
    configs: dto.configs.map((cfg) =>
      cfg.known
        ? {
            version: ECH_VERSION_DRAFT_18,
            known: true,
            contents: Uint8Array.from(cfg.contents),
            configId: cfg.configId,
            kemId: cfg.kemId,
            publicKey: Uint8Array.from(cfg.publicKey),
            cipherSuites: cfg.cipherSuites,
            maximumNameLength: cfg.maximumNameLength,
            publicName: cfg.publicName,
            extensions: cfg.extensions.map((ext) => ({
              type: ext.type,
              data: Uint8Array.from(ext.data),
            })),
          }
        : {
            version: cfg.version,
            known: false,
            contents: Uint8Array.from(cfg.contents),
          },
    ),
  };
}

/**
 * Single-pass zero-AST wire inspection of an `HTTPS(65)` DNS response:
 * extracts full 12-bit RCODE, ServiceMode record count, distinct Base64 ECH configs,
 * ALPN strings, and raw `ipv4hint` / `ipv6hint` byte arrays directly in WASM.
 */
export function inspectHttpsWire(responseWire: Bytes): HttpsWireSummary {
  const raw = toBytesView(responseWire);
  let jsonStr: string;
  try {
    jsonStr = getWasm().inspectHttpsWireJson(raw);
  } catch (error) {
    throw error instanceof Error ? error : new Error(String(error));
  }
  const dto = JSON.parse(jsonStr) as {
    rcode: number;
    answerCount: number;
    serviceModeCount: number;
    echConfigs: string[];
    alpn: string[];
    ipv4Hints: number[][];
    ipv6Hints: number[][];
  };
  return {
    rcode: dto.rcode,
    answerCount: dto.answerCount,
    serviceModeCount: dto.serviceModeCount,
    echConfigs: dto.echConfigs,
    alpn: dto.alpn,
    ipv4Hints: dto.ipv4Hints.map((b) => Uint8Array.from(b)),
    ipv6Hints: dto.ipv6Hints.map((b) => Uint8Array.from(b)),
  };
}

/**
 * Single-pass `wire -> wire` HTTPS(65) ECH injection or synthesis in native Rust WASM:
 * updates ServiceMode records (preserving CNAMEs unless `stripCname: true`) or synthesizes
 * a clean ServiceMode record when none exist, clearing `TC`/`AD`, stripping `TSIG`/`SIG(0)`,
 * and selectively stripping covered `HTTPS` `RRSIG`s with `StaticCompressor` name compression.
 */
export function rewriteHttpsEchWire(
  responseWire: Bytes,
  queryWire: Bytes,
  echConfig: string | Bytes,
  options: RewriteHttpsEchOptions = {},
): RewriteHttpsEchResult {
  const rawResp = toBytesView(responseWire);
  const rawQuery = toBytesView(queryWire);
  const echBytes =
    typeof echConfig === 'string'
      ? (() => {
          try {
            return getWasm().decodeEchBase64(echConfig);
          } catch (error) {
            throw mapWasmEchError(error);
          }
        })()
      : toBytesView(echConfig);
  const alpnJson = JSON.stringify(options.alpn ?? []);
  const stripCname = options.stripCname === true;
  const ttl = options.ttl ?? 300;

  let jsonStr: string;
  try {
    jsonStr = getWasm().rewriteHttpsEchWireJson(
      rawResp,
      rawQuery,
      echBytes,
      alpnJson,
      stripCname,
      ttl >>> 0,
    );
  } catch (error) {
    throw error instanceof Error ? error : new Error(String(error));
  }

  const dto = JSON.parse(jsonStr) as {
    changed: boolean;
    status: RewriteHttpsEchStatus;
    wire?: number[] | undefined;
  };
  return {
    wire: dto.wire !== undefined ? Uint8Array.from(dto.wire) : rawResp,
    changed: dto.changed,
    status: dto.status,
  };
}

function getServiceBinding(record: DnsRecord): ServiceBinding | null {
  if (record.rtype === TYPES.HTTPS && 'Https' in record.rdata) {
    return record.rdata.Https;
  }
  if (record.rtype === TYPES.SVCB && 'Svcb' in record.rdata) {
    return record.rdata.Svcb;
  }
  return null;
}

/**
 * Read the Base64 ECH parameter (SvcParam key 5) from a ServiceMode HTTPS or SVCB record.
 * Returns `undefined` if the record is not a ServiceMode HTTPS/SVCB record or has no ECH parameter.
 */
export function getHttpsEch(record: DnsRecord): string | undefined {
  const svc = getServiceBinding(record);
  if (svc === null || svc.priority === 0) return undefined;
  const value = getSvcParam(record, SVC_PARAMS.ECH);
  return typeof value === 'string' ? value : undefined;
}

/**
 * Validate an ECHConfigList via `parseEchConfigList` and write it to SvcParam key 5
 * on a ServiceMode HTTPS or SVCB record.
 */
export function setHttpsEch<T extends DnsRecord>(record: T, echConfig: string | Bytes): T {
  const svc = getServiceBinding(record);
  if (svc === null) {
    throw new TypeError('Expected a structured HTTPS or SVCB record.');
  }
  if (svc.priority === 0) {
    throw new TypeError('Cannot set ECH parameter on an AliasMode (priority 0) record.');
  }
  const parsed = parseEchConfigList(echConfig);
  return setSvcParam(record, SVC_PARAMS.ECH, parsed.base64);
}

/**
 * Extract distinct ECH configurations from ServiceMode HTTPS records in `message.answers`.
 * Returns canonical Base64 strings by default, or `ParsedEchConfigList[]` when `{ parse: true }`.
 */
export function extractHttpsEch(
  message: DnsMessage,
  options?: { name?: string | undefined; parse?: false | undefined } | undefined,
): string[];
export function extractHttpsEch(
  message: DnsMessage,
  options: { name?: string | undefined; parse: true },
): ParsedEchConfigList[];
export function extractHttpsEch(
  message: DnsMessage,
  options?: ExtractHttpsEchOptions | undefined,
): string[] | ParsedEchConfigList[];
export function extractHttpsEch(
  message: DnsMessage,
  options?: ExtractHttpsEchOptions | undefined,
): string[] | ParsedEchConfigList[] {
  const targetName = options?.name !== undefined ? normalizeDomainName(options.name) : undefined;
  const shouldParse = options?.parse === true;
  const seen = new Set<string>();
  const base64List: string[] = [];
  const parsedList: ParsedEchConfigList[] = [];

  for (const record of message.answers) {
    if (record.rtype !== TYPES.HTTPS || !('Https' in record.rdata)) continue;
    if (record.rdata.Https.priority === 0) continue;
    if (targetName !== undefined && normalizeDomainName(record.name) !== targetName) continue;

    const encoded = getHttpsEch(record);
    if (encoded === undefined || seen.has(encoded)) continue;
    seen.add(encoded);

    if (shouldParse) {
      parsedList.push(parseEchConfigList(encoded));
    } else {
      base64List.push(encoded);
    }
  }

  return shouldParse ? parsedList : base64List;
}

/**
 * Apply a validated ECHConfigList to matching ServiceMode HTTPS records in `message.answers`.
 * Returns the number of modified records and the affected RRsets so callers or `DnsEditor`
 * can invalidate covered DNSSEC `RRSIG` records and clear `AD`.
 */
export function applyHttpsEch(
  message: DnsMessage,
  echConfig: string | Bytes,
  options: ApplyHttpsEchOptions = {},
): ApplyHttpsEchResult {
  const parsed = parseEchConfigList(echConfig);
  const targetName = options.name !== undefined ? normalizeDomainName(options.name) : undefined;
  const predicate = options.predicate;

  let changed = 0;
  const invalidatedRrsets: DnsQuestion[] = [];
  const invalidatedKeys = new Set<string>();

  for (const record of message.answers) {
    if (record.rtype !== TYPES.HTTPS || !('Https' in record.rdata)) continue;
    if (record.rdata.Https.priority === 0) continue;
    if (targetName !== undefined && normalizeDomainName(record.name) !== targetName) continue;
    if (predicate !== undefined && !predicate(record)) continue;

    if (getHttpsEch(record) === parsed.base64) continue;

    setSvcParam(record, SVC_PARAMS.ECH, parsed.base64);
    changed++;

    const key = `${normalizeDomainName(record.name)}\0${record.rtype}\0${record.class}`;
    if (!invalidatedKeys.has(key)) {
      invalidatedKeys.add(key);
      invalidatedRrsets.push({
        name: record.name,
        rtype: record.rtype,
        class: record.class,
      });
    }
  }

  return { changed, invalidatedRrsets };
}
