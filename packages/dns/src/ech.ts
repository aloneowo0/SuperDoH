/**
 * Pure zero-network Encrypted Client Hello (ECH) config parsing and HTTPS/SVCB record helpers.
 * Parses RFC 9849 / draft-ietf-tls-esni-18 ECHConfigList structures without performing any network I/O.
 */

import { SVC_PARAMS, TYPES, getSvcParam, normalizeDomainName, setSvcParam } from './core.js';
import type { Bytes, DnsMessage, DnsQuestion, DnsRecord, ServiceBinding } from './types.js';

/** RFC 9849 / draft-ietf-tls-esni-18 ECHConfig version identifier (`0xfe0d`). */
export const ECH_VERSION_DRAFT_18 = 0xfe0d as const;

const MAX_ECH_CONFIG_LIST_BYTES = 65537;
const MAX_ECH_CONFIG_LIST_BASE64_CHARS = 87384;
const HPKE_KEM_DHKEM_X25519_HKDF_SHA256 = 0x0020;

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

function bytesToBase64(data: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < data.byteLength; i += 4096) {
    const slice = data.subarray(i, i + 4096);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function base64CharValue(code: number): number {
  if (code >= 65 && code <= 90) return code - 65; // A-Z -> 0..25
  if (code >= 97 && code <= 122) return code - 71; // a-z -> 26..51
  if (code >= 48 && code <= 57) return code + 4; // 0-9 -> 52..61
  if (code === 43 || code === 45) return 62; // '+' or '-'
  if (code === 47 || code === 95) return 63; // '/' or '_'
  return -1;
}

function isCanonicalBase64Tail(input: string, significantLength: number): boolean {
  const rem = significantLength & 3;
  if (rem === 0) return true;
  if (rem === 1) return false;
  const lastVal = base64CharValue(input.charCodeAt(significantLength - 1));
  if (lastVal < 0) return false;
  return rem === 2 ? (lastVal & 0x0f) === 0 : (lastVal & 0x03) === 0;
}

function decodeBase64String(input: string): { bytes: Uint8Array; base64: string } {
  if (input.length === 0) {
    throw new EchConfigError('INVALID_BASE64', 'ECHConfigList Base64 string must not be empty.');
  }
  if (input.length > MAX_ECH_CONFIG_LIST_BASE64_CHARS) {
    throw new EchConfigError('LIMIT', 'ECHConfigList exceeds its uint16 vector size.');
  }

  const isStandard = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
    input,
  );
  const isPaddedBase64Url =
    !isStandard && /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2}==|[A-Za-z0-9_-]{3}=)$/.test(input);
  const isUnpaddedBase64Url =
    !isStandard &&
    !isPaddedBase64Url &&
    (input.length & 3) !== 1 &&
    /^[A-Za-z0-9_-]+$/.test(input);
  if (!isStandard && !isPaddedBase64Url && !isUnpaddedBase64Url) {
    throw new EchConfigError(
      'INVALID_BASE64',
      'ECHConfigList must be valid Base64 or Base64url.',
    );
  }

  const significantLength = input.endsWith('==')
    ? input.length - 2
    : input.endsWith('=')
      ? input.length - 1
      : input.length;

  if (!isCanonicalBase64Tail(input, significantLength)) {
    throw new EchConfigError(
      'INVALID_BASE64',
      isStandard ? 'Non-canonical Base64 ECHConfigList.' : 'Non-canonical Base64url ECHConfigList.',
    );
  }

  let standard: string;
  if (isStandard) {
    standard = input;
  } else {
    let converted = input;
    if (converted.indexOf('-') !== -1) converted = converted.replace(/-/g, '+');
    if (converted.indexOf('_') !== -1) converted = converted.replace(/_/g, '/');
    if (isPaddedBase64Url) {
      standard = converted;
    } else {
      const rem = converted.length & 3;
      standard = rem === 0 ? converted : rem === 2 ? `${converted}==` : `${converted}=`;
    }
  }

  let binary: string;
  try {
    binary = atob(standard);
  } catch (error) {
    throw new EchConfigError('INVALID_BASE64', 'Invalid Base64 ECHConfigList.', { cause: error });
  }

  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return { bytes: out, base64: standard };
}

function toInputBytes(input: string | Bytes): {
  data: Uint8Array;
  owned: boolean;
  base64?: string;
} {
  if (typeof input === 'string') {
    const decoded = decodeBase64String(input);
    return { data: decoded.bytes, owned: true, base64: decoded.base64 };
  }
  if (input instanceof ArrayBuffer) {
    return { data: new Uint8Array(input), owned: false };
  }
  if (ArrayBuffer.isView(input)) {
    return {
      data: new Uint8Array(input.buffer, input.byteOffset, input.byteLength),
      owned: false,
    };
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
    return { data: out, owned: true };
  }
  throw new TypeError('Expected a Base64 string, ArrayBuffer, ArrayBufferView, or byte array.');
}

class Cursor {
  private readonly data: Uint8Array;
  private offset = 0;

  constructor(data: Uint8Array) {
    this.data = data;
  }

  get remaining(): number {
    return this.data.byteLength - this.offset;
  }

  take(n: number): Uint8Array {
    if (!Number.isInteger(n) || n < 0 || n > this.remaining) {
      throw new EchConfigError('MALFORMED', 'Truncated ECH protocol field.');
    }
    const out = this.data.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  view(n: number): Uint8Array {
    if (!Number.isInteger(n) || n < 0 || n > this.remaining) {
      throw new EchConfigError('MALFORMED', 'Truncated ECH protocol field.');
    }
    const out = this.data.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  uint8(): number {
    if (this.remaining < 1) {
      throw new EchConfigError('MALFORMED', 'Truncated ECH protocol field.');
    }
    const byte = this.data[this.offset];
    if (byte === undefined) {
      throw new EchConfigError('MALFORMED', 'Truncated ECH uint8 field.');
    }
    this.offset += 1;
    return byte;
  }

  uint16(): number {
    if (this.remaining < 2) {
      throw new EchConfigError('MALFORMED', 'Truncated ECH protocol field.');
    }
    const hi = this.data[this.offset];
    const lo = this.data[this.offset + 1];
    if (hi === undefined || lo === undefined) {
      throw new EchConfigError('MALFORMED', 'Truncated ECH uint16 field.');
    }
    this.offset += 2;
    return (hi << 8) | lo;
  }

  vec8View(): Uint8Array {
    return this.view(this.uint8());
  }

  vec16(): Uint8Array {
    return this.take(this.uint16());
  }

  vec16View(): Uint8Array {
    return this.view(this.uint16());
  }

  end(): void {
    if (this.remaining !== 0) {
      throw new EchConfigError('MALFORMED', 'Unexpected trailing ECH bytes.');
    }
  }
}

function parseExtensions(data: Uint8Array): EchExtension[] {
  const cursor = new Cursor(data);
  const seen = new Set<number>();
  const extensions: EchExtension[] = [];
  while (cursor.remaining > 0) {
    const type = cursor.uint16();
    const value = cursor.vec16();
    if (seen.has(type)) {
      throw new EchConfigError('MALFORMED', 'Duplicate ECH extension.');
    }
    seen.add(type);
    extensions.push({ type, data: value });
  }
  return extensions;
}

/**
 * Parse an RFC 9849 / draft-18 ECHConfigList from a Base64/Base64url string or raw wire bytes.
 * Validates structural encoding only; does not establish server identity or key freshness.
 */
export function parseEchConfigList(input: string | Bytes): ParsedEchConfigList {
  const { data, owned, base64 } = toInputBytes(input);
  if (data.byteLength > MAX_ECH_CONFIG_LIST_BYTES) {
    throw new EchConfigError('LIMIT', 'ECHConfigList exceeds its uint16 vector size.');
  }

  const outer = new Cursor(data);
  const list = new Cursor(outer.vec16View());
  outer.end();
  if (list.remaining === 0) {
    throw new EchConfigError('MALFORMED', 'ECHConfigList must not be empty.');
  }

  const configs: ParsedEchConfig[] = [];
  while (list.remaining > 0) {
    const version = list.uint16();
    const contents = list.vec16();
    if (version !== ECH_VERSION_DRAFT_18) {
      configs.push({ version, known: false, contents });
      continue;
    }

    const cfg = new Cursor(contents);
    const configId = cfg.uint8();
    const kemId = cfg.uint16();
    const publicKey = cfg.vec16();
    if (
      publicKey.byteLength === 0 ||
      (kemId === HPKE_KEM_DHKEM_X25519_HKDF_SHA256 && publicKey.byteLength !== 32)
    ) {
      throw new EchConfigError('MALFORMED', 'Invalid ECH public key length.');
    }

    const suitesCursor = new Cursor(cfg.vec16View());
    if (suitesCursor.remaining === 0 || suitesCursor.remaining % 4 !== 0) {
      throw new EchConfigError('MALFORMED', 'Invalid ECH cipher suites.');
    }
    const cipherSuites: EchCipherSuite[] = [];
    while (suitesCursor.remaining > 0) {
      cipherSuites.push({
        kdfId: suitesCursor.uint16(),
        aeadId: suitesCursor.uint16(),
      });
    }

    const maximumNameLength = cfg.uint8();
    const nameBytes = cfg.vec8View();
    const publicName = String.fromCharCode(...nameBytes);
    const labels = publicName.split('.');
    const lastLabel = labels[labels.length - 1];
    if (
      publicName.length === 0 ||
      publicName.length > 253 ||
      lastLabel === undefined ||
      !labels.every(
        (label) =>
          label.length >= 1 &&
          label.length <= 63 &&
          /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label),
      ) ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(lastLabel)
    ) {
      throw new EchConfigError('MALFORMED', 'ECH public_name must be an ASCII DNS hostname.');
    }

    const extensions = parseExtensions(cfg.vec16View());
    cfg.end();

    configs.push({
      version: ECH_VERSION_DRAFT_18,
      known: true,
      contents,
      configId,
      kemId,
      publicKey,
      cipherSuites,
      maximumNameLength,
      publicName,
      extensions,
    });
  }

  return {
    bytes: owned ? data : data.slice(),
    base64: base64 ?? bytesToBase64(data),
    configs,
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
