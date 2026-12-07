/**
 * Zero-network Encrypted Client Hello (ECH) config parsing, wire inspection, and HTTPS/SVCB record helpers
 * backed by native Rust/WASM (`octseq::Parser`, `base64`, and `domain`).
 */

import { getWasm } from './binding.js';
import {
  SVC_PARAMS,
  TEXT_ENCODER,
  TYPES,
  getSvcParam,
  inspectHttpsWireInternal,
  isDnsMessage,
  normalizeDomainName,
  parse,
  resolveWireBytes,
  setSvcParam,
  toBytes,
  toError,
  type DnsPacketView,
} from './core.js';
import type { DnsEditor } from './editor.js';
import type {
  ByteData,
  Bytes,
  DnsMessage,
  DnsQuestion,
  DnsRecord,
  HttpsSummary,
  ServiceBinding,
} from './types.js';

export type { HttpsSummary };
export type HttpsWireSummary = HttpsSummary;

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

export interface FilteredEchConfigList {
  /** Reassembled ECHConfigList wire bytes (`[u16 totalLen, ...keptEntries]`). */
  bytes: Uint8Array;
  /** Canonical standard Base64 representation suitable for HTTPS/SVCB SvcParam key 5. */
  base64: string;
  /** Filtered known draft-18 ECH configurations. */
  configs: KnownEchConfig[];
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
  /** Optional fallback/override ALPN protocols. */
  alpn?: readonly (string | ByteData)[] | undefined;
  /** Replace existing `alpn` (key 1) on ServiceMode HTTPS records with `alpn`. */
  overrideAlpn?: boolean | undefined;
  /** Strip `ipv4hint` (key 4) and `ipv6hint` (key 6) from ServiceMode HTTPS records. */
  stripHints?: boolean | undefined;
  /** Strip `CNAME` records in answers before applying/synthesizing HTTPS. */
  stripCname?: boolean | undefined;
  /** Synthesize a clean ServiceMode HTTPS record with this TTL when none exist. */
  synthesizeTtl?: number | undefined;
}

export interface ApplyHttpsEchResult {
  /** Number of ServiceMode HTTPS answer records updated. */
  changed: number;
  /** Deduplicated RRsets modified by the update, for DNSSEC RRSIG/AD invalidation. */
  invalidatedRrsets: DnsQuestion[];
}

export interface RewriteHttpsEchOptions {
  /** Fallback ALPN list injected when synthesizing or when an HTTPS answer lacks ALPN (or replacing ALPN when `overrideAlpn: true`). */
  alpn?: readonly string[] | undefined;
  /** Strip CNAME chains and synthesize a single clean ServiceMode HTTPS record (`priority = 1, target = "."`). */
  stripCname?: boolean | undefined;
  /** Strip `ipv4hint` (key 4) and `ipv6hint` (key 6) from ServiceMode HTTPS records so clients use rewritten A/AAAA answers. */
  stripHints?: boolean | undefined;
  /** Replace existing `alpn` (key 1) on ServiceMode HTTPS records with `options.alpn`. */
  overrideAlpn?: boolean | undefined;
  /** TTL (seconds) used when synthesizing a fresh ServiceMode HTTPS record. Default `300`. */
  ttl?: number | undefined;
}

export type RewriteHttpsEchStatus =
  | 'injected'
  | 'built'
  | 'unchanged'
  | 'rcode_not_noerror'
  | 'failed';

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

export function mapWasmEchError(error: unknown): EchConfigError {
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

function mapRawKnownConfig(cfg: {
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
}): KnownEchConfig {
  return {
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
  };
}

export function packAlpnWire(alpn: readonly (string | ByteData)[]): Uint8Array {
  if (alpn.length === 0) return new Uint8Array(0);
  const parts: Uint8Array[] = [];
  let total = 0;
  for (let i = 0; i < alpn.length; i++) {
    const item = alpn[i]!;
    const bytes = typeof item === 'string' ? TEXT_ENCODER.encode(item) : toBytes(item);
    if (bytes.byteLength === 0 || bytes.byteLength > 255) {
      throw new RangeError('ALPN ID length must be 1..255');
    }
    parts.push(bytes);
    total += 1 + bytes.byteLength;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]!;
    out[pos++] = p.byteLength;
    out.set(p, pos);
    pos += p.byteLength;
  }
  return out;
}

export function decodeEchInputBytes(echConfig: string | Bytes): Uint8Array {
  if (typeof echConfig === 'string') {
    try {
      return getWasm().decodeEchBase64(echConfig);
    } catch (error) {
      throw mapWasmEchError(error);
    }
  }
  return toBytes(echConfig);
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
    let view: Uint8Array;
    try {
      view = toBytes(input);
    } catch (error) {
      throw new TypeError(error instanceof Error ? error.message : String(error));
    }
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
        ? mapRawKnownConfig(cfg)
        : {
            version: cfg.version,
            known: false,
            contents: Uint8Array.from(cfg.contents),
          },
    ),
  };
}

/**
 * Filter an RFC 9849 `ECHConfigList` by `publicName` (string) or a predicate over `KnownEchConfig`,
 * reassembling the 2-byte length header and kept entries in a single pass with zero re-validation.
 */
export function filterEchConfigList(
  input: string | Bytes,
  filter: string | ((config: KnownEchConfig) => boolean),
): FilteredEchConfigList {
  if (typeof filter === 'string') {
    let res: { bytes: Uint8Array; base64: string; configsJson: string };
    if (typeof input === 'string') {
      try {
        res = getWasm().filterEchConfigListStr(input, filter) as {
          bytes: Uint8Array;
          base64: string;
          configsJson: string;
        };
      } catch (error) {
        throw mapWasmEchError(error);
      }
    } else {
      let view: Uint8Array;
      try {
        view = toBytes(input);
      } catch (error) {
        throw new TypeError(error instanceof Error ? error.message : String(error));
      }
      try {
        res = getWasm().filterEchConfigListBytes(view, filter) as {
          bytes: Uint8Array;
          base64: string;
          configsJson: string;
        };
      } catch (error) {
        throw mapWasmEchError(error);
      }
    }
    const rawConfigs = JSON.parse(res.configsJson) as Array<
      Extract<RawParsedEchDto['configs'][number], { known: true }>
    >;
    return {
      bytes: res.bytes,
      base64: res.base64,
      configs: rawConfigs.map(mapRawKnownConfig),
    };
  }

  if (typeof filter !== 'function') {
    throw new TypeError('filter must be a publicName string or predicate function');
  }

  const parsed = parseEchConfigList(input);
  const kept: KnownEchConfig[] = [];
  let bodyLen = 0;
  for (let i = 0; i < parsed.configs.length; i++) {
    const cfg = parsed.configs[i]!;
    if (cfg.known && filter(cfg)) {
      kept.push(cfg);
      bodyLen += 4 + cfg.contents.byteLength;
    }
  }
  const bytes = new Uint8Array(2 + bodyLen);
  bytes[0] = (bodyLen >>> 8) & 0xff;
  bytes[1] = bodyLen & 0xff;
  let pos = 2;
  for (let i = 0; i < kept.length; i++) {
    const cfg = kept[i]!;
    bytes[pos++] = (cfg.version >>> 8) & 0xff;
    bytes[pos++] = cfg.version & 0xff;
    const len = cfg.contents.byteLength;
    bytes[pos++] = (len >>> 8) & 0xff;
    bytes[pos++] = len & 0xff;
    bytes.set(cfg.contents, pos);
    pos += len;
  }
  return {
    bytes,
    base64: getWasm().encodeEchBase64(bytes),
    configs: kept,
  };
}

const REWRITE_STATUS_CODES: readonly RewriteHttpsEchStatus[] = [
  'injected',
  'built',
  'unchanged',
  'rcode_not_noerror',
  'failed',
];

/**
 * Single-pass zero-AST wire inspection of an `HTTPS(65)` DNS response:
 * extracts full 12-bit RCODE, ServiceMode record count, distinct Base64 ECH configs,
 * ALPN strings, and raw `ipv4hint` / `ipv6hint` byte arrays directly in WASM.
 */
export function inspectHttps(responseWire: Bytes | DnsPacketView | DnsEditor): HttpsSummary {
  return inspectHttpsWireInternal(responseWire);
}

/**
 * Single-pass `wire -> wire` HTTPS(65) ECH injection or synthesis in native Rust WASM:
 * updates ServiceMode records (preserving CNAMEs unless `stripCname: true`) or synthesizes
 * a clean ServiceMode record when none exist, clearing `TC`/`AD`, stripping `TSIG`/`SIG(0)`,
 * and selectively stripping covered `HTTPS` `RRSIG`s with `StaticCompressor` name compression.
 */
export function rewriteHttpsEch(
  responseWire: Bytes | DnsPacketView | DnsEditor,
  queryWire: Bytes | DnsPacketView | DnsEditor,
  echConfig: string | Bytes,
  options: RewriteHttpsEchOptions = {},
): RewriteHttpsEchResult {
  const rawResp = resolveWireBytes(responseWire);
  const rawQuery = resolveWireBytes(queryWire);
  const echBytes =
    typeof echConfig === 'string'
      ? decodeEchInputBytes(echConfig)
      : parseEchConfigList(echConfig).bytes;
  const alpnPacked = options.alpn ? packAlpnWire(options.alpn) : new Uint8Array(0);
  const stripCname = options.stripCname === true;
  const stripHints = options.stripHints === true;
  const overrideAlpn = options.overrideAlpn === true;
  const ttl = options.ttl ?? 300;

  let bin: Uint8Array;
  try {
    bin = getWasm().rewriteHttpsEchWireBin(
      rawResp,
      rawQuery,
      echBytes,
      alpnPacked,
      stripCname,
      stripHints,
      overrideAlpn,
      ttl >>> 0,
    );
  } catch (error) {
    throw toError(error);
  }

  const status = REWRITE_STATUS_CODES[bin[0]!] ?? 'failed';
  const changed = bin[1] === 1;
  return {
    wire: bin.byteLength > 2 ? bin.slice(2) : rawResp,
    changed,
    status,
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
 * Extract distinct ECH configurations from DNS wire bytes or `message.answers`.
 * Returns canonical Base64 strings by default, or `ParsedEchConfigList[]` when `{ parse: true }`.
 */
export function extractHttpsEch(
  input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  options?: { name?: string | undefined; parse?: false | undefined } | undefined,
): string[];
export function extractHttpsEch(
  input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  options: { name?: string | undefined; parse: true },
): ParsedEchConfigList[];
export function extractHttpsEch(
  input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  options?: ExtractHttpsEchOptions | undefined,
): string[] | ParsedEchConfigList[];
export function extractHttpsEch(
  input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  options?: ExtractHttpsEchOptions | undefined,
): string[] | ParsedEchConfigList[] {
  const shouldParse = options?.parse === true;
  if (!isDnsMessage(input) && options?.name === undefined) {
    const configs = inspectHttpsWireInternal(input).echConfigs;
    return shouldParse ? configs.map((c) => parseEchConfigList(c)) : configs;
  }

  const message = isDnsMessage(input) ? input : parse(resolveWireBytes(input));
  const targetName = options?.name !== undefined ? normalizeDomainName(options.name) : undefined;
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

export function removeSvcParamWithMandatory(svc: ServiceBinding, key: number): boolean {
  const before = svc.params.length;
  svc.params = svc.params.filter((v) => v.key !== key);
  if (svc.params.length === before) return false;
  if (key !== SVC_PARAMS.MANDATORY) {
    const mandIdx = svc.params.findIndex((v) => v.key === SVC_PARAMS.MANDATORY);
    if (mandIdx !== -1) {
      const mand = svc.params[mandIdx]!;
      const raw = toBytes(mand.data);
      const kept: number[] = [];
      for (let i = 0; i + 1 < raw.byteLength; i += 2) {
        const k = (raw[i]! << 8) | raw[i + 1]!;
        if (k !== key) {
          kept.push(raw[i]!, raw[i + 1]!);
        }
      }
      if (kept.length === 0) {
        svc.params.splice(mandIdx, 1);
      } else {
        mand.data = kept;
      }
    }
  }
  return true;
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
  const stripHints = options.stripHints === true;
  const overrideAlpn = options.overrideAlpn === true;
  const stripCname = options.stripCname === true;
  const alpnList = options.alpn;
  const hasAlpn = alpnList !== undefined && alpnList.length > 0;

  let changed = 0;
  const invalidatedRrsets: DnsQuestion[] = [];
  const invalidatedKeys = new Set<string>();
  const track = (name: string, rtype: number, rclass: number) => {
    const key = `${normalizeDomainName(name)}\0${rtype}\0${rclass}`;
    if (!invalidatedKeys.has(key)) {
      invalidatedKeys.add(key);
      invalidatedRrsets.push({ name, rtype, class: rclass });
    }
  };

  if (stripCname) {
    const kept: DnsRecord[] = [];
    for (const r of message.answers) {
      if (r.rtype === TYPES.CNAME) {
        track(r.name, r.rtype, r.class);
        changed++;
      } else {
        kept.push(r);
      }
    }
    message.answers = kept;
  }

  let matchedServiceMode = false;
  for (const record of message.answers) {
    if (record.rtype !== TYPES.HTTPS || !('Https' in record.rdata)) continue;
    if (record.rdata.Https.priority === 0) continue;
    if (targetName !== undefined && normalizeDomainName(record.name) !== targetName) continue;
    if (predicate !== undefined && !predicate(record)) continue;

    matchedServiceMode = true;
    const svc = record.rdata.Https;
    let modified = false;
    if (stripHints) {
      if (removeSvcParamWithMandatory(svc, SVC_PARAMS.IPV4HINT)) modified = true;
      if (removeSvcParamWithMandatory(svc, SVC_PARAMS.IPV6HINT)) modified = true;
    }
    if (overrideAlpn) {
      if (removeSvcParamWithMandatory(svc, SVC_PARAMS.NO_DEFAULT_ALPN)) modified = true;
      if (hasAlpn) {
        setSvcParam(record, SVC_PARAMS.ALPN, alpnList);
        modified = true;
      } else if (removeSvcParamWithMandatory(svc, SVC_PARAMS.ALPN)) {
        modified = true;
      }
    } else if (hasAlpn && !svc.params.some((p) => p.key === SVC_PARAMS.ALPN)) {
      setSvcParam(record, SVC_PARAMS.ALPN, alpnList);
      modified = true;
    }

    if (getHttpsEch(record) !== parsed.base64) {
      setSvcParam(record, SVC_PARAMS.ECH, parsed.base64);
      modified = true;
    }

    if (modified) {
      changed++;
      track(record.name, record.rtype, record.class);
    }
  }

  if (!matchedServiceMode && options.synthesizeTtl !== undefined) {
    const owner = options.name ?? message.questions[0]?.name ?? '.';
    const rec: DnsRecord = {
      name: owner,
      rtype: TYPES.HTTPS,
      class: 1,
      ttl: options.synthesizeTtl,
      rdata: { Https: { priority: 1, target: '.', params: [] } },
    };
    if (hasAlpn) {
      setSvcParam(rec, SVC_PARAMS.ALPN, alpnList);
    }
    setSvcParam(rec, SVC_PARAMS.ECH, parsed.base64);
    message.answers.push(rec);
    changed++;
    track(owner, TYPES.HTTPS, 1);
  }

  return { changed, invalidatedRrsets };
}

/** Cohesive RFC 9849 Encrypted Client Hello (ECH) toolkit (`ech.*`). */
export const ech = Object.freeze({
  VERSION_DRAFT_18: ECH_VERSION_DRAFT_18,
  parseConfigList: parseEchConfigList,
  filterConfigList: filterEchConfigList,
  inspect: inspectHttps,
  rewrite: rewriteHttpsEch,
  get: getHttpsEch,
  set: setHttpsEch,
  extract: extractHttpsEch,
  apply: applyHttpsEch,
});
