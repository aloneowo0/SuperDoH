import { getWasm } from './binding.js';
import {
  FLAGS,
  TEXT_ENCODER,
  TYPES,
  addRecords,
  encode,
  getRcode,
  integer,
  isDnsMessage,
  isPacketView,
  normalizeDomainName,
  parse,
  parseIpBytes,
  registerEditorFactory,
  removeEdns,
  removeEdnsOption,
  removeRecords,
  replaceRecords,
  resolveRtype,
  resolveWireBytes,
  rewriteQuery,
  setCookie,
  setEcs,
  setEde,
  setEdns,
  setEdnsOption,
  setKeepalive,
  setPadding,
  setRcode,
  setRecordName,
  setSvcParam,
  setTtl,
  toBytes,
  toError,
  u16,
  u32,
  type DnsPacketView,
} from './core.js';
import {
  applyHttpsEch,
  decodeEchInputBytes,
  mapWasmEchError,
  packAlpnWire,
  parseEchConfigList,
  removeSvcParamWithMandatory,
  type ApplyHttpsEchOptions,
} from './ech.js';
import { rr } from './rr.js';
import type {
  Bytes,
  DnsEditorOptions,
  DnsMessage,
  DnsQuestion,
  DnsRecord,
  Ecs,
  Ede,
  EdnsCookie,
  EdnsInput,
  EncodeOptions,
  MessageSection,
  RecordFilter,
  RewriteQueryInput,
  ServiceRecordOptions,
  TcpKeepalive,
} from './types.js';
import type { WasmPacket } from './wasm/dns_bindgen.js';

export type MutateResult =
  | void
  | readonly DnsQuestion[]
  | { invalidatedRrsets?: readonly DnsQuestion[] | undefined };

export interface HttpsHintsInput {
  ipv4?: readonly string[] | Bytes | null | undefined;
  ipv6?: readonly string[] | Bytes | null | undefined;
}

const EMPTY_BYTES = new Uint8Array(0);

function toEchOrError(error: unknown): Error {
  const raw = error instanceof Error ? error.message : String(error);
  if (
    raw.startsWith('INVALID_BASE64:') ||
    raw.startsWith('LIMIT:') ||
    raw.startsWith('MALFORMED:')
  ) {
    return mapWasmEchError(error);
  }
  return toError(error);
}

function rrsetKey(rrset: DnsQuestion): string {
  return `${normalizeDomainName(rrset.name)}\0${rrset.rtype}\0${rrset.class}`;
}

function sectionIndex(section: MessageSection): number {
  if (section === 'answers') return 0;
  if (section === 'authority') return 1;
  if (section === 'additional') return 2;
  throw new RangeError(`invalid DNS message section: ${String(section)}`);
}

function sectionMask(section?: MessageSection): number {
  if (section === undefined) return 7;
  if (section === 'answers') return 1;
  if (section === 'authority') return 2;
  if (section === 'additional') return 4;
  throw new RangeError(`invalid DNS message section: ${String(section)}`);
}

function packTxtValues(texts: string | readonly string[]): Uint8Array {
  const list = typeof texts === 'string' ? [texts] : texts;
  const encoded: Uint8Array[] = [];
  let total = 0;
  for (let i = 0; i < list.length; i++) {
    const item = list[i]!;
    if (typeof item !== 'string') throw new TypeError('TXT entry must be a string');
    const b = TEXT_ENCODER.encode(item);
    if (b.byteLength > 255) {
      throw new RangeError('TXT character-string exceeds 255 bytes');
    }
    encoded.push(b);
    total += 2 + b.byteLength;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (let i = 0; i < encoded.length; i++) {
    const b = encoded[i]!;
    out[pos++] = (b.byteLength >>> 8) & 0xff;
    out[pos++] = b.byteLength & 0xff;
    out.set(b, pos);
    pos += b.byteLength;
  }
  return out;
}

function packEdnsOptionsWire(options: readonly { code: number; data: Bytes }[]): Uint8Array {
  const parts: Array<{ code: number; bytes: Uint8Array }> = [];
  let total = 0;
  for (let i = 0; i < options.length; i++) {
    const opt = options[i]!;
    const code = u16(opt.code, 'option code');
    const bytes = toBytes(opt.data);
    if (bytes.byteLength > 65535) throw new RangeError('EDNS option exceeds 65535 bytes');
    parts.push({ code, bytes });
    total += 4 + bytes.byteLength;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const { code, bytes } = parts[i]!;
    out[pos++] = (code >>> 8) & 0xff;
    out[pos++] = code & 0xff;
    out[pos++] = (bytes.byteLength >>> 8) & 0xff;
    out[pos++] = bytes.byteLength & 0xff;
    out.set(bytes, pos);
    pos += bytes.byteLength;
  }
  return out;
}

function packIpHints(
  input: readonly string[] | Bytes | null | undefined,
  stride: 4 | 16,
): { update: boolean; packed: Uint8Array } {
  if (input === undefined) {
    return { update: false, packed: EMPTY_BYTES };
  }
  if (input === null) {
    return { update: true, packed: EMPTY_BYTES };
  }
  if (Array.isArray(input)) {
    if (input.length === 0) {
      return { update: true, packed: EMPTY_BYTES };
    }
    if (typeof input[0] === 'string') {
      const out = new Uint8Array(input.length * stride);
      let pos = 0;
      for (let i = 0; i < input.length; i++) {
        const s = input[i];
        if (typeof s !== 'string') throw new TypeError('IP hint entry must be a string');
        const b = parseIpBytes(s);
        if (!b || b.byteLength !== stride) {
          throw new TypeError(`Invalid ${stride === 4 ? 'IPv4' : 'IPv6'} hint: ${s}`);
        }
        out.set(b, pos);
        pos += stride;
      }
      return { update: true, packed: out };
    }
  }
  const bytes = toBytes(input as Bytes);
  if (bytes.byteLength % stride !== 0) {
    throw new RangeError(`Expected multiple of ${stride} bytes for IP hints`);
  }
  return { update: true, packed: bytes };
}

function hintsToStrings(
  input: readonly string[] | Bytes | null | undefined,
  stride: 4 | 16,
): { update: boolean; values: string[] | null } {
  if (input === undefined) return { update: false, values: null };
  if (input === null) return { update: true, values: null };
  if (Array.isArray(input)) {
    if (input.length === 0) return { update: true, values: null };
    if (typeof input[0] === 'string') {
      return { update: true, values: [...(input as readonly string[])] };
    }
  }
  const bytes = toBytes(input as Bytes);
  if (bytes.byteLength === 0) return { update: true, values: null };
  if (bytes.byteLength % stride !== 0) {
    throw new RangeError(`Expected multiple of ${stride} bytes for IP hints`);
  }
  const count = bytes.byteLength / stride;
  const out = new Array<string>(count);
  for (let i = 0; i < count; i++) {
    const off = i * stride;
    if (stride === 4) {
      out[i] = `${bytes[off]!}.${bytes[off + 1]!}.${bytes[off + 2]!}.${bytes[off + 3]!}`;
    } else {
      const groups = new Array<string>(8);
      for (let g = 0; g < 8; g++) {
        groups[g] = (((bytes[off + g * 2]! << 8) | bytes[off + g * 2 + 1]!) >>> 0).toString(16);
      }
      out[i] = groups.join(':');
    }
  }
  return { update: true, values: out };
}

function canUseFastServiceRecord(options?: ServiceRecordOptions): boolean {
  if (!options) return true;
  return (
    options.class === undefined &&
    options.mandatory === undefined &&
    options.noDefaultAlpn !== true &&
    options.dohPath === undefined &&
    options.ohttp !== true &&
    options.tlsSupportedGroups === undefined &&
    options.params === undefined
  );
}

/**
 * Lightweight DNSSEC-safe fluent packet editor backed by a resident WASM `WasmPacket` handle
 * for zero-JSON wire editing, with automatic lazy fallback to `DnsMessage` when accessing `.message`
 * or calling `.mutate()` / JS predicate callbacks.
 */
export class DnsEditor {
  private _wasm: WasmPacket | undefined;
  private _message: DnsMessage | undefined;
  private readonly _invalidated = new Map<string, DnsQuestion>();
  private _questionChanged = false;
  private _padBlockSize: number | undefined;
  private _padUdpPayloadSize: number | undefined;
  private readonly _includeDisplay: boolean = false;
  private _disposed = false;

  constructor(
    input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    options?: DnsEditorOptions,
  ) {
    if (input instanceof DnsEditor) {
      input._assertActive();
      if (options?.clone !== true) {
        return input;
      }
      this._includeDisplay =
        options?.includeDisplay !== undefined
          ? options.includeDisplay === true
          : input._includeDisplay;
      this._padBlockSize = input._padBlockSize;
      this._padUdpPayloadSize = input._padUdpPayloadSize;
      if (input._wasm !== undefined) {
        this._wasm = input._wasm.clonePacket();
      } else if (input._message !== undefined) {
        this._message = structuredClone(input._message);
        this._questionChanged = input._questionChanged;
        for (const [key, rrset] of input._invalidated) {
          this._invalidated.set(key, { ...rrset });
        }
      } else {
        throw new Error('DnsEditor has been disposed');
      }
      return;
    }

    this._includeDisplay = options?.includeDisplay === true;
    if (isDnsMessage(input)) {
      this._message = options?.clone === true ? structuredClone(input) : input;
    } else {
      const raw = isPacketView(input) ? input.bytes : toBytes(input);
      try {
        this._wasm = getWasm().WasmPacket.fromWire(raw);
      } catch (error) {
        throw toError(error);
      }
    }
  }

  private _assertActive(): void {
    if (this._disposed) {
      throw new Error('DnsEditor has been disposed');
    }
  }

  private _releaseWasm(): void {
    const wasm = this._wasm;
    if (wasm !== undefined) {
      this._wasm = undefined;
      wasm.free();
    }
  }

  private _materialize(): DnsMessage {
    this._assertActive();
    if (this._message !== undefined) {
      return this._message;
    }
    const wasm = this._wasm!;
    let jsonStr: string;
    let invJson: string;
    let qChanged: boolean;
    try {
      jsonStr = wasm.toJson(this._includeDisplay);
      invJson = wasm.invalidatedRrsetsJson();
      qChanged = wasm.questionChanged();
    } catch (error) {
      throw toError(error);
    }
    this._message = JSON.parse(jsonStr) as DnsMessage;
    this._questionChanged = qChanged;
    const invList = JSON.parse(invJson) as DnsQuestion[];
    for (let i = 0; i < invList.length; i++) {
      const rrset = invList[i]!;
      this._invalidated.set(rrsetKey(rrset), rrset);
    }
    this._releaseWasm();
    return this._message;
  }

  /** Underlying mutable `DnsMessage`. Materializes the JS AST on first access if backed by WASM. */
  get message(): DnsMessage {
    return this._materialize();
  }

  /** Deduplicated list of RRsets currently marked as modified/invalidated. */
  get invalidatedRrsets(): readonly DnsQuestion[] {
    this._assertActive();
    if (this._wasm !== undefined) {
      return JSON.parse(this._wasm.invalidatedRrsetsJson()) as DnsQuestion[];
    }
    return Array.from(this._invalidated.values());
  }

  /** `true` if `rewriteQuery` or `alignToQuery` changed the question section. */
  get questionChanged(): boolean {
    this._assertActive();
    if (this._wasm !== undefined) {
      return this._wasm.questionChanged();
    }
    return this._questionChanged;
  }

  /** Explicitly release the underlying WASM `WasmPacket` handle (idempotent). */
  dispose(): void {
    this._disposed = true;
    this._releaseWasm();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }

  private track(rrsets: readonly DnsQuestion[]): void {
    for (let i = 0; i < rrsets.length; i++) {
      const rrset = rrsets[i]!;
      if (rrset.rtype === TYPES.OPT) continue;
      const key = rrsetKey(rrset);
      if (!this._invalidated.has(key)) {
        this._invalidated.set(key, {
          name: rrset.name,
          rtype: rrset.rtype,
          class: rrset.class,
        });
      }
    }
  }

  /** Set the 16-bit DNS transaction ID. */
  id(id: number): this {
    this._assertActive();
    const validated = u16(id, 'id');
    if (this._wasm !== undefined) {
      this._wasm.setId(validated);
      return this;
    }
    this._message!.id = validated;
    return this;
  }

  /** Align transaction ID and question section to `query` (marking questionChanged if questions differ). */
  alignToQuery(query: Bytes | DnsMessage | DnsPacketView | DnsEditor): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      const queryWire = isDnsMessage(query) ? encode(query) : resolveWireBytes(query);
      try {
        this._wasm.alignToQuery(queryWire);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const qMsg = isDnsMessage(query) ? query : parse(resolveWireBytes(query));
    const msg = this._message!;
    const differs =
      qMsg.questions.length !== msg.questions.length ||
      qMsg.questions.some((a, i) => {
        const b = msg.questions[i]!;
        return (
          a.rtype !== b.rtype ||
          a.class !== b.class ||
          normalizeDomainName(a.name) !== normalizeDomainName(b.name)
        );
      });
    if (differs) {
      this._questionChanged = true;
      msg.flags &= ~FLAGS.AD;
    }
    msg.id = qMsg.id;
    msg.questions = qMsg.questions.map((q) => ({ name: q.name, rtype: q.rtype, class: q.class }));
    return this;
  }

  /** Explicitly mark an RRset as invalidated for DNSSEC cleanup on encode. */
  invalidateRrset(rrset: DnsQuestion): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.invalidateRrset(rrset.name, u16(rrset.rtype, 'rtype'), u16(rrset.class, 'class'));
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    this.track([rrset]);
    return this;
  }

  /** Append an `A` (IPv4) record to `section` (default `'answers'`). */
  a(name: string, addr: string, ttl = 300, section: MessageSection = 'answers'): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.addA(name, addr, u32(ttl, 'ttl'), sectionIndex(section));
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    return this.addRecords(rr.a(name, addr, ttl), section);
  }

  /** Append an `AAAA` (IPv6) record to `section` (default `'answers'`). */
  aaaa(name: string, addr: string, ttl = 300, section: MessageSection = 'answers'): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.addAaaa(name, addr, u32(ttl, 'ttl'), sectionIndex(section));
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    return this.addRecords(rr.aaaa(name, addr, ttl), section);
  }

  /** Append a `CNAME` record to `section` (default `'answers'`). */
  cname(name: string, target: string, ttl = 300, section: MessageSection = 'answers'): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.addCname(name, target, u32(ttl, 'ttl'), sectionIndex(section));
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    return this.addRecords(rr.cname(name, target, ttl), section);
  }

  /** Append a `TXT` record to `section` (default `'answers'`). */
  txt(
    name: string,
    texts: string | readonly string[],
    ttl = 300,
    section: MessageSection = 'answers',
  ): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.addTxt(name, packTxtValues(texts), u32(ttl, 'ttl'), sectionIndex(section));
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    return this.addRecords(rr.txt(name, texts, ttl), section);
  }

  /** Append an `HTTPS` (type 65) record to `section` (default `'answers'`). */
  https(
    name: string,
    options?: ServiceRecordOptions,
    section: MessageSection = 'answers',
  ): this {
    this._assertActive();
    if (this._wasm !== undefined && canUseFastServiceRecord(options)) {
      return this._addServiceFast(true, name, options, section);
    }
    return this.addRecords(rr.https(name, options), section);
  }

  /** Append an `SVCB` (type 64) record to `section` (default `'answers'`). */
  svcb(
    name: string,
    options?: ServiceRecordOptions,
    section: MessageSection = 'answers',
  ): this {
    this._assertActive();
    if (this._wasm !== undefined && canUseFastServiceRecord(options)) {
      return this._addServiceFast(false, name, options, section);
    }
    return this.addRecords(rr.svcb(name, options), section);
  }

  private _addServiceFast(
    isHttps: boolean,
    name: string,
    options: ServiceRecordOptions = {},
    section: MessageSection = 'answers',
  ): this {
    const priority = u16(options.priority ?? 1, 'priority');
    const target = options.target ?? '.';
    const ttl = u32(options.ttl ?? 300, 'ttl');
    const port = options.port !== undefined ? u16(options.port, 'port') : undefined;
    const alpn = options.alpn !== undefined ? packAlpnWire(options.alpn) : EMPTY_BYTES;
    const hasAlpn = options.alpn !== undefined && options.alpn.length > 0;
    if (options.ipv4Hint !== undefined && options.ipv4Hint.length === 0) {
      throw new Error('invalid ipv4hint');
    }
    const v4 = packIpHints(options.ipv4Hint, 4);
    const echBytes = options.ech !== undefined ? decodeEchInputBytes(options.ech) : EMPTY_BYTES;
    if (options.ech !== undefined && echBytes.byteLength === 0) {
      parseEchConfigList(echBytes);
    }
    if (options.ipv6Hint !== undefined && options.ipv6Hint.length === 0) {
      throw new Error('invalid ipv6hint');
    }
    const v6 = packIpHints(options.ipv6Hint, 16);
    try {
      this._wasm!.addServiceRecord(
        isHttps,
        name,
        ttl,
        sectionIndex(section),
        priority,
        target,
        alpn,
        hasAlpn,
        port,
        echBytes,
        v4.packed,
        v4.update,
        v6.packed,
        v6.update,
      );
    } catch (error) {
      throw toEchOrError(error);
    }
    return this;
  }

  /** Add record(s) to `section` (default `'answers'`). */
  add(
    records: DnsRecord | readonly DnsRecord[],
    section: MessageSection = 'answers',
  ): this {
    return this.addRecords(records, section);
  }

  addRecords(
    records: DnsRecord | readonly DnsRecord[],
    section: MessageSection = 'answers',
  ): this {
    const msg = this._materialize();
    const tracked: DnsQuestion[] = [];
    addRecords(msg, records, section, tracked);
    this.track(tracked);
    return this;
  }

  /** Remove records matching `filter`. */
  remove(filter: RecordFilter): this {
    return this.removeRecords(filter);
  }

  removeRecords(filter: RecordFilter): this {
    this._assertActive();
    if (this._wasm !== undefined && filter.predicate === undefined) {
      const rtype = filter.rtype !== undefined ? resolveRtype(filter.rtype) : undefined;
      const rclass = filter.class !== undefined ? u16(filter.class, 'class') : undefined;
      try {
        this._wasm.removeRecords(rtype, filter.name, rclass, sectionMask(filter.section), false);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._materialize();
    const tracked: DnsQuestion[] = [];
    removeRecords(msg, filter, tracked);
    this.track(tracked);
    return this;
  }

  /** Replace records matching `filter` with `records`. */
  replace(
    filter: RecordFilter,
    records: DnsRecord | readonly DnsRecord[],
  ): this {
    return this.replaceRecords(filter, records);
  }

  replaceRecords(
    filter: RecordFilter,
    records: DnsRecord | readonly DnsRecord[],
  ): this {
    const msg = this._materialize();
    const tracked: DnsQuestion[] = [];
    replaceRecords(msg, filter, records, tracked);
    this.track(tracked);
    return this;
  }

  /** Update TTL on records matching `filter` (skips `OPT` and `RRSIG` by default). */
  ttl(ttl: number, filter?: RecordFilter): this {
    return this.setTtl(ttl, filter);
  }

  setTtl(ttl: number, filter?: RecordFilter): this {
    this._assertActive();
    const validatedTtl = u32(ttl, 'ttl');
    if (this._wasm !== undefined && filter?.predicate === undefined) {
      const rtype = filter?.rtype !== undefined ? resolveRtype(filter.rtype) : undefined;
      const rclass = filter?.class !== undefined ? u16(filter.class, 'class') : undefined;
      try {
        this._wasm.setTtl(
          validatedTtl,
          rtype,
          filter?.name,
          rclass,
          sectionMask(filter?.section),
        );
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._materialize();
    const tracked: DnsQuestion[] = [];
    setTtl(msg, validatedTtl, filter, tracked);
    this.track(tracked);
    return this;
  }

  /** Clamp record TTLs into `[minTtl, maxTtl]` (skips `OPT` and `RRSIG` unless `rtype` is given). */
  clampTtl(minTtl: number, maxTtl: number, rtype?: number | string): this {
    this._assertActive();
    const min = u32(minTtl, 'minTtl');
    const max = u32(maxTtl, 'maxTtl');
    if (min > max) {
      throw new RangeError('minTtl must be <= maxTtl');
    }
    const resolvedType = rtype !== undefined ? resolveRtype(rtype) : undefined;
    if (this._wasm !== undefined) {
      try {
        this._wasm.clampTtl(min, max, resolvedType);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._message!;
    const tracked: DnsQuestion[] = [];
    for (const sec of [msg.answers, msg.authority, msg.additional]) {
      for (let i = 0; i < sec.length; i++) {
        const record = sec[i]!;
        if (resolvedType === undefined && (record.rtype === TYPES.OPT || record.rtype === TYPES.RRSIG)) {
          continue;
        }
        if (resolvedType !== undefined && record.rtype !== resolvedType) continue;
        const clamped = Math.min(max, Math.max(min, record.ttl));
        if (clamped !== record.ttl) {
          record.ttl = clamped;
          tracked.push({ name: record.name, rtype: record.rtype, class: record.class });
        }
      }
    }
    this.track(tracked);
    return this;
  }

  /** Rename owner name on records matching `filter`. */
  rename(newName: string, filter?: RecordFilter): this {
    return this.setRecordName(newName, filter);
  }

  setRecordName(newName: string, filter?: RecordFilter): this {
    this._assertActive();
    if (typeof newName !== 'string' || newName.length === 0) {
      throw new TypeError('newName must be a non-empty string');
    }
    if (this._wasm !== undefined && filter?.predicate === undefined) {
      const rtype = filter?.rtype !== undefined ? resolveRtype(filter.rtype) : undefined;
      const rclass = filter?.class !== undefined ? u16(filter.class, 'class') : undefined;
      try {
        this._wasm.renameRecords(
          newName,
          rtype,
          filter?.name,
          rclass,
          sectionMask(filter?.section),
        );
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._materialize();
    const tracked: DnsQuestion[] = [];
    setRecordName(msg, newName, filter, tracked);
    this.track(tracked);
    return this;
  }

  rewriteQuery(next: RewriteQueryInput, index = 0): this {
    this._assertActive();
    if (!Number.isInteger(index) || index < 0) {
      throw new RangeError(`question index ${index} out of range`);
    }
    if (this._wasm !== undefined) {
      let name: string | undefined;
      let rtype: number | undefined;
      let qclass: number | undefined;
      if (typeof next === 'string') {
        if (next.length === 0) throw new TypeError('question name must be non-empty');
        name = next;
      } else {
        if (next.name !== undefined) {
          if (typeof next.name !== 'string' || next.name.length === 0) {
            throw new TypeError('question name must be a non-empty string');
          }
          name = next.name;
        }
        if (next.rtype !== undefined) rtype = resolveRtype(next.rtype);
        if (next.class !== undefined) qclass = u16(next.class, 'class');
      }
      try {
        this._wasm.rewriteQuery(name, rtype, qclass, index);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._message!;
    const prev = msg.questions[index];
    const prevName = prev !== undefined ? normalizeDomainName(prev.name) : undefined;
    const prevRtype = prev?.rtype;
    const prevClass = prev?.class;
    rewriteQuery(msg, next, index);
    const updated = msg.questions[index]!;
    if (
      normalizeDomainName(updated.name) !== prevName ||
      updated.rtype !== prevRtype ||
      updated.class !== prevClass
    ) {
      this._questionChanged = true;
    }
    return this;
  }

  /** Set 12-bit RCODE (`0..4095`), clearing `AD` when RCODE changes. */
  rcode(rcode: number, udpPayloadSize?: number): this {
    return this.setRcode(rcode, udpPayloadSize);
  }

  setRcode(rcode: number, udpPayloadSize?: number): this {
    this._assertActive();
    const validatedRcode = integer(rcode, 4095, 'rcode');
    const validatedPayload =
      udpPayloadSize !== undefined ? u16(udpPayloadSize, 'udpPayloadSize') : undefined;
    if (this._wasm !== undefined) {
      try {
        this._wasm.setRcode(validatedRcode, validatedPayload);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._message!;
    const prev = getRcode(msg);
    setRcode(msg, validatedRcode, validatedPayload);
    if (getRcode(msg) !== prev) {
      msg.flags &= ~FLAGS.AD;
    }
    return this;
  }

  /** Configure EDNS(0) `OPT` pseudo-record. */
  edns(value: EdnsInput): this {
    return this.setEdns(value);
  }

  setEdns(value: EdnsInput): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      const payload =
        value.udpPayloadSize !== undefined ? u16(value.udpPayloadSize, 'udpPayloadSize') : undefined;
      const ext =
        value.extendedRcode !== undefined
          ? integer(value.extendedRcode, 255, 'extendedRcode')
          : undefined;
      const version =
        value.version !== undefined ? integer(value.version, 255, 'version') : undefined;
      const flags = value.flags !== undefined ? u16(value.flags, 'EDNS flags') : undefined;
      const replaceOptions = value.options !== undefined;
      const packed = replaceOptions ? packEdnsOptionsWire(value.options!) : EMPTY_BYTES;
      try {
        this._wasm.setEdns(
          payload,
          ext,
          version,
          flags,
          value.dnssecOk,
          replaceOptions,
          packed,
        );
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._message!;
    const prev = getRcode(msg);
    setEdns(msg, value);
    if (getRcode(msg) !== prev) {
      msg.flags &= ~FLAGS.AD;
    }
    return this;
  }

  removeEdns(): this {
    this._assertActive();
    this._padBlockSize = undefined;
    this._padUdpPayloadSize = undefined;
    if (this._wasm !== undefined) {
      this._wasm.removeEdns();
      return this;
    }
    const msg = this._message!;
    const prev = getRcode(msg);
    removeEdns(msg);
    if (getRcode(msg) !== prev) {
      msg.flags &= ~FLAGS.AD;
    }
    return this;
  }

  ednsOption(code: number, data: Bytes): this {
    return this.setEdnsOption(code, data);
  }

  setEdnsOption(code: number, data: Bytes): this {
    this._assertActive();
    const validatedCode = u16(code, 'option code');
    const bytes = toBytes(data);
    if (this._wasm !== undefined) {
      try {
        this._wasm.setEdnsOption(validatedCode, bytes);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    setEdnsOption(this._message!, validatedCode, bytes);
    return this;
  }

  removeEdnsOption(code: number): this {
    this._assertActive();
    const validatedCode = u16(code, 'option code');
    if (this._wasm !== undefined) {
      this._wasm.removeEdnsOption(validatedCode);
      return this;
    }
    removeEdnsOption(this._message!, validatedCode);
    return this;
  }

  /** Set EDNS Client Subnet (`ECS`), auto-creating `OPT` if needed when `edns()` was called first. */
  ecs(value: Ecs): this {
    return this.setEcs(value);
  }

  setEcs(value: Ecs): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.setEcs(
          value.address,
          integer(value.sourcePrefix, 128, 'sourcePrefix'),
          integer(value.scopePrefix ?? 0, 128, 'scopePrefix'),
        );
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    setEcs(this._message!, value);
    return this;
  }

  /** Set Extended DNS Error (`EDE`). */
  ede(value: Ede): this {
    return this.setEde(value);
  }

  setEde(value: Ede): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      try {
        this._wasm.setEde(u16(value.code, 'ede.code'), value.text);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    setEde(this._message!, value);
    return this;
  }

  /** Set EDNS `COOKIE` option. */
  cookie(value: EdnsCookie): this {
    return this.setCookie(value);
  }

  setCookie(value: EdnsCookie): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      const client = toBytes(value.client);
      const server = value.server !== undefined ? toBytes(value.server) : undefined;
      try {
        this._wasm.setCookie(client, server);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    setCookie(this._message!, value);
    return this;
  }

  /** Set EDNS `TCP-KEEPALIVE` option. */
  keepalive(value?: TcpKeepalive): this {
    return this.setTcpKeepalive(value);
  }

  setTcpKeepalive(value?: TcpKeepalive): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      const timeout = value?.timeout !== undefined ? u16(value.timeout, 'timeout') : undefined;
      try {
        this._wasm.setKeepalive(timeout);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    setKeepalive(this._message!, value);
    return this;
  }

  /** Set explicit EDNS `PADDING` option byte length. */
  padding(length: number): this {
    return this.setPadding(length);
  }

  setPadding(length: number): this {
    this._assertActive();
    const validated = u16(length, 'padding length');
    this._padBlockSize = undefined;
    this._padUdpPayloadSize = undefined;
    if (this._wasm !== undefined) {
      try {
        this._wasm.setPadding(validated);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    setPadding(this._message!, validated);
    return this;
  }

  /** Apply an RFC 9849 `ECHConfigList` to matching ServiceMode `HTTPS` answer records and track invalidated RRsets. */
  ech(echConfig: string | Bytes, options?: ApplyHttpsEchOptions): this {
    this._assertActive();
    if (this._wasm !== undefined && options?.predicate === undefined) {
      const echBytes =
        options?.alpn !== undefined || options?.synthesizeTtl !== undefined
          ? parseEchConfigList(echConfig).bytes
          : decodeEchInputBytes(echConfig);
      const alpnPacked = options?.alpn ? packAlpnWire(options.alpn) : EMPTY_BYTES;
      const hasAlpn = options?.alpn !== undefined && options.alpn.length > 0;
      const synthTtl =
        options?.synthesizeTtl !== undefined ? u32(options.synthesizeTtl, 'synthesizeTtl') : undefined;
      try {
        this._wasm.applyEch(
          echBytes,
          options?.name,
          alpnPacked,
          hasAlpn,
          options?.overrideAlpn === true,
          options?.stripHints === true,
          options?.stripCname === true,
          synthTtl,
        );
      } catch (error) {
        throw toEchOrError(error);
      }
      return this;
    }
    const msg = this._materialize();
    const res = applyHttpsEch(msg, echConfig, options);
    this.track(res.invalidatedRrsets);
    return this;
  }

  /**
   * Strip `CNAME` and AliasMode (`priority == 0`) `HTTPS` records from `answers`,
   * flattening retained ServiceMode `HTTPS` records to owner `qname` and target `'.'`.
   */
  flattenHttps(qname?: string): this {
    this._assertActive();
    if (qname !== undefined && (typeof qname !== 'string' || qname.length === 0)) {
      throw new TypeError('qname must be a non-empty string');
    }
    if (this._wasm !== undefined) {
      try {
        this._wasm.flattenHttps(qname);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._message!;
    const targetOwner = qname ?? msg.questions[0]?.name ?? '.';
    const normTarget = normalizeDomainName(targetOwner);
    const kept: DnsRecord[] = [];
    const tracked: DnsQuestion[] = [];
    for (let i = 0; i < msg.answers.length; i++) {
      const record = msg.answers[i]!;
      if (record.rtype === TYPES.CNAME) {
        tracked.push({ name: record.name, rtype: record.rtype, class: record.class });
        continue;
      }
      if (record.rtype === TYPES.HTTPS && 'Https' in record.rdata) {
        if (record.rdata.Https.priority === 0) {
          tracked.push({ name: record.name, rtype: record.rtype, class: record.class });
          continue;
        }
        if (
          normalizeDomainName(record.name) !== normTarget ||
          record.rdata.Https.target !== '.'
        ) {
          tracked.push({ name: record.name, rtype: record.rtype, class: record.class });
          record.name = targetOwner;
          record.rdata.Https.target = '.';
          tracked.push({ name: targetOwner, rtype: record.rtype, class: record.class });
        }
      }
      kept.push(record);
    }
    msg.answers = kept;
    this.track(tracked);
    return this;
  }

  /**
   * Update `ipv4hint` (key 4) / `ipv6hint` (key 6) across all ServiceMode `HTTPS` records.
   * Passing `null` or an empty array/buffer removes the corresponding hint and prunes `mandatory(0)`.
   */
  httpsHints(hints: HttpsHintsInput): this {
    this._assertActive();
    if (this._wasm !== undefined) {
      const v4 = packIpHints(hints.ipv4, 4);
      const v6 = packIpHints(hints.ipv6, 16);
      try {
        this._wasm.setHttpsHints(v4.packed, v4.update, v6.packed, v6.update);
      } catch (error) {
        throw toError(error);
      }
      return this;
    }
    const msg = this._message!;
    const v4 = hintsToStrings(hints.ipv4, 4);
    const v6 = hintsToStrings(hints.ipv6, 16);
    const tracked: DnsQuestion[] = [];
    for (const sec of [msg.answers, msg.authority, msg.additional]) {
      for (let i = 0; i < sec.length; i++) {
        const record = sec[i]!;
        if (record.rtype !== TYPES.HTTPS || !('Https' in record.rdata)) continue;
        const svc = record.rdata.Https;
        if (svc.priority === 0) continue;
        let modified = false;
        if (v4.update) {
          if (v4.values === null) {
            modified = removeSvcParamWithMandatory(svc, 4) || modified;
          } else {
            setSvcParam(record, 4, v4.values);
            modified = true;
          }
        }
        if (v6.update) {
          if (v6.values === null) {
            modified = removeSvcParamWithMandatory(svc, 6) || modified;
          } else {
            setSvcParam(record, 6, v6.values);
            modified = true;
          }
        }
        if (modified) {
          tracked.push({ name: record.name, rtype: record.rtype, class: record.class });
        }
      }
    }
    this.track(tracked);
    return this;
  }

  /**
   * Schedule single-pass RFC 8467 EDNS(0) block padding applied during `.bytes()` / `.encode()` / `.toResponseWire()`.
   * Defaults `blockSize` to `128` for queries and `468` for responses.
   */
  pad(blockSize?: number, udpPayloadSize?: number): this {
    this._assertActive();
    const flags = this._wasm !== undefined ? this._wasm.flags() : this._message!.flags;
    const isResponse = (flags & FLAGS.QR) !== 0;
    const targetBlock = blockSize ?? (isResponse ? 468 : 128);
    if (!Number.isInteger(targetBlock) || targetBlock < 1 || targetBlock > 65535) {
      throw new RangeError('blockSize must be an integer in 1..65535');
    }
    if (
      udpPayloadSize !== undefined &&
      (!Number.isInteger(udpPayloadSize) || udpPayloadSize < 0 || udpPayloadSize > 65535)
    ) {
      throw new RangeError('udpPayloadSize must be an integer in 0..65535');
    }
    this._padBlockSize = targetBlock;
    this._padUdpPayloadSize = udpPayloadSize;
    if (this._wasm !== undefined) {
      try {
        this._wasm.setPadBlock(targetBlock, udpPayloadSize);
      } catch (error) {
        throw toError(error);
      }
    }
    return this;
  }

  /**
   * Run a custom mutation callback on the underlying `DnsMessage`, absorbing any invalidated RRsets
   * passed via `invalidatedRrsets` or returned from `fn` (either `DnsQuestion[]` or `{ invalidatedRrsets }`).
   */
  mutate(
    fn: (message: DnsMessage) => MutateResult,
    invalidatedRrsets?: readonly DnsQuestion[],
  ): this {
    const msg = this._materialize();
    const result = fn(msg);
    if (invalidatedRrsets) {
      this.track(invalidatedRrsets);
    }
    if (Array.isArray(result)) {
      this.track(result);
    } else if (
      result &&
      typeof result === 'object' &&
      'invalidatedRrsets' in result &&
      Array.isArray(result.invalidatedRrsets)
    ) {
      this.track(result.invalidatedRrsets);
    }
    return this;
  }

  private prepare(options?: EncodeOptions): {
    message: DnsMessage;
    options: EncodeOptions | undefined;
  } {
    const padBlockSize = options?.padBlockSize ?? this._padBlockSize;
    const padUdpPayloadSize = options?.padUdpPayloadSize ?? this._padUdpPayloadSize;
    const hasExtraInvalidations =
      options?.invalidateRrsets !== undefined && options.invalidateRrsets.length > 0;

    if (
      !this._questionChanged &&
      this._invalidated.size === 0 &&
      !hasExtraInvalidations &&
      padBlockSize === undefined &&
      padUdpPayloadSize === undefined
    ) {
      return { message: this._message!, options };
    }

    let invalidateList: DnsQuestion[] | undefined;
    if (hasExtraInvalidations) {
      const merged = new Map(this._invalidated);
      for (const rrset of options!.invalidateRrsets!) {
        if (rrset.rtype === TYPES.OPT) continue;
        const key = rrsetKey(rrset);
        if (!merged.has(key)) {
          merged.set(key, { name: rrset.name, rtype: rrset.rtype, class: rrset.class });
        }
      }
      if (merged.size > 0) invalidateList = Array.from(merged.values());
    } else if (this._invalidated.size > 0) {
      invalidateList = Array.from(this._invalidated.values());
    }

    let message = this._message!;
    if (this._questionChanged) {
      message = {
        ...this._message!,
        flags: this._message!.flags & ~FLAGS.AD,
        answers: this._message!.answers.filter((r) => r.rtype !== TYPES.RRSIG),
        authority: this._message!.authority.filter((r) => r.rtype !== TYPES.RRSIG),
        additional: this._message!.additional.filter((r) => r.rtype !== TYPES.RRSIG),
      };
    }

    const preparedOptions: EncodeOptions = {
      ...(options?.stripAuth !== undefined ? { stripAuth: options.stripAuth } : {}),
      ...(invalidateList !== undefined ? { invalidateRrsets: invalidateList } : {}),
      ...(padBlockSize !== undefined ? { padBlockSize } : {}),
      ...(padUdpPayloadSize !== undefined ? { padUdpPayloadSize } : {}),
    };

    return { message, options: preparedOptions };
  }

  /** Encode the edited message to wire bytes in a single pass, applying tracked DNSSEC invalidations and padding. */
  encode(options?: EncodeOptions): Uint8Array {
    this._assertActive();
    if (this._wasm !== undefined && !(options?.invalidateRrsets && options.invalidateRrsets.length > 0)) {
      const stripAuth = options?.stripAuth ?? false;
      try {
        if (options?.padBlockSize !== undefined || options?.padUdpPayloadSize !== undefined) {
          return this._wasm.toWireWithPad(
            stripAuth,
            undefined,
            false,
            options.padBlockSize,
            options.padUdpPayloadSize,
          );
        }
        return this._wasm.toWire(stripAuth, undefined, false);
      } catch (error) {
        throw toError(error);
      }
    }
    this._materialize();
    const { message, options: preparedOptions } = this.prepare(options);
    return encode(message, preparedOptions);
  }

  /** Concise alias for `encode(options)`. */
  bytes(options?: EncodeOptions): Uint8Array {
    return this.encode(options);
  }

  /** Alias for `encode(options)`. */
  toWire(options?: EncodeOptions): Uint8Array {
    return this.encode(options);
  }

  /**
   * Encode as a checked response matched against `originalQuery` and capped to `maxBytes`.
   * Defaults `stripAuth` to `true` when `options` is omitted (matching `encode.response`).
   * Returns `null` if the encoded wire size exceeds `maxBytes`.
   */
  toResponseWire(
    originalQuery: Bytes | DnsMessage | DnsPacketView | DnsEditor,
    maxBytes: number = 65535,
    options?: EncodeOptions,
  ): Uint8Array | null {
    this._assertActive();
    u32(maxBytes, 'maxBytes');
    const queryWire = isDnsMessage(originalQuery)
      ? encode(originalQuery)
      : resolveWireBytes(originalQuery);
    if (
      this._wasm !== undefined &&
      !(options?.invalidateRrsets && options.invalidateRrsets.length > 0) &&
      options?.padBlockSize === undefined &&
      options?.padUdpPayloadSize === undefined
    ) {
      const stripAuth = options?.stripAuth ?? true;
      try {
        const res = this._wasm.toResponseWire(queryWire, maxBytes, stripAuth, false, false);
        return res ?? null;
      } catch (error) {
        throw toError(error);
      }
    }
    this._materialize();
    const effectiveOptions: EncodeOptions | undefined =
      options === undefined
        ? !this._questionChanged &&
          this._invalidated.size === 0 &&
          this._padBlockSize === undefined &&
          this._padUdpPayloadSize === undefined
          ? undefined
          : { stripAuth: true }
        : options;
    const { message, options: preparedOptions } = this.prepare(effectiveOptions);
    return encode.response(message, queryWire, maxBytes, preparedOptions);
  }
}

registerEditorFactory((bytes, options) => new DnsEditor(bytes, options));

/** Create a DNSSEC-safe fluent `DnsEditor` from DNS wire bytes, a `DnsPacketView`, a `DnsMessage`, or an existing `DnsEditor`. */
export function edit(
  input: Bytes | DnsMessage | DnsPacketView | DnsEditor,
  options?: DnsEditorOptions,
): DnsEditor {
  return new DnsEditor(input, options);
}
