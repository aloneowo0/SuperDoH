import {
  FLAGS,
  TYPES,
  addRecords,
  encode,
  getRcode,
  isDnsMessage,
  normalizeDomainName,
  parse,
  registerEditorFactory,
  removeEdns,
  removeEdnsOption,
  removeRecords,
  replaceRecords,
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
  setTtl,
  type DnsPacketView,
} from './core.js';
import { applyHttpsEch, type ApplyHttpsEchOptions } from './ech.js';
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

export type MutateResult =
  | void
  | readonly DnsQuestion[]
  | { invalidatedRrsets?: readonly DnsQuestion[] | undefined };

function isPacketView(value: unknown): value is DnsPacketView {
  return (
    typeof value === 'object' &&
    value !== null &&
    'valid' in value &&
    'bytes' in value &&
    (value as DnsPacketView).bytes instanceof Uint8Array
  );
}

function rrsetKey(rrset: DnsQuestion): string {
  return `${normalizeDomainName(rrset.name)}\0${rrset.rtype}\0${rrset.class}`;
}

/**
 * Lightweight DNSSEC-safe fluent packet editor wrapping a `DnsMessage`.
 *
 * Mutates an input `DnsMessage` in-place by default for zero-copy performance (pass `{ clone: true }`
 * to deep-clone first). Automatically tracks mutated `(name, rtype, class)` RRsets and question
 * rewrites so `.bytes()` / `.encode()` / `.toResponseWire()` clear the `AD` flag and strip only
 * invalidated `RRSIG` records (or all `RRSIG`s when the question section changes).
 */
export class DnsEditor {
  private readonly _message: DnsMessage;
  private readonly _invalidated = new Map<string, DnsQuestion>();
  private _questionChanged = false;
  private _padBlockSize: number | undefined;
  private _padUdpPayloadSize: number | undefined;

  constructor(input: Bytes | DnsMessage | DnsPacketView, options?: DnsEditorOptions) {
    if (isDnsMessage(input)) {
      this._message = options?.clone === true ? structuredClone(input) : input;
    } else if (isPacketView(input)) {
      this._message = parse(input.bytes, options);
    } else {
      this._message = parse(input, options);
    }
  }

  /** Underlying mutable `DnsMessage`. Use `mutate()` if modifying records directly so RRsets are tracked. */
  get message(): DnsMessage {
    return this._message;
  }

  /** Deduplicated list of RRsets currently marked as modified/invalidated. */
  get invalidatedRrsets(): readonly DnsQuestion[] {
    return Array.from(this._invalidated.values());
  }

  /** `true` if `rewriteQuery` was called, causing `AD` and all `RRSIG`s to be stripped on encode. */
  get questionChanged(): boolean {
    return this._questionChanged;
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

  /** Explicitly mark an RRset as invalidated for DNSSEC cleanup on encode. */
  invalidateRrset(rrset: DnsQuestion): this {
    this.track([rrset]);
    return this;
  }

  /** Append an `A` (IPv4) record to `section` (default `'answers'`). */
  a(name: string, addr: string, ttl = 300, section: MessageSection = 'answers'): this {
    return this.addRecords(rr.a(name, addr, ttl), section);
  }

  /** Append an `AAAA` (IPv6) record to `section` (default `'answers'`). */
  aaaa(name: string, addr: string, ttl = 300, section: MessageSection = 'answers'): this {
    return this.addRecords(rr.aaaa(name, addr, ttl), section);
  }

  /** Append a `CNAME` record to `section` (default `'answers'`). */
  cname(name: string, target: string, ttl = 300, section: MessageSection = 'answers'): this {
    return this.addRecords(rr.cname(name, target, ttl), section);
  }

  /** Append a `TXT` record to `section` (default `'answers'`). */
  txt(
    name: string,
    texts: string | readonly string[],
    ttl = 300,
    section: MessageSection = 'answers',
  ): this {
    return this.addRecords(rr.txt(name, texts, ttl), section);
  }

  /** Append an `HTTPS` (type 65) record to `section` (default `'answers'`). */
  https(
    name: string,
    options?: ServiceRecordOptions,
    section: MessageSection = 'answers',
  ): this {
    return this.addRecords(rr.https(name, options), section);
  }

  /** Append an `SVCB` (type 64) record to `section` (default `'answers'`). */
  svcb(
    name: string,
    options?: ServiceRecordOptions,
    section: MessageSection = 'answers',
  ): this {
    return this.addRecords(rr.svcb(name, options), section);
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
    const tracked: DnsQuestion[] = [];
    addRecords(this._message, records, section, tracked);
    this.track(tracked);
    return this;
  }

  /** Remove records matching `filter`. */
  remove(filter: RecordFilter): this {
    return this.removeRecords(filter);
  }

  removeRecords(filter: RecordFilter): this {
    const tracked: DnsQuestion[] = [];
    removeRecords(this._message, filter, tracked);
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
    const tracked: DnsQuestion[] = [];
    replaceRecords(this._message, filter, records, tracked);
    this.track(tracked);
    return this;
  }

  /** Update TTL on records matching `filter` (skips `OPT` and `RRSIG` by default). */
  ttl(ttl: number, filter?: RecordFilter): this {
    return this.setTtl(ttl, filter);
  }

  setTtl(ttl: number, filter?: RecordFilter): this {
    const tracked: DnsQuestion[] = [];
    setTtl(this._message, ttl, filter, tracked);
    this.track(tracked);
    return this;
  }

  /** Rename owner name on records matching `filter`. */
  rename(newName: string, filter?: RecordFilter): this {
    return this.setRecordName(newName, filter);
  }

  setRecordName(newName: string, filter?: RecordFilter): this {
    const tracked: DnsQuestion[] = [];
    setRecordName(this._message, newName, filter, tracked);
    this.track(tracked);
    return this;
  }

  rewriteQuery(next: RewriteQueryInput, index = 0): this {
    rewriteQuery(this._message, next, index);
    this._questionChanged = true;
    return this;
  }

  /** Set 12-bit RCODE (`0..4095`), clearing `AD` when RCODE changes. */
  rcode(rcode: number, udpPayloadSize?: number): this {
    return this.setRcode(rcode, udpPayloadSize);
  }

  setRcode(rcode: number, udpPayloadSize?: number): this {
    const prev = getRcode(this._message);
    setRcode(this._message, rcode, udpPayloadSize);
    if (getRcode(this._message) !== prev) {
      this._message.flags &= ~FLAGS.AD;
    }
    return this;
  }

  /** Configure EDNS(0) `OPT` pseudo-record. */
  edns(value: EdnsInput): this {
    return this.setEdns(value);
  }

  setEdns(value: EdnsInput): this {
    const prev = getRcode(this._message);
    setEdns(this._message, value);
    if (getRcode(this._message) !== prev) {
      this._message.flags &= ~FLAGS.AD;
    }
    return this;
  }

  removeEdns(): this {
    const prev = getRcode(this._message);
    removeEdns(this._message);
    this._padBlockSize = undefined;
    this._padUdpPayloadSize = undefined;
    if (getRcode(this._message) !== prev) {
      this._message.flags &= ~FLAGS.AD;
    }
    return this;
  }

  ednsOption(code: number, data: Bytes): this {
    return this.setEdnsOption(code, data);
  }

  setEdnsOption(code: number, data: Bytes): this {
    setEdnsOption(this._message, code, data);
    return this;
  }

  removeEdnsOption(code: number): this {
    removeEdnsOption(this._message, code);
    return this;
  }

  /** Set EDNS Client Subnet (`ECS`), auto-creating `OPT` if needed when `edns()` was called first. */
  ecs(value: Ecs): this {
    return this.setEcs(value);
  }

  setEcs(value: Ecs): this {
    setEcs(this._message, value);
    return this;
  }

  /** Set Extended DNS Error (`EDE`). */
  ede(value: Ede): this {
    return this.setEde(value);
  }

  setEde(value: Ede): this {
    setEde(this._message, value);
    return this;
  }

  /** Set EDNS `COOKIE` option. */
  cookie(value: EdnsCookie): this {
    return this.setCookie(value);
  }

  setCookie(value: EdnsCookie): this {
    setCookie(this._message, value);
    return this;
  }

  /** Set EDNS `TCP-KEEPALIVE` option. */
  keepalive(value?: TcpKeepalive): this {
    return this.setTcpKeepalive(value);
  }

  setTcpKeepalive(value?: TcpKeepalive): this {
    setKeepalive(this._message, value);
    return this;
  }

  /** Set explicit EDNS `PADDING` option byte length. */
  padding(length: number): this {
    return this.setPadding(length);
  }

  setPadding(length: number): this {
    setPadding(this._message, length);
    this._padBlockSize = undefined;
    this._padUdpPayloadSize = undefined;
    return this;
  }

  /** Apply an RFC 9849 `ECHConfigList` to matching ServiceMode `HTTPS` answer records and track invalidated RRsets. */
  ech(echConfig: string | Bytes, options?: ApplyHttpsEchOptions): this {
    const res = applyHttpsEch(this._message, echConfig, options);
    this.track(res.invalidatedRrsets);
    return this;
  }

  /**
   * Schedule single-pass RFC 8467 EDNS(0) block padding applied during `.bytes()` / `.encode()` / `.toResponseWire()`.
   * Defaults `blockSize` to `128` for queries and `468` for responses.
   */
  pad(blockSize?: number, udpPayloadSize?: number): this {
    const isResponse = (this._message.flags & FLAGS.QR) !== 0;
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
    const result = fn(this._message);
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
      return { message: this._message, options };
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

    let message = this._message;
    if (this._questionChanged) {
      message = {
        ...this._message,
        flags: this._message.flags & ~FLAGS.AD,
        answers: this._message.answers.filter((r) => r.rtype !== TYPES.RRSIG),
        authority: this._message.authority.filter((r) => r.rtype !== TYPES.RRSIG),
        additional: this._message.additional.filter((r) => r.rtype !== TYPES.RRSIG),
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
    originalQuery: Bytes,
    maxBytes: number = 65535,
    options?: EncodeOptions,
  ): Uint8Array | null {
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
    return encode.response(message, originalQuery, maxBytes, preparedOptions);
  }
}

registerEditorFactory((bytes, options) => new DnsEditor(bytes, options));

/** Create a DNSSEC-safe fluent `DnsEditor` from DNS wire bytes, a `DnsPacketView`, or a `DnsMessage`. */
export function edit(
  input: Bytes | DnsMessage | DnsPacketView,
  options?: DnsEditorOptions,
): DnsEditor {
  return new DnsEditor(input, options);
}
