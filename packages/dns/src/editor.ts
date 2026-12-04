import {
  FLAGS,
  TYPES,
  addRecords,
  encodeMessage,
  encodeResponse,
  getRcode,
  normalizeDomainName,
  parseMessage,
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
  setPadding,
  setRcode,
  setRecordName,
  setTcpKeepalive,
  setTtl,
} from './core.js';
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
  TcpKeepalive,
} from './types.js';

export type MutateResult =
  | void
  | readonly DnsQuestion[]
  | { invalidatedRrsets?: readonly DnsQuestion[] | undefined };

function isDnsMessage(value: unknown): value is DnsMessage {
  return (
    typeof value === 'object' &&
    value !== null &&
    Array.isArray((value as DnsMessage).questions)
  );
}

function rrsetKey(rrset: DnsQuestion): string {
  return `${normalizeDomainName(rrset.name)}\0${rrset.rtype}\0${rrset.class}`;
}

/**
 * Lightweight DNSSEC-safe packet editor wrapping a plain `DnsMessage`.
 *
 * Mutates an input `DnsMessage` in-place by default for zero-copy performance (pass `{ clone: true }`
 * to deep-clone first). Automatically tracks mutated `(name, rtype, class)` RRsets and question
 * rewrites so `encode()` / `toWire()` / `toResponseWire()` clear the `AD` flag and strip only
 * invalidated `RRSIG` records (or all `RRSIG`s when the question section changes).
 */
export class DnsEditor {
  private readonly _message: DnsMessage;
  private readonly _invalidated = new Map<string, DnsQuestion>();
  private _questionChanged = false;
  private _padBlockSize: number | undefined;
  private _padUdpPayloadSize: number | undefined;

  constructor(input: Bytes | DnsMessage, options?: DnsEditorOptions) {
    if (isDnsMessage(input)) {
      this._message = options?.clone === true ? structuredClone(input) : input;
    } else {
      this._message = parseMessage(input, options);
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

  addRecords(
    records: DnsRecord | readonly DnsRecord[],
    section: MessageSection = 'answers',
  ): this {
    const tracked: DnsQuestion[] = [];
    addRecords(this._message, records, section, tracked);
    this.track(tracked);
    return this;
  }

  removeRecords(filter: RecordFilter): this {
    const tracked: DnsQuestion[] = [];
    removeRecords(this._message, filter, tracked);
    this.track(tracked);
    return this;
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

  setTtl(ttl: number, filter?: RecordFilter): this {
    const tracked: DnsQuestion[] = [];
    setTtl(this._message, ttl, filter, tracked);
    this.track(tracked);
    return this;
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

  setRcode(rcode: number, udpPayloadSize?: number): this {
    const prev = getRcode(this._message);
    setRcode(this._message, rcode, udpPayloadSize);
    if (getRcode(this._message) !== prev) {
      this._message.flags &= ~FLAGS.AD;
    }
    return this;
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

  setEdnsOption(code: number, data: Bytes): this {
    setEdnsOption(this._message, code, data);
    return this;
  }

  removeEdnsOption(code: number): this {
    removeEdnsOption(this._message, code);
    return this;
  }

  setEcs(value: Ecs): this {
    setEcs(this._message, value);
    return this;
  }

  setEde(value: Ede): this {
    setEde(this._message, value);
    return this;
  }

  setCookie(value: EdnsCookie): this {
    setCookie(this._message, value);
    return this;
  }

  setTcpKeepalive(value?: TcpKeepalive): this {
    setTcpKeepalive(this._message, value);
    return this;
  }

  setPadding(length: number): this {
    setPadding(this._message, length);
    this._padBlockSize = undefined;
    this._padUdpPayloadSize = undefined;
    return this;
  }

  /**
   * Schedule single-pass RFC 8467 EDNS(0) block padding applied during `encode()` / `toWire()` / `toResponseWire()`.
   * Defaults `blockSize` to 128 for queries and 468 for responses. Use `padMessage(msg)` instead if you need
   * the `OPT` record mutated in-memory before encoding.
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
    const padBlockSize = options?.pad_block_size ?? this._padBlockSize;
    const padUdpPayloadSize = options?.pad_udp_payload_size ?? this._padUdpPayloadSize;
    const hasExtraInvalidations =
      options?.invalidate_rrsets !== undefined && options.invalidate_rrsets.length > 0;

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
      for (const rrset of options!.invalidate_rrsets!) {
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
      ...(options?.strip_message_authentication !== undefined
        ? { strip_message_authentication: options.strip_message_authentication }
        : {}),
      ...(invalidateList !== undefined ? { invalidate_rrsets: invalidateList } : {}),
      ...(padBlockSize !== undefined ? { pad_block_size: padBlockSize } : {}),
      ...(padUdpPayloadSize !== undefined ? { pad_udp_payload_size: padUdpPayloadSize } : {}),
    };

    return { message, options: preparedOptions };
  }

  /** Encode the edited message to wire bytes in a single pass, applying tracked DNSSEC invalidations and padding. */
  encode(options?: EncodeOptions): Uint8Array {
    const { message, options: preparedOptions } = this.prepare(options);
    return encodeMessage(message, preparedOptions);
  }

  /** Alias for `encode(options)`. */
  toWire(options?: EncodeOptions): Uint8Array {
    return this.encode(options);
  }

  /**
   * Encode as a checked response matched against `originalQuery` and capped to `maxBytes`.
   * Defaults `strip_message_authentication` to `true` when `options` is omitted (matching `encodeResponse`).
   * Returns `null` if the encoded wire size exceeds `maxBytes`.
   */
  toResponseWire(
    originalQuery: Bytes,
    maxBytes: number,
    options?: EncodeOptions,
  ): Uint8Array | null {
    const effectiveOptions: EncodeOptions | undefined =
      options === undefined
        ? !this._questionChanged &&
          this._invalidated.size === 0 &&
          this._padBlockSize === undefined &&
          this._padUdpPayloadSize === undefined
          ? undefined
          : { strip_message_authentication: true }
        : options;
    const { message, options: preparedOptions } = this.prepare(effectiveOptions);
    return encodeResponse(message, originalQuery, maxBytes, preparedOptions);
  }
}

/** Create a DNSSEC-safe `DnsEditor` from DNS wire bytes or a `DnsMessage` (mutates `DnsMessage` in-place unless `{ clone: true }`). */
export function editMessage(input: Bytes | DnsMessage, options?: DnsEditorOptions): DnsEditor {
  return new DnsEditor(input, options);
}
