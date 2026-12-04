import type { NativeRdataMap } from './native-rdata.js';

export type { NativeRdataMap } from './native-rdata.js';

export type Bytes = ArrayBuffer | ArrayBufferView | readonly number[];
export type ByteData = number[] | Uint8Array;

export interface EdnsOption {
  code: number;
  data: ByteData;
}

export interface SvcParam {
  key: number;
  data: ByteData;
}

export interface ServiceBinding {
  priority: number;
  target: string;
  params: SvcParam[];
}

export type NativeRdata = {
  [K in keyof NativeRdataMap]: { [P in K]: NativeRdataMap[K] };
}[keyof NativeRdataMap];

/** Native record variants or explicit lossless opaque bytes. Exactly one key is allowed. */
export type Rdata =
  | NativeRdata
  | { Raw: ByteData }
  | { Opt: { options: EdnsOption[] } }
  | { Svcb: ServiceBinding }
  | { Https: ServiceBinding };

export interface DnsQuestion {
  name: string;
  rtype: number;
  class: number;
}

export interface DnsRecord extends DnsQuestion {
  ttl: number;
  rdata: Rdata;
  /** Optional zonefile presentation string. Computed only when `parseMessage(wire, { includeDisplay: true })`. */
  data?: string | undefined;
}

export interface DnsMessage {
  id: number;
  /** Full 16-bit wire flags. Authoritative editable value during encoding. */
  flags: number;
  questions: DnsQuestion[];
  answers: DnsRecord[];
  authority: DnsRecord[];
  additional: DnsRecord[];
}

export interface ParsedMessage extends DnsMessage {
  /** Read-only header snapshots derived at parse time; edit `flags`, not these fields. */
  readonly is_response: boolean;
  readonly opcode: number;
  /** Header-only 4-bit RCODE. Use `getRcode` for extended 12-bit EDNS RCODE. */
  readonly rcode: number;
  readonly truncated: boolean;
}

export interface ParseOptions {
  /** Format human-readable `data` presentation strings on each RR. Default `false` for lower CPU. */
  includeDisplay?: boolean | undefined;
}

export interface EncodeOptions {
  strip_message_authentication?: boolean | undefined;
  /** Clear AD and remove RRSIGs covering these exact RRsets (case-insensitive owner). */
  invalidate_rrsets?: DnsQuestion[] | undefined;
  /** Apply RFC 8467 EDNS(0) block padding in a single encode pass (1..65535; e.g. 128 query / 468 response). */
  pad_block_size?: number | undefined;
  /** Optional EDNS UDP payload size used when `pad_block_size` creates or updates OPT (default 1232 when creating). */
  pad_udp_payload_size?: number | undefined;
}

export interface DnsEditorOptions extends ParseOptions {
  /** When `input` is a `DnsMessage`, deep-clone it instead of mutating in-place. Default `false`. */
  clone?: boolean | undefined;
}

export interface BuildQueryOptions {
  flags?: number | undefined;
  class?: number | undefined;
}

export interface BuildResponseOptions {
  id?: number | undefined;
  flags?: number | undefined;
  questions?: DnsQuestion[] | undefined;
  answers?: DnsRecord[] | undefined;
  authority?: DnsRecord[] | undefined;
  additional?: DnsRecord[] | undefined;
  rcode?: number | undefined;
  udp_payload_size?: number | undefined;
}

export interface Edns {
  udp_payload_size: number;
  extended_rcode: number;
  version: number;
  flags: number;
  options: EdnsOption[];
}

export type EdnsInput = {
  [K in keyof Edns]?: Edns[K] | undefined;
};

export interface Ecs {
  address: string;
  source_prefix: number;
  scope_prefix?: number | undefined;
}

export interface DecodedEcs {
  address: string;
  source_prefix: number;
  scope_prefix: number;
}

export interface Ede {
  code: number;
  text?: string | undefined;
}

export interface DecodedEde {
  code: number;
  text: string;
}

export interface EdnsCookie {
  client: ByteData;
  server?: ByteData | undefined;
}

export interface TcpKeepalive {
  /** Idle timeout in units of 100 ms, or omitted/undefined for client signal. */
  timeout?: number | undefined;
}

export interface Validation {
  valid: true;
  id: number;
  is_response: boolean;
  rcode: number;
  question_count: number;
  answer_count: number;
}

export interface ExtractedIp {
  name: string;
  rtype: number;
  address: string;
  bytes: number[];
}

export interface DnsJsonRecord {
  name: string;
  type: number;
  class: number;
  TTL: number;
  data: string;
}

export interface DnsJson {
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
  Question: Array<{ name: string; type: number; class: number }>;
  Answer: DnsJsonRecord[];
  Authority: DnsJsonRecord[];
  Additional: DnsJsonRecord[];
}

export type MessageSection = 'answers' | 'authority' | 'additional';

export interface RecordFilter {
  section?: MessageSection | undefined;
  name?: string | undefined;
  rtype?: number | string | undefined;
  class?: number | undefined;
  predicate?: ((record: DnsRecord, section: MessageSection) => boolean) | undefined;
}

export type RewriteQueryInput =
  | string
  | {
      name?: string | undefined;
      rtype?: number | string | undefined;
      class?: number | undefined;
    };

export interface SvcParamDecodedMap {
  0: number[];
  1: number[][];
  2: null;
  3: number;
  4: string[];
  5: string;
  6: string[];
  7: string;
  8: null;
  9: number[];
}

export interface SvcParamInputMap {
  0: readonly number[];
  1: readonly (string | ByteData)[];
  2: null;
  3: number;
  4: readonly string[];
  5: string;
  6: readonly string[];
  7: string;
  8: null;
  9: readonly number[];
}
