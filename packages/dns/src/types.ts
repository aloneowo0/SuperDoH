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
  /** Optional zonefile presentation string. Computed only when `parse(wire, { includeDisplay: true })`. */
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
  readonly isResponse: boolean;
  readonly opcode: number;
  /** Header-only 4-bit RCODE. Use `edns.getRcode(msg)` or `inspect(wire).rcode` for extended 12-bit EDNS RCODE. */
  readonly rcode: number;
  readonly truncated: boolean;
}

export interface ParseOptions {
  /** Format human-readable `data` presentation strings on each RR. Default `false` for lower CPU. */
  includeDisplay?: boolean | undefined;
}

export interface EncodeOptions {
  /** Strip `TSIG` and `SIG(0)` message authentication records before encoding. Default `false` (`true` on `encode.response`). */
  stripAuth?: boolean | undefined;
  /** Clear `AD` and strip `RRSIG`s covering these exact RRsets (case-insensitive owner). */
  invalidateRrsets?: readonly DnsQuestion[] | undefined;
  /** Apply RFC 8467 EDNS(0) block padding in a single encode pass (`1..65535`; e.g. `128` query / `468` response). */
  padBlockSize?: number | undefined;
  /** Optional EDNS UDP payload size used when `padBlockSize` creates or updates OPT (default `1232` when creating). */
  padUdpPayloadSize?: number | undefined;
}

export interface DnsEditorOptions extends ParseOptions {
  /** When `input` is a `DnsMessage` or `DnsEditor`, deep-clone it instead of mutating in-place. Default `false`. */
  clone?: boolean | undefined;
}

export interface Edns {
  udpPayloadSize: number;
  extendedRcode: number;
  version: number;
  flags: number;
  options: EdnsOption[];
}

export interface EdnsInput {
  udpPayloadSize?: number | undefined;
  extendedRcode?: number | undefined;
  version?: number | undefined;
  flags?: number | undefined;
  /** Convenience toggle for the EDNS `DO` (`0x8000`) DNSSEC OK bit. */
  dnssecOk?: boolean | undefined;
  options?: readonly EdnsOption[] | undefined;
}

export interface Ecs {
  address: string;
  sourcePrefix: number;
  scopePrefix?: number | undefined;
}

export interface DecodedEcs {
  address: string;
  sourcePrefix: number;
  scopePrefix: number;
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

export interface QueryOptions {
  /** 16-bit DNS transaction ID (`0..65535`). Defaults to `0` unless specified. */
  id?: number | undefined;
  /** 16-bit header flags. Default `FLAGS.RD` (`0x0100`). */
  flags?: number | undefined;
  /** Question class. Default `1` (`IN`). */
  class?: number | undefined;
  /** Attach EDNS(0) (`true` uses `{ udpPayloadSize: 4096, dnssecOk: true }`). */
  edns?: boolean | { udpPayloadSize?: number | undefined; dnssecOk?: boolean | undefined } | undefined;
  /** Client IP (e.g. `CF-Connecting-IP`); automatically validated as public unicast and masked into ECS. */
  clientIp?: string | null | undefined;
  /** IPv4 ECS mask prefix when `clientIp` is supplied. Default `24`. */
  ipv4Prefix?: number | undefined;
  /** IPv6 ECS mask prefix when `clientIp` is supplied. Default `56`. */
  ipv6Prefix?: number | undefined;
  /** Explicit ECS option (overrides `clientIp` when set). */
  ecs?: Ecs | undefined;
  /** Apply RFC 8467 query padding (`true` pads to `128`-byte blocks, or pass explicit block size). */
  pad?: boolean | number | undefined;
  /** Prepend RFC 1035 2-byte big-endian TCP length header via `domain::base::StreamTarget`. Default `false`. */
  tcp?: boolean | undefined;
}

export interface PrepareQueryOptions {
  /** Client IP string (e.g. `CF-Connecting-IP`); injected as masked ECS only when public unicast. */
  clientIp?: string | null | undefined;
  /** IPv4 ECS prefix length (`0..32`). Default `24`. */
  ipv4Prefix?: number | undefined;
  /** IPv6 ECS prefix length (`0..128`). Default `56`. */
  ipv6Prefix?: number | undefined;
  /** EDNS(0) UDP payload size. Default `4096`. */
  udpPayloadSize?: number | undefined;
  /**
   * Control the EDNS(0) `DO` (DNSSEC OK) bit:
   * - `true` (default): set `DO=1`
   * - `false`: explicitly clear `DO=0`
   * - `'preserve'`: preserve the incoming query's `DO` bit (`0` if absent)
   */
  dnssecOk?: boolean | 'preserve' | undefined;
  /** Prepend RFC 1035 2-byte big-endian TCP length header via `domain::base::StreamTarget`. Default `false`. */
  tcp?: boolean | undefined;
}

export interface ReplyOptions {
  /** Explicit response ID (defaults to echoing query ID). */
  id?: number | undefined;
  /** Explicit 16-bit flags (defaults to echoing `OPCODE | RD | CD` with `QR=1` and `RA=true`). */
  flags?: number | undefined;
  /** Set `RA` (`Recursion Available`) bit when `flags` is not explicitly provided. Default `true`. */
  ra?: boolean | undefined;
  /** Explicit question list override. */
  questions?: DnsQuestion[] | undefined;
  /** Authority section records (when building full `DnsMessage` replies). */
  authority?: DnsRecord[] | undefined;
  /** Additional section records (when building full `DnsMessage` replies). */
  additional?: DnsRecord[] | undefined;
  /** Answer RR type (`'A'` / `1` or `'AAAA'` / `28`) when replying with IP addresses or empty NODATA. */
  rtype?: number | string | undefined;
  /** Answer TTL in seconds for IP replies. Default `60`. */
  ttl?: number | undefined;
  /** Full 12-bit RCODE (`0..4095`). Default `0` (`NOERROR`). */
  rcode?: number | undefined;
  /** Optional RFC 8914 Extended DNS Error code. */
  edeCode?: number | undefined;
  /** Optional UTF-8 Extended DNS Error text. */
  edeText?: string | undefined;
  /** EDNS(0) UDP payload size when emitting an OPT record. Default `4096`. */
  udpPayloadSize?: number | undefined;
  /** Only attach EDE on error responses when the client query carried an OPT record. Default `true`. */
  requireClientOptForEde?: boolean | undefined;
  /** Apply RFC 8467 response block padding (`true` pads to `468`-byte blocks, or pass explicit block size). */
  pad?: boolean | number | undefined;
}

export interface ErrorReplyOptions {
  /** Optional RFC 8914 Extended DNS Error code. */
  edeCode?: number | undefined;
  /** Optional UTF-8 Extended DNS Error text. */
  edeText?: string | undefined;
  /** EDNS(0) UDP payload size when emitting an OPT record. Default `4096`. */
  udpPayloadSize?: number | undefined;
  /** Only attach EDE when the client query carried an OPT record. Default `true`. */
  requireClientOptForEde?: boolean | undefined;
}

export interface Validation {
  valid: true;
  id: number;
  flags: number;
  opcode: number;
  isResponse: boolean;
  truncated: boolean;
  rcode: number;
  questionCount: number;
  answerCount: number;
  qdcount: number;
  ancount: number;
  nscount: number;
  arcount: number;
  qname: string | null;
  qtype: number | null;
  qclass: number | null;
  hasEdns: boolean;
  ednsVersion: number | null;
  ednsUdpPayload: number | null;
  ednsDnssecOk: boolean;
  clientEcs: DecodedEcs | null;
  minAnswerTtl: number | null;
}

export interface ExtractedIp {
  name: string;
  rtype: number;
  address: string;
  bytes: Uint8Array;
  ttl: number;
}

export interface HttpsSummary {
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
  1: string[];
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

export interface ServiceRecordOptions {
  /** `0` for AliasMode, `>= 1` for ServiceMode. Default `1`. */
  priority?: number | undefined;
  /** Target domain name. Default `'.'`. */
  target?: string | undefined;
  /** Record TTL in seconds. Default `300`. */
  ttl?: number | undefined;
  /** Record class. Default `1` (`IN`). */
  class?: number | undefined;
  /** SvcParam key `0` (`mandatory`). */
  mandatory?: readonly number[] | undefined;
  /** SvcParam key `1` (`alpn`). */
  alpn?: readonly (string | ByteData)[] | undefined;
  /** SvcParam key `2` (`no-default-alpn`). */
  noDefaultAlpn?: boolean | undefined;
  /** SvcParam key `3` (`port`). */
  port?: number | undefined;
  /** SvcParam key `4` (`ipv4hint`). */
  ipv4Hint?: readonly string[] | undefined;
  /** SvcParam key `5` (`ech`, Base64/Base64url string or raw `ECHConfigList` bytes). */
  ech?: string | Bytes | undefined;
  /** SvcParam key `6` (`ipv6hint`). */
  ipv6Hint?: readonly string[] | undefined;
  /** SvcParam key `7` (`dohpath`). */
  dohPath?: string | undefined;
  /** SvcParam key `8` (`ohttp`). */
  ohttp?: boolean | undefined;
  /** SvcParam key `9` (`tls-supported-groups`). */
  tlsSupportedGroups?: readonly number[] | undefined;
  /** Additional raw or custom SvcParams. */
  params?: readonly SvcParam[] | undefined;
}
