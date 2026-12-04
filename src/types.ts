import type { ExtractedIp, ParsedMessage } from '@superdoh/dns';
import type { DohFormat } from '@superdoh/dns/doh';
import type { ConnectFn } from '@superdoh/ech-probe';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'none';

export type CdnOwner =
  | 'CF'
  | 'META'
  | 'CFT'
  | 'VRC'
  | 'GOOGLE'
  | 'FASTLY'
  | 'NETFLIX'
  | 'TELEGRAM'
  | 'TWITTER'
  | 'TOR';

export type EchOwner = 'CF' | 'META';

export type ResponseClassification = 'positive' | 'negative' | 'invalid';

export interface UpstreamEntry {
  readonly url: string;
  readonly ecs: boolean;
}

export type UpstreamMap = Record<string, UpstreamEntry>;

export interface BlockedRange {
  readonly family: 4 | 6;
  readonly addr?: readonly number[] | undefined;
  readonly mask: number;
}

export interface GoogleProxyEntry {
  readonly ips: readonly string[];
  readonly sni: string | null;
  readonly match: readonly string[];
}

export interface RegionEntry {
  readonly preferredCf: string;
  readonly preferredCft: string;
  readonly preferredVrc: string;
  readonly remap: readonly string[];
  readonly ech: boolean;
  readonly google?: readonly GoogleProxyEntry[] | undefined;
}

export type RegionConfigMap = Record<string, RegionEntry>;

export interface Env {
  readonly ENTRANCE?: string | undefined;
  readonly PROXY?: string | undefined;
  /** Optional custom ConnectFn hook used in tests to mock TCP sockets for Meta ECH probing. */
  readonly __ECH_CONNECT__?: ConnectFn | undefined;
  readonly [key: `CUSTOM_${string}`]: string | undefined;
}

export interface RuntimeUpstreams {
  readonly upstreams: UpstreamMap;
  readonly upstreamKeys: readonly string[];
  readonly foreignUpstreams: readonly string[];
  readonly validProviders: ReadonlySet<string>;
}

export interface FallbackRecord {
  readonly stage: string;
  readonly domain?: string | undefined;
  readonly owner?: string | undefined;
  readonly reason: string;
  readonly from: string;
  readonly to: string;
}

export interface RequestContext {
  requestId: string;
  startedAt: number;
  provider: string | null;
  qname: string;
  qtype: number;
  region: string;
  clientIP: string | null;
  owner: string | null;
  classificationSource?: string | undefined;
  optimizationTarget?: string | undefined;
  optimizationApplied: boolean;
  echInjected: boolean;
  echStatus: string | null;
  auto1: { elapsedMs: number; rcode: number; answerCount: number } | null;
  preferred: { owner: string; candidateCount: number; fallback: boolean } | null;
  meta: {
    firstValidMs: number;
    candidateCount: number;
    reachableCount: number;
    staticCandidateCount: number;
  } | null;
  googleProxy: { mixed: number; proxy: number; total: number } | null;
  fallbacks: FallbackRecord[];
}

export interface ParsedClientDohRequest {
  readonly wire: Uint8Array;
  readonly query: ParsedMessage;
  readonly format: DohFormat;
  readonly qname: string;
  readonly qtype: number;
  readonly clientHadOpt: boolean;
  forcedOwner: EchOwner | null;
}

export interface DnsFlowResult {
  readonly wire: Uint8Array;
  readonly upstreamTime?: number | undefined;
  readonly rcode: number;
  readonly answerCount: number;
}

export interface EvaluatedUpstreamResponse {
  readonly passed: boolean;
  readonly classification: ResponseClassification;
  readonly reason: string | null;
  readonly rcode: number;
  readonly answerCount: number;
  readonly ips: readonly ExtractedIp[];
}

export interface UpstreamQueryResult {
  readonly wire: Uint8Array | null;
  readonly time: number;
  readonly valid: boolean;
  readonly classification: ResponseClassification;
  readonly rcode: number;
  readonly answerCount: number;
  readonly ips: readonly ExtractedIp[];
}

export interface CachedEchConfig {
  readonly base64: string;
  readonly alpn: readonly string[];
  readonly stale?: boolean | undefined;
}
