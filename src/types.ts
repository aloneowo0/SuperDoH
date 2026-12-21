import type { ExtractedIp } from '@superdoh/dns';
import type { ConnectFn } from '@superdoh/ech-probe';

export type Ipv6Interval = readonly [bigint, bigint];

export interface CompiledCidrs {
  /** Sorted, merged disjoint `[start, end]` uint32 pairs (`v4[2*i] = start`, `v4[2*i+1] = end`). */
  readonly v4: Uint32Array;
  /** Sorted, merged disjoint `[start, end]` 128-bit unsigned bigint intervals. */
  readonly v6: readonly Ipv6Interval[];
}

export interface UpstreamTarget {
  readonly name: string;
  readonly url: string;
}

export interface UpstreamsConfig {
  readonly primary: UpstreamTarget;
  readonly fallback: UpstreamTarget;
  readonly meta?: UpstreamTarget | undefined;
  readonly primaryGraceMs: number;
  readonly hardTimeoutMs: number;
}

export type ServiceGroup = 'cf' | 'meta' | 'google' | 'cft' | 'vrc' | 'fastly' | 'none';
export type DisableableGroup = Exclude<ServiceGroup, 'none'> | 'forced' | 'dns302';

export interface SpecialDomainRule {
  readonly domains: readonly string[];
  readonly group: Exclude<ServiceGroup, 'none'>;
  readonly v4Only: boolean;
  readonly googleMode?: 'ggc' | 'hybrid' | 'relay' | 'direct' | undefined;
  readonly preferredDomain?: string | undefined;
  readonly alpn?: readonly string[] | undefined;
  readonly forced?: boolean | undefined;
}

export interface GoogleProxyRule {
  readonly domains: readonly string[];
  readonly ips: readonly string[];
  readonly v6Ips?: readonly string[] | undefined;
  readonly v4Only?: boolean | undefined;
  readonly h3Ipv6OnlyHint?: boolean | undefined;
}

export interface MetaEcsGroup {
  readonly label: string;
  readonly subnet: string;
  readonly v4?: boolean | undefined;
  readonly v6?: boolean | undefined;
}

export interface PreferredDomainsConfig {
  readonly cf: string;
  readonly cft: string;
  readonly vrc: string;
  readonly meta?: string | undefined;
  readonly fastly?: string | undefined;
}

export type EcsOverrideConfig =
  | { readonly mode: 'off' }
  | { readonly mode: 'static'; readonly ip: string }
  | { readonly mode: 'auto' };

export interface ClientCfInfo {
  readonly country?: string | undefined;
  readonly asn?: number | undefined;
  readonly asOrganization?: string | undefined;
  readonly regionCode?: string | undefined;
}

export interface Dns302Rule {
  /** ISO 3166-1 alpha-2 visitor country codes (case-insensitive, e.g. `['CN']`, or `['*']` for any). */
  readonly countries: readonly string[];
  /** Target RFC 8484 GET-capable DoH endpoint URL. */
  readonly targetUrl: string;
  /** Optional domain patterns (`example.org` suffix or `=exact.example.org`). */
  readonly domains?: readonly string[] | undefined;
  /** Optional custom domain matcher predicate. */
  readonly match?: ((qname: string) => boolean) | undefined;
}

export interface WorkerConfig {
  readonly upstreams: UpstreamsConfig;
  readonly ecsPrefix4: number;
  readonly ecsPrefix6: number;
  readonly ecsOverride?: EcsOverrideConfig | undefined;
  readonly preferredTimeoutMs: number;
  readonly probeTimeoutMs: number;
  readonly allowPlaintextFallback: boolean;
  readonly blockedCidrs: CompiledCidrs;
  readonly specialDomains: readonly SpecialDomainRule[];
  readonly passthroughDomains?: readonly string[] | undefined;
  readonly metaEcsGroups: readonly MetaEcsGroup[];
  readonly metaProbeIps?: readonly string[] | undefined;
  readonly fastlyPopBases?: readonly number[] | undefined;
  readonly preferredDomains: PreferredDomainsConfig;
  readonly disabledGroups?: ReadonlySet<DisableableGroup> | undefined;
  readonly dns302Url?: string | undefined;
  readonly dns302Rules?: readonly Dns302Rule[] | undefined;
}

export interface Env {
  readonly ENTRANCE?: string | undefined;
  readonly ASSETS?: Fetcher | undefined;
  readonly PRIMARY_UPSTREAM?: string | undefined;
  readonly META_UPSTREAM?: string | undefined;
  readonly DISABLE_GROUPS?: string | undefined;
  readonly ECS_OVERRIDE?: string | undefined;
  readonly __DNS_CONNECT__?: ConnectFn | undefined;
  readonly __ECH_CONNECT__?: ConnectFn | undefined;
}

export interface ParsedBinaryDohRequest {
  readonly wire: Uint8Array;
  readonly id: number;
  readonly qname: string;
  readonly qtype: number;
  readonly qclass: number;
  readonly opcode: number;
  readonly ednsVersion: number | null;
  readonly hasClientEcs: boolean;
  readonly clientEcsOptOut: boolean;
  readonly isHead: boolean;
  readonly clientHadOpt: boolean;
  readonly protocolErrorRcode: number | null;
}

export interface AddressSet {
  readonly v4: readonly Uint8Array[];
  readonly v6: readonly Uint8Array[];
  readonly ttl: number;
}

export type PipelineStage =
  | 'local'
  | 'redirect'
  | 'passthrough'
  | 'special'
  | 'ech'
  | 'optimize'
  | 'error';
export type UpstreamChoice = 'primary' | 'fallback' | 'none';

export interface DnsFlowResult {
  readonly wire: Uint8Array;
  readonly rcode: number;
  readonly answerCount: number;
  readonly syntheticTtl?: number | undefined;
  readonly stage: PipelineStage;
  readonly group: ServiceGroup | 'reserved';
  readonly upstream: UpstreamChoice;
  readonly redirectUrl?: string | undefined;
}

export type ResponseClassification = 'positive' | 'negative' | 'invalid';

export interface EvaluatedUpstreamResponse {
  readonly passed: boolean;
  readonly classification: ResponseClassification;
  readonly reason: string | null;
  readonly rcode: number;
  readonly answerCount: number;
  readonly ips: readonly ExtractedIp[];
}

export interface CachedEchConfig {
  readonly base64: string;
  readonly alpn: readonly string[];
  readonly stale?: boolean | undefined;
}
