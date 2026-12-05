import type { ExtractedIp, ParsedMessage } from '@superdoh/dns';
import type { DohFormat } from '@superdoh/dns/doh';
import type { ConnectFn } from '@superdoh/ech-probe';

export type Ipv6Interval = readonly [bigint, bigint];

export interface CompiledCidrs {
  /** Sorted, merged disjoint `[start, end]` uint32 pairs (`v4[2*i] = start`, `v4[2*i+1] = end`). */
  readonly v4: Uint32Array;
  /** Sorted, merged disjoint `[start, end]` 128-bit unsigned bigint intervals. */
  readonly v6: readonly Ipv6Interval[];
}

export interface UpstreamEndpoint {
  readonly name: string;
  readonly url: string;
  readonly ecs: boolean;
  /** True for domestic resolvers excluded when `foreignOnly: true` (default false). */
  readonly domestic?: boolean | undefined;
}

export interface Env {
  readonly ENTRANCE?: string | undefined;
  /** Optional custom ConnectFn hook used in tests to mock TCP/TLS sockets for DNS over TCP/TLS. */
  readonly __DNS_CONNECT__?: ConnectFn | undefined;
  /** Optional custom ConnectFn hook used in tests to mock TCP sockets for TLS ECH probing. */
  readonly __ECH_CONNECT__?: ConnectFn | undefined;
}

export interface ProfileMatch {
  /** Exact or subdomain suffix rules (case-insensitive, trailing dot ignored; leading '.' is suffix). */
  readonly domains?: readonly string[] | undefined;
  /** Precompiled CIDR intervals matched against Stage-1 IPs or HTTPS(65) hints. */
  readonly cidrs?: CompiledCidrs | undefined;
}

export type StaticAddressMode = 'prepend' | 'merge-cidr' | 'replace';

export interface StaticAddressRule {
  readonly domains: readonly string[];
  readonly ips: readonly string[];
}

export type AddressPolicy =
  | {
      readonly kind: 'preferred';
      readonly domain: string;
      readonly ttl?: number | undefined;
      readonly timeoutMs?: number | undefined;
      readonly verifyCidrs?: CompiledCidrs | undefined;
    }
  | {
      readonly kind: 'static';
      readonly mode: StaticAddressMode;
      readonly exactRules?: Readonly<Record<string, readonly string[]>> | undefined;
      readonly rules: readonly StaticAddressRule[];
      readonly allowedCidrs?: CompiledCidrs | undefined;
      readonly maxIps?: number | undefined;
      readonly ttl?: number | undefined;
    };

export interface EchProbeTarget {
  readonly hostname: string;
  readonly serverName: string;
  readonly port?: number | undefined;
}

export type EchPolicy =
  | {
      readonly kind: 'dns';
      readonly domain: string;
      readonly stripCname?: boolean | undefined;
      readonly stripHints?: boolean | undefined;
      readonly defaultAlpn?: readonly string[] | undefined;
    }
  | {
      readonly kind: 'tls-probe';
      readonly targets: readonly EchProbeTarget[];
      readonly stripCname?: boolean | undefined;
      readonly stripHints?: boolean | undefined;
      readonly defaultAlpn?: readonly string[] | undefined;
      readonly preferredPublicNames?: readonly string[] | undefined;
    };

export interface ServiceProfile {
  readonly id: string;
  readonly regions: readonly string[];
  readonly match: ProfileMatch;
  readonly blockIpv6?: boolean | undefined;
  readonly address?: AddressPolicy | undefined;
  readonly ech?: EchPolicy | undefined;
}

export interface WorkerConfig {
  readonly upstreams: readonly UpstreamEndpoint[];
  readonly ecsPrefix4: number;
  readonly ecsPrefix6: number;
  readonly ecsProtectMs: number;
  readonly hardTimeoutMs: number;
  readonly preferredTimeoutMs: number;
  readonly blockedCidrs: CompiledCidrs;
  readonly profiles: readonly ServiceProfile[];
}

export interface ParsedClientDohRequest {
  readonly wire: Uint8Array;
  readonly query: ParsedMessage;
  readonly format: DohFormat;
  readonly qname: string;
  readonly qtype: number;
  readonly qclass: number;
  readonly opcode: number;
  readonly ednsVersion: number | null;
  readonly hasClientEcs: boolean;
  readonly clientEcsOptOut: boolean;
  readonly isHead: boolean;
  readonly clientHadOpt: boolean;
}

export interface DnsFlowResult {
  readonly wire: Uint8Array;
  readonly upstreamTime?: number | undefined;
  readonly rcode: number;
  readonly answerCount: number;
  readonly ips?: readonly ExtractedIp[] | undefined;
  readonly syntheticTtl?: number | undefined;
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
