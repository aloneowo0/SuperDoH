export type NameValue = string | { from: 'original.name' | 'query.name' };

export type DeepReadonly<T> = T extends object ? { readonly [K in keyof T]: DeepReadonly<T[K]> } : T;

export interface FailureReason {
  readonly kind: 'Error' | 'TypeError' | 'RangeError';
  readonly message: string;
}

export interface FailureEvent {
  readonly event: 'action_failed' | 'execution_failed' | 'observer_failed';
  readonly level: 'error';
  readonly requestId: string;
  readonly location: Readonly<{ group?: string; rule?: number; action?: number; source?: string; steps?: readonly number[] }>;
  readonly actionType?: string;
  readonly code: string;
  readonly message: string;
  readonly reason?: FailureReason;
  readonly disposition: 'terminated' | 'rolled_back_continue';
  readonly rolledBack: boolean;
}

export interface NetworkAttributes {
  ip?: string;
  asn?: number;
  country?: string;
  region?: string;
  city?: string;
  colo?: string;
}

export interface MatchingContext {
  client?: NetworkAttributes;
  edge?: NetworkAttributes;
  addresses?: Record<string, Pick<NetworkAttributes, 'asn' | 'country' | 'region' | 'city'>>;
}

export interface ExecutionOptions {
  signal?: AbortSignal;
  context?: DeepReadonly<MatchingContext>;
  requestId?: string;
  onEvent?: (event: FailureEvent) => void;
}

export type ResolvedUpstream = { transport: 'https'; url: string } | { transport: 'tcp'; address: string; port: number };
