/**
 * Upstream DNS transport and primary/fallback racing facade.
 */

export { queryDohEndpoint } from './doh-transport.js';
export {
  UPSTREAMS,
  parseUpstreamUrl,
  queryBatchUpstream,
  queryPrimaryFallback,
  querySingleUpstream,
  type BatchUpstreamOptions,
  type ParsedUpstreamTarget,
  type PrimaryFallbackOptions,
  type PrimaryFallbackResult,
  type SingleUpstreamOptions,
} from './race.js';
export {
  DEFAULT_HARD_TIMEOUT_MS,
  querySocketBatch,
  querySocketEndpoint,
  type SocketUpstreamTarget,
} from './socket-transport.js';
