import { RuleError } from './errors.js';

const defaults = Object.freeze({
  maxEchProbeTimeoutMs: 1500, maxEchProbeBytes: 65536,
  maxIpLists: 16, maxIpListEntries: 4096, maxIpListBytes: 262144, ipListTimeoutMs: 2000, maxIpListStateBytes: 4194304,
  maxDomainLists: 16, maxDomainListEntries: 4096, maxDomainListBytes: 262144, domainListTimeoutMs: 1500, maxDomainListStateBytes: 4194304,
  maxUpstreams: 16, maxAddressSources: 16, maxAttributionAddresses: 16, maxAttributionBytes: 16384, attributionTimeoutMs: 1500,
  maxNetworkRequests: 2, maxExecutionTimeMs: 3000, maxWork: 65536, upstreamTimeoutMs: 1500,
  maxQueryBytes: 4096, maxResponseBytes: 16384, maxGroupBytes: 5120, maxConfigBytes: 65536,
  maxGroups: 32, maxRules: 256, maxActions: 1024, maxRecords: 256, maxConditionNodes: 1024,
  maxConditionDepth: 16, maxConditionSteps: 8192, maxConditionValues: 128, maxPatternLength: 256, maxPatternInstructions: 4096, maxContextAddresses: 256,
});
const ceilings = Object.freeze({
  maxEchProbeTimeoutMs: 10000, maxEchProbeBytes: 1048576,
  maxIpLists: 64, maxIpListEntries: 65536, maxIpListBytes: 2097152, ipListTimeoutMs: 10000, maxIpListStateBytes: 16777216,
  maxDomainLists: 64, maxDomainListEntries: 65536, maxDomainListBytes: 2097152, domainListTimeoutMs: 10000, maxDomainListStateBytes: 16777216,
  maxUpstreams: 64, maxAddressSources: 64, maxAttributionAddresses: 256, maxAttributionBytes: 262144, attributionTimeoutMs: 10000,
  maxNetworkRequests: 16, maxExecutionTimeMs: 30000, maxWork: 2097152, upstreamTimeoutMs: 10000,
  maxQueryBytes: 65535, maxResponseBytes: 65535, maxGroupBytes: 65536, maxConfigBytes: 262144,
  maxGroups: 64, maxRules: 8192, maxActions: 32768, maxRecords: 4096, maxConditionNodes: 8192,
  maxConditionDepth: 32, maxConditionSteps: 131072, maxConditionValues: 1024, maxPatternLength: 1024, maxPatternInstructions: 32768, maxContextAddresses: 4096,
});
/** @typedef {{ -readonly [K in keyof typeof defaults]: number }} Limits */
/** @param {unknown} raw @returns {Limits} */
export function loadLimits(raw) {
  if (raw === undefined) return { ...defaults };
  try {
    if (typeof raw === 'string' && raw.length > 4096) throw new Error();
    const value = typeof raw === 'string' ? JSON.parse(raw) : raw;
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
    /** @type {Limits} */
    const limits = { ...defaults };
    for (const [key, item] of Object.entries(value)) {
      if (!Object.hasOwn(defaults, key)) throw new Error();
      const name = /** @type {keyof Limits} */ (key);
      if (!Number.isSafeInteger(item) || item < (name === 'maxEchProbeBytes' ? 1024 : 1) || item > ceilings[name]) throw new Error();
      limits[name] = item;
    }
    return limits;
  } catch {
    throw new RuleError('INVALID_CONFIG', 'Invalid resource limit configuration.');
  }
}
/** @param {number} actual @param {number} maximum @param {import('./errors.js').Location} [location] */
export function within(actual, maximum, location) {
  if (actual > maximum) throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.', location);
}
