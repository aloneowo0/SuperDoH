import { executeNative as executePlan } from './index.js';
import { createDnsSession } from '../../lib/dns/session.js';

/** App composition binds the generic Native dispatcher to the DNS-owned state adapter. */
/** @param {Uint8Array} queryWire @param {unknown} configuration @param {{ports?: import('../../lib/platform-ports.js').PlatformPorts; limits?: unknown; signal?: AbortSignal; context?: import('../../lib/library-protocol.js').RequestContext; requestId?: string; onEvent?: (event: import('../rules/types.js').FailureEvent) => void; registry?: {libraries: Map<string, unknown>; libraryOperations: Map<string, readonly string[]>; libraryServices: Map<string, readonly string[]>; libraryResources: Map<string, readonly string[]>}; embedded?: {domainLists?: unknown; ipLists?: unknown}; bindings?: Record<string, string>}} [options] @returns {Promise<Uint8Array>} */
export function executeDnsPlan(queryWire, configuration, options = {}) {
  return executePlan(queryWire, configuration, { ...options, session: createDnsSession() }).then(result => /** @type {Uint8Array} */ (result));
}
