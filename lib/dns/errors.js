/** @param {string} message @returns {RangeError & {code: 'RESOURCE_LIMIT'}} */
export function resourceLimit(message) {
  return /** @type {RangeError & {code: 'RESOURCE_LIMIT'}} */ (Object.assign(new RangeError(message), { code: 'RESOURCE_LIMIT' }));
}
/** @param {'UPSTREAM_FAILED' | 'UPSTREAM_INVALID' | 'CACHE_FAILED'} code @param {string} message @param {unknown} [cause] @returns {TypeError & {code: 'UPSTREAM_FAILED' | 'UPSTREAM_INVALID' | 'CACHE_FAILED'}} */
export function dnsFailure(code, message, cause) {
  const error = new TypeError(message, cause === undefined ? undefined : { cause });
  return /** @type {TypeError & {code: 'UPSTREAM_FAILED' | 'UPSTREAM_INVALID' | 'CACHE_FAILED'}} */ (Object.assign(error, { code }));
}
