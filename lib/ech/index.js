// @ts-check
import { TYPES } from '../dns-wasm/index.js';
import { EchOperationError, directEch, extractEch, validateProbeOptions } from './internal.js';
import { executeProbe } from './probe.js';
import { prepareTrustAnchors } from '../ech-probe/internal/certificate.js';

/** @typedef {{read?: boolean; write?: boolean; maxTtl?: number}} EchCachePolicy */
/** @typedef {boolean | EchCachePolicy} EchCacheOption */
/** @typedef {{base64: string; source: 'direct' | 'https' | 'probe'}} EchValue */
/** @param {unknown} value @returns {Record<string, unknown>} */
function object(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new EchOperationError('ECH_INVALID', 'Invalid ECH action input.');
  return /** @type {Record<string, unknown>} */ (value);
}
/** @param {unknown} value @param {string[]} allowed */
function fields(value, allowed) {
  const input = object(value);
  if (Object.keys(input).some(key => !allowed.includes(key))) throw new EchOperationError('ECH_INVALID', 'Invalid ECH action input.');
  return input;
}
/** @param {unknown} value @returns {EchCacheOption | undefined} */
function cachePolicy(value) {
  if (value === undefined) return undefined;
  if (typeof value === 'boolean') return value;
  const input = fields(value, ['read', 'write', 'maxTtl']);
  /** @type {EchCachePolicy} */ const output = {};
  for (const key of /** @type {const} */ (['read', 'write'])) if (input[key] !== undefined) {
    if (typeof input[key] !== 'boolean') throw new EchOperationError('ECH_INVALID', 'Invalid ECH DNS cache policy.');
    output[key] = input[key];
  }
  if (input.maxTtl !== undefined) {
    if (typeof input.maxTtl !== 'number' || !Number.isInteger(input.maxTtl) || input.maxTtl < 0 || input.maxTtl > 86400) throw new EchOperationError('ECH_INVALID', 'Invalid ECH DNS cache policy.');
    output.maxTtl = input.maxTtl;
  }
  return Object.freeze(output);
}
/** @param {unknown} value */
/** @param {unknown} value @returns {value is {ref: string}} */
function isResultReference(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const reference = /** @type {Record<string, unknown>} */ (value);
  if (Object.keys(reference).length !== 1 || typeof reference.ref !== 'string') return false;
  return /^results\.[A-Za-z][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z][A-Za-z0-9_-]{0,63})*$/.test(reference.ref);
}
/** @param {unknown} value @returns {EchValue} */
function validateEchValue(value) {
  if (typeof value === 'string') {
    const candidate = directEch(value);
    return Object.freeze({ base64: candidate.base64, source: 'direct' });
  }
  const input = fields(value, ['base64', 'source']);
  if (typeof input.base64 !== 'string' || !['direct', 'https', 'probe'].includes(String(input.source))) throw new EchOperationError('INVALID_ECH_CONFIG', 'Invalid resolved ECH configuration value.');
  const parsed = directEch(input.base64);
  return Object.freeze({ base64: parsed.base64, source: /** @type {EchValue['source']} */ (input.source) });
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext & {resolveResource(libraryId: string, resourceName: string, key: string): unknown}} _context */
function validateLoadEch(input, _context) {
  const value = fields(input, ['config']), candidate = directEch(value.config);
  return Object.freeze({ base64: candidate.base64, source: 'direct' });
}
/** @param {EchValue} input */
function executeLoadEch(input) { return { value: Object.freeze({ base64: input.base64, source: input.source }) }; }
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext & {resolveResource(libraryId: string, resourceName: string, key: string): unknown}} context */
function validateQueryEch(input, context) {
  const value = fields(input, ['name', 'upstream', 'cache']);
  if (typeof value.name !== 'string' || value.name.length < 1 || value.name.length > 253) throw new EchOperationError('ECH_INVALID', 'Invalid ECH DNS source name.');
  const name = value.name.toLowerCase().replace(/\.$/, '');
  if (!name || name.split('.').some(label => !/^[a-z0-9_-]{1,63}$/.test(label))) throw new EchOperationError('ECH_INVALID', 'Invalid ECH DNS source name.');
  if (typeof value.upstream !== 'string' || !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(value.upstream)) throw new EchOperationError('ECH_INVALID', 'Invalid ECH upstream name.');
  context.resolveResource('dns', 'upstreams', value.upstream);
  return Object.freeze({ name, upstream: value.upstream, ...(value.cache === undefined ? {} : { cache: cachePolicy(value.cache) }) });
}
/** @param {{name: string; upstream: string; cache?: EchCacheOption}} input @param {import('../library-protocol.js').OperationContext} context */
async function executeQueryEch(input, context) {
  const response = await context.services.dns.query({ name: input.name, queryType: TYPES.HTTPS, upstream: input.upstream, ...(input.cache === undefined ? {} : { cache: input.cache }) });
  const candidate = extractEch(/** @type {import('../dns-wasm/index.js').DnsMessage} */ (response), input.name);
  return { value: Object.freeze({ base64: candidate.base64, source: 'https' }) };
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext} _context */
function validateProbeEch(input, _context) {
  const value = fields(input, ['options']);
  return Object.freeze(validateProbeOptions(value.options));
}
/** @param {ReturnType<typeof validateProbeOptions>} input @param {import('../library-protocol.js').OperationContext} context */
async function executeProbeEch(input, context) {
  const candidate = await executeProbe(input, context, context.limits);
  return { value: Object.freeze({ base64: candidate.base64, source: 'probe' }) };
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext} context */
function validateApplyEch(input, context) {
  const value = fields(input, ['config', 'selector']);
  const config = isResultReference(value.config) ? Object.freeze({ ...object(value.config) }) : validateEchValue(value.config);
  let selector;
  if (value.selector !== undefined) {
    if (typeof value.selector !== 'string' || value.selector.length === 0) throw new EchOperationError('ECH_INVALID', 'ECH selector must be a bounded CEL expression.');
    selector = context.predicate.compile(value.selector);
  }
  return Object.freeze({ config, ...(selector === undefined ? {} : { selector }) });
}
/** @param {{config: unknown; selector?: unknown}} input @param {import('../library-protocol.js').OperationContext} context */
async function executeApplyEch(input, context) {
  const config = validateEchValue(input.config);
  return context.services.dns.applyEch({ config, ...(input.selector === undefined ? {} : { selector: input.selector }) });
}

/** @param {unknown} value */
function preflightCachePolicy(value) {
  if (isResultReference(value) || typeof value === 'boolean') return;
  const input = fields(value, ['read', 'write', 'maxTtl']), staticFields = /** @type {Record<string, unknown>} */ ({});
  for (const key of ['read', 'write', 'maxTtl']) if (input[key] !== undefined && !isResultReference(input[key])) staticFields[key] = input[key];
  cachePolicy(staticFields);
}
/** @param {unknown} value */
function preflightEchValue(value) {
  if (typeof value === 'string') { directEch(value); return; }
  const input = fields(value, ['base64', 'source']);
  if (!isResultReference(input.source) && (typeof input.source !== 'string' || !['direct', 'https', 'probe'].includes(input.source))) throw new EchOperationError('INVALID_ECH_CONFIG', 'Invalid resolved ECH configuration value.');
  if (!isResultReference(input.base64)) directEch(input.base64);
}
/** @param {unknown} value */
function preflightProbeOptions(value) {
  const fieldsAllowed = ['hostname', 'port', 'serverName', 'alpn', 'timeoutMs', 'maxBytes', 'verifyCertificate', 'caCertificates', 'cacheTtl'];
  const input = fields(value, fieldsAllowed), sanitized = /** @type {Record<string, unknown>} */ ({ ...input });
  for (const [key, replacement] of Object.entries({ hostname: 'probe.example', port: 443, serverName: 'probe.example', timeoutMs: 8000, maxBytes: 65536, verifyCertificate: false, cacheTtl: 60 })) if (isResultReference(input[key])) sanitized[key] = replacement;
  if (Array.isArray(input.alpn)) sanitized.alpn = input.alpn.map((item, index) => isResultReference(item) ? `p${index}` : item);
  else if (isResultReference(input.alpn)) sanitized.alpn = [];
  const roots = input.caCertificates;
  if (isResultReference(roots)) {
    if (!isResultReference(input.verifyCertificate) && input.verifyCertificate !== true) throw new EchOperationError('ECH_INVALID', 'Custom trust roots require certificate verification.');
    delete sanitized.caCertificates;
  } else if (Array.isArray(roots) && roots.some(isResultReference)) {
    if (!isResultReference(input.verifyCertificate) && input.verifyCertificate !== true) throw new EchOperationError('ECH_INVALID', 'Custom trust roots require certificate verification.');
    if (roots.length === 0 || roots.length > 64) throw new EchOperationError('ECH_INVALID', 'Invalid ECH probe trust roots.');
    for (const root of roots) if (!isResultReference(root)) prepareTrustAnchors([root]);
    delete sanitized.caCertificates;
  }
  validateProbeOptions(sanitized);
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext} context */
function preflightLoadEch(input, context) {
  const value = fields(input, ['config']);
  if (!isResultReference(value.config)) directEch(value.config);
  void context;
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext & {resolveResource(libraryId: string, resourceName: string, key: string): unknown}} context */
function preflightQueryEch(input, context) {
  const value = fields(input, ['name', 'upstream', 'cache']);
  if (!isResultReference(value.name)) {
    if (typeof value.name !== 'string' || value.name.length < 1 || value.name.length > 253) throw new EchOperationError('ECH_INVALID', 'Invalid ECH DNS source name.');
    const name = value.name.toLowerCase().replace(/\.$/, '');
    if (!name || name.split('.').some(label => !/^[a-z0-9_-]{1,63}$/.test(label))) throw new EchOperationError('ECH_INVALID', 'Invalid ECH DNS source name.');
  }
  if (!isResultReference(value.upstream)) {
    if (typeof value.upstream !== 'string' || !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(value.upstream)) throw new EchOperationError('ECH_INVALID', 'Invalid ECH upstream name.');
    context.resolveResource('dns', 'upstreams', value.upstream);
  }
  if (value.cache !== undefined) preflightCachePolicy(value.cache);
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext} context */
function preflightProbeEch(input, context) {
  const value = fields(input, ['options']);
  if (!isResultReference(value.options)) preflightProbeOptions(value.options);
  void context;
}
/** @param {unknown} input @param {import('../library-protocol.js').ValidationContext} context */
function preflightApplyEch(input, context) {
  const value = fields(input, ['config', 'selector']);
  if (!isResultReference(value.config)) preflightEchValue(value.config);
  if (value.selector !== undefined && !isResultReference(value.selector)) {
    if (typeof value.selector !== 'string' || value.selector.length === 0) throw new EchOperationError('ECH_INVALID', 'ECH selector must be a bounded CEL expression.');
    context.predicate.compile(value.selector);
  }
}

export const library = Object.freeze({
  id: 'ech', version: '1.0.0', apiVersion: '1',
  dependencies: Object.freeze({ dns: '1.0.0' }),
  resources: Object.freeze([]),
  services: Object.freeze({}),
  operations: Object.freeze({
    loadEch: Object.freeze({ preflight: preflightLoadEch, validate: validateLoadEch, execute: executeLoadEch }),
    queryEch: Object.freeze({ preflight: preflightQueryEch, validate: validateQueryEch, execute: executeQueryEch }),
    probeEch: Object.freeze({ preflight: preflightProbeEch, validate: validateProbeEch, execute: executeProbeEch }),
    applyEch: Object.freeze({ preflight: preflightApplyEch, validate: validateApplyEch, execute: executeApplyEch }),
  }),
});
