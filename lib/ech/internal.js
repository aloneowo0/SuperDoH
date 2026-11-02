// @ts-check
import { getRcode, getSvcParam, parseMessage, TYPES } from '../dns-wasm/index.js';
import { EchProbeError, parseEchConfigList } from '../ech-probe/config.js';
import { prepareTrustAnchors } from '../ech-probe/internal/certificate.js';

export class EchOperationError extends Error {
  /** @param {string} code @param {string} message @param {{cause?: unknown}} [options] */
  constructor(code, message, options) { super(message, options); this.name = 'EchOperationError'; this.code = code; }
}
const object = /** @param {unknown} value */ value => !!value && typeof value === 'object' && !Array.isArray(value);
/** @typedef {{hostname: string; port: number; serverName: string; alpn: string[]; timeoutMs: number; maxBytes: number; verifyCertificate: boolean; caCertificates?: Uint8Array[]; cacheTtl: number}} ProbeOptions */
/** @typedef {import('../dns-wasm/index.js').DnsMessage} DnsMessage */

/** Parse and canonicalize a configured standard Base64 ECHConfigList using the shared parser.
 * @param {unknown} config
 */
export function directEch(config) {
  if (typeof config !== 'string' || config.length === 0 || config.length > 87384 || config.length % 4 !== 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(config)) {
    throw new EchOperationError('INVALID_ECH_CONFIG', 'ECHConfigList must be valid standard Base64.');
  }
  try {
    const decoded = Uint8Array.from(atob(config), char => char.charCodeAt(0));
    if (decoded.length > 65537) throw new Error('ECHConfigList too large.');
    const parsed = parseEchConfigList(decoded);
    if (parsed.base64 !== config) throw new Error('Noncanonical ECHConfigList.');
    return Object.freeze({ bytes: parsed.bytes.slice(), base64: parsed.base64, source: 'direct' });
  } catch (error) {
    if (error instanceof EchOperationError) throw error;
    throw new EchOperationError('INVALID_ECH_CONFIG', 'ECHConfigList is structurally invalid.', { cause: error });
  }
}
/** @param {unknown} name @returns {string} */
function normalizedName(name) {
  if (typeof name !== 'string') throw new Error('Invalid DNS name.');
  const value = name === '' ? '.' : name;
  if (value === '.') return value;
  const normalized = value.replace(/\.$/, '').toLowerCase();
  if (!normalized || normalized.length > 253 || normalized.split('.').some(label => !/^[a-z0-9_-]{1,63}$/.test(label))) throw new Error('Invalid DNS name.');
  return normalized;
}
/** Extract one distinct qualifying HTTPS ServiceMode ECHConfigList. */
/** @param {DnsMessage | Uint8Array | ArrayBuffer} response @param {string} sourceName */
export function extractEch(response, sourceName) {
  try {
    const message = response instanceof Uint8Array || response instanceof ArrayBuffer ? parseMessage(response) : response;
    const source = normalizedName(sourceName);
    if (!message || !Array.isArray(message.questions) || !Array.isArray(message.answers) ||
        !(message.flags & 0x8000) || message.flags & 0x0200 || getRcode(message) !== 0 ||
        message.questions.length !== 1 || message.questions[0].rtype !== TYPES.HTTPS || message.questions[0].class !== 1 ||
        normalizedName(message.questions[0].name) !== source) throw new Error('Not a valid HTTPS source answer.');
    const candidates = new Map();
    for (const rr of message.answers) {
      if (rr.rtype !== TYPES.HTTPS || rr.class !== 1 || normalizedName(rr.name) !== source || !rr.rdata || !('Https' in rr.rdata) || rr.rdata.Https.priority === 0) continue;
      const encoded = getSvcParam(rr, 5);
      if (encoded === undefined) continue;
      if (typeof encoded !== 'string') throw new Error('ECH param is malformed.');
      const candidate = directEch(encoded);
      candidates.set(candidate.base64, Object.freeze({ ...candidate, source: 'https' }));
    }
    if (candidates.size === 0) throw new EchOperationError('NO_ECH_CONFIG', 'No qualifying HTTPS ServiceMode record contains ECH.');
    if (candidates.size > 1) throw new EchOperationError('AMBIGUOUS_ECH_CONFIG', 'HTTPS ServiceMode records contain distinct ECH configurations.');
    return /** @type {ReturnType<typeof directEch>} */ (candidates.values().next().value);
  } catch (error) {
    if (error instanceof EchOperationError) throw error;
    throw new EchOperationError('INVALID_ECH_SOURCE', 'HTTPS response is not a valid ECH source answer.', { cause: error });
  }
}
/** Strict validation/copying for ECH probe configuration; custom trust roots require explicit verification. */
/** @param {unknown} raw @returns {ProbeOptions} */
export function validateProbeOptions(raw) {
  try {
    if (!object(raw)) throw new Error();
    const input = /** @type {Record<string, unknown>} */ (raw);
    const allowed = new Set(['hostname', 'port', 'serverName', 'alpn', 'timeoutMs', 'maxBytes', 'verifyCertificate', 'caCertificates', 'cacheTtl']);
    if (Object.keys(input).some(key => !allowed.has(key))) throw new Error();
    if (typeof input.hostname !== 'string' || !input.hostname || input.hostname.length > 253) throw new Error();
    const inputHostname = input.hostname.toLowerCase().replace(/\.$/, '');
    const bracketedIpv6 = inputHostname.startsWith('[') && inputHostname.endsWith(']');
    const hostname = bracketedIpv6 ? inputHostname.slice(1, -1) : inputHostname;
    const isIpv4 = /^[0-9]+(?:\.[0-9]+){3}$/.test(hostname), isIpv6 = hostname.includes(':');
    if (isIpv4) {
      if (hostname.split('.').some(part => Number(part) > 255 || String(Number(part)) !== part)) throw new Error();
    } else if (isIpv6) {
      if (!/^[0-9a-f:.]+$/i.test(hostname)) throw new Error();
      new URL(`http://[${hostname}]/`);
    } else if (hostname.length > 253 || hostname.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) || /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(hostname.split('.').at(-1) ?? '')) throw new Error();
    const port = input.port === undefined ? 443 : input.port;
    if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error();
    const serverName = input.serverName === undefined ? (isIpv4 || isIpv6 ? undefined : hostname) : input.serverName;
    if (typeof serverName !== 'string' || !serverName || serverName.length > 253 || serverName.endsWith('.') || serverName.includes(':') || /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(serverName.split('.').at(-1) ?? '') || serverName.split('.').some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw new Error();
    const alpn = input.alpn === undefined ? [] : input.alpn;
    if (!Array.isArray(alpn) || alpn.some((item, index) => typeof item !== 'string' || !/^[\x01-\x7f]{1,255}$/.test(item) || alpn.indexOf(item) !== index) || alpn.reduce((n, item) => n + item.length + 1, 0) > 12000) throw new Error();
    const timeoutMs = input.timeoutMs === undefined ? 8000 : input.timeoutMs, maxBytes = input.maxBytes === undefined ? 65536 : input.maxBytes;
    if (typeof timeoutMs !== 'number' || typeof maxBytes !== 'number' || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60000 || !Number.isSafeInteger(maxBytes) || maxBytes < 1024 || maxBytes > 1048576) throw new Error();
    const verifyCertificate = input.verifyCertificate === undefined ? false : input.verifyCertificate;
    if (typeof verifyCertificate !== 'boolean') throw new Error();
    let caCertificates;
    if (input.caCertificates !== undefined) {
      if (!verifyCertificate || !Array.isArray(input.caCertificates) || input.caCertificates.length === 0 || input.caCertificates.length > 64) throw new Error();
      let total = 0;
      caCertificates = input.caCertificates.map(value => {
        if (typeof value === 'string') {
          total += new TextEncoder().encode(value).byteLength;
          if (!value || total > 1048576) throw new Error();
          return value;
        }
        if (!Array.isArray(value) || !value.length || value.length > 1048576 || value.some(byte => !Number.isInteger(byte) || byte < 0 || byte > 255)) throw new Error();
        total += value.length;
        if (total > 1048576) throw new Error();
        return Uint8Array.from(value);
      });
      caCertificates = prepareTrustAnchors(caCertificates);
    }
    const cacheTtl = input.cacheTtl === undefined ? 60 : input.cacheTtl;
    if (typeof cacheTtl !== 'number' || !Number.isSafeInteger(cacheTtl) || cacheTtl < 0 || cacheTtl > 86400) throw new Error();
    return Object.freeze({ hostname, port, serverName, alpn: [...alpn], timeoutMs, maxBytes, verifyCertificate,
      ...(caCertificates === undefined ? {} : { caCertificates }), cacheTtl });
  } catch (error) {
    if (error instanceof EchOperationError) throw error;
    throw new EchOperationError('ECH_INVALID', 'Invalid ECH probe configuration.', { cause: error });
  }
}
/** Stable cache identity includes target, timeout/size, authentication choice, and exact custom trust roots. @param {ProbeOptions} options */
export function probeIdentity(options) {
  const trust = options.caCertificates?.map(anchor => typeof anchor === 'string' ? { pem: anchor } : { bytes: Array.from(anchor) });
  return JSON.stringify({ hostname: options.hostname, port: options.port, serverName: options.serverName, alpn: options.alpn,
    timeoutMs: options.timeoutMs, maxBytes: options.maxBytes, verifyCertificate: options.verifyCertificate, caCertificates: trust, cacheTtl: options.cacheTtl });
}
/** Normalize probe failures without leaking low-level messages or credential material.
 * @param {unknown} error @param {import('../platform-ports.js').RequestBudget} budget
 */
export function mapProbeError(error, budget) {
  try { budget.check(); } catch (failure) { return failure; }
  if (error instanceof EchProbeError && error.code === 'LIMIT') return new EchOperationError('RESOURCE_LIMIT', 'ECH probe exceeded its resource limit.');
  if (error instanceof EchProbeError && error.code === 'TIMEOUT') return new EchOperationError('ECH_PROBE_TIMEOUT', 'ECH probe exceeded its time limit.');
  if (error instanceof EchProbeError && error.code === 'ABORTED') return new EchOperationError('REQUEST_CANCELLED', 'The ECH probe was cancelled.');
  if (error instanceof EchOperationError) return error;
  return new EchOperationError('ECH_PROBE_FAILED', 'ECH probe failed.');
}
