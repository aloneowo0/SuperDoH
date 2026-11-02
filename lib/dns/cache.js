import { dnsFailure } from './errors.js';
import { encodeMessage, encodeResponse, getRcode, parseMessage, TYPES } from '../dns-wasm/index.js';
import { httpFreshness } from '../http-freshness.js';
const PREFIX = 'dns-original:v1:';
const HEADER = 16;
const MAGIC = [83, 68, 67, 49];
/** @typedef {import('../dns-wasm/index.js').DnsMessage} DnsMessage */
/** @param {unknown} value @returns {{read: boolean; write: boolean; maxTtl: number}} */
export function validateCachePolicy(value) {
  if (value === undefined) value = {};
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !['read', 'write', 'maxTtl'].includes(k))) throw new TypeError('Invalid DNS cache policy.');
  const v = /** @type {{read?: unknown; write?: unknown; maxTtl?: unknown}} */ (value);
  const p = /** @type {{read: boolean; write: boolean; maxTtl: number}} */ ({ read: v.read === undefined ? true : v.read, write: v.write === undefined ? true : v.write, maxTtl: v.maxTtl === undefined ? 300 : v.maxTtl });
  if (typeof p.read !== 'boolean' || typeof p.write !== 'boolean' || typeof p.maxTtl !== 'number' || !Number.isInteger(p.maxTtl) || p.maxTtl < 0 || p.maxTtl > 86400) throw new TypeError('Invalid DNS cache policy.');
  return Object.freeze(p);
}
/** @param {unknown} value @param {{read: boolean; write: boolean; maxTtl: number}} [base] @returns {{read: boolean; write: boolean; maxTtl: number}} */
export function resolveCachePolicy(value, base = { read: true, write: true, maxTtl: 300 }) {
  if (typeof value === 'boolean') return Object.freeze({ ...base, read: value, write: value });
  if (value === undefined) return Object.freeze({ ...base });
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !['read', 'write', 'maxTtl'].includes(k))) throw new TypeError('Invalid DNS cache policy.');
  const v = /** @type {{read?: unknown; write?: unknown; maxTtl?: unknown}} */ (value);
  const p = /** @type {{read: boolean; write: boolean; maxTtl: number}} */ ({ read: v.read === undefined ? base.read : v.read, write: v.write === undefined ? base.write : v.write, maxTtl: v.maxTtl === undefined ? base.maxTtl : v.maxTtl });
  if (typeof p.read !== 'boolean' || typeof p.write !== 'boolean' || typeof p.maxTtl !== 'number' || !Number.isInteger(p.maxTtl) || p.maxTtl < 0 || p.maxTtl > 86400) throw new TypeError('Invalid DNS cache policy.');
  return Object.freeze(p);
}
/** @param {DnsMessage} message @param {boolean} [isQuery] */
export function reusable(message, isQuery = false) {
  if (isQuery && (!message.questions.length || [41, 249, 250, 251, 252, 253, 254, 255].includes(message.questions[0].rtype))) return false;
  let optCount = 0;
  for (const rr of [...message.answers, ...message.authority, ...message.additional]) {
    if (rr.rtype === TYPES.TSIG || rr.rtype === 24) return false;
    if (rr.rtype !== TYPES.OPT) continue;
    if (++optCount > 1 || !('Opt' in rr.rdata)) return false;
    const options = rr.rdata.Opt.options;
    if (!Array.isArray(options) || options.length > 2) return false;
    const seen = new Set();
    for (const option of options) {
      if (![8, 12].includes(option.code) || seen.has(option.code)) return false;
      seen.add(option.code);
      if (!(Array.isArray(option.data) || option.data instanceof Uint8Array) || option.data.length > 65535 || !Array.from(option.data).every(b => Number.isInteger(b) && b >= 0 && b <= 255)) return false;
      if (option.code === 12) continue;
      const d = option.data;
      if (d.length < 4) return false;
      const family = d[0] * 256 + d[1], source = d[2], scope = d[3];
      if (![1, 2].includes(family) || source > (family === 1 ? 32 : 128) || scope > source || (isQuery && scope !== 0) || d.length !== 4 + Math.ceil(source / 8)) return false;
      if (source % 8 && (d[d.length - 1] & ((1 << (8 - source % 8)) - 1))) return false;
    }
  }
  return true;
}
/** @param {DnsMessage} query @param {DnsMessage} response */
function reusableResponse(query, response) {
  if (!reusable(response)) return false;
  const ecs = /** @type {(m: DnsMessage) => number[] | Uint8Array | undefined} */ (m => { const rr = m.additional.find(r => r.rtype === TYPES.OPT); return rr && 'Opt' in rr.rdata ? rr.rdata.Opt.options.find(o => o.code === 8)?.data : undefined; });
  const actual = ecs(response), expected = ecs(query);
  return !actual || (!!expected && actual.length === expected.length && Array.from(actual).every((b, i) => i === 3 || b === expected[i]));
}
/** @param {DnsMessage} message */
export function normalizeNegative(message) {
  const code = getRcode(message);
  if (code === 3 || (code === 0 && !message.answers.length)) for (const rr of message.authority) if (rr.rtype === TYPES.SOA && 'Soa' in rr.rdata) rr.ttl = rr.ttl > 0x7fffffff ? 0 : Math.min(rr.ttl, rr.rdata.Soa.minimum);
  return message;
}
/** @param {DnsMessage} message @param {number} seconds */
export function ageMessage(message, seconds) {
  for (const rr of [...message.answers, ...message.authority, ...message.additional]) if (rr.rtype !== TYPES.OPT) rr.ttl = rr.ttl > 0x7fffffff ? 0 : Math.max(0, rr.ttl - seconds);
  return message;
}
/** @param {DnsMessage} message @param {number} nowSeconds */
export function lifetime(message, nowSeconds) {
  if (!reusable(message) || (message.flags & 0x0200) || ![0, 3].includes(getRcode(message))) return 0;
  const records = [...message.answers, ...message.authority, ...message.additional].filter(r => r.rtype !== TYPES.OPT);
  if (!records.length || records.some(r => r.ttl > 0x7fffffff)) return 0;
  let ttl = Math.min(...records.map(r => r.ttl));
  if (getRcode(message) === 3 || !message.answers.length) {
    const soa = message.authority.find(r => r.rtype === TYPES.SOA && r.class === message.questions[0]?.class && 'Soa' in r.rdata);
    if (!soa || !('Soa' in soa.rdata)) return 0;
    const name = message.questions[0].name.replace(/[.]$/, '').toLowerCase(), zone = soa.name.replace(/[.]$/, '').toLowerCase();
    if (zone && name !== zone && !name.endsWith('.' + zone)) return 0;
    ttl = Math.min(ttl, soa.rdata.Soa.minimum);
  }
  const now = nowSeconds;
  for (const rr of records) {
    if (rr.rtype === TYPES.TSIG || rr.rtype === 24) return 0;
    if (rr.rtype === TYPES.RRSIG) {
      if (!('Rrsig' in rr.rdata)) return 0;
      const s = rr.rdata.Rrsig;
      if (s.inception > now || s.expiration <= now) return 0;
      ttl = Math.min(ttl, s.original_ttl, s.expiration - now);
    }
  }
  return ttl;
}
/** @param {unknown} upstream @param {string} sourceName @param {DnsMessage} query @param {import('../platform-ports.js').RequestBudget} budget */
export async function cacheKey(upstream, sourceName, query, budget) {
  const wire = encodeMessage(query); wire[0] = 0; wire[1] = 0;
  const identity = new TextEncoder().encode(JSON.stringify([sourceName, upstream, Array.from(wire)]));
  const digest = new Uint8Array(await budget.run(() => crypto.subtle.digest('SHA-256', identity)));
  return PREFIX + Array.from(digest, b => b.toString(16).padStart(2, '0')).join('');
}
/** @param {number} storedAt @param {number} lifetime @param {Uint8Array} wire */
function envelope(storedAt, lifetime, wire) {
  const out = new Uint8Array(HEADER + wire.length); out.set(MAGIC);
  const view = new DataView(out.buffer); view.setBigUint64(4, BigInt(storedAt)); view.setUint32(12, lifetime); out.set(wire, HEADER); return out;
}
/** @param {Uint8Array} bytes */
function unwrap(bytes) {
  if (bytes.length < HEADER || MAGIC.some((b, i) => bytes[i] !== b)) throw new TypeError('Invalid DNS cache entry.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { storedAt: Number(view.getBigUint64(4)), validFor: view.getUint32(12), wire: bytes.slice(HEADER) };
}
/** @param {string} key @param {DnsMessage} query @param {number} maxTtl @param {number} maximumBytes @param {import('../platform-ports.js').CachePort} cache @param {import('../platform-ports.js').ClockPort} clock @param {import('../platform-ports.js').RequestBudget} budget */
export async function readCache(key, query, maxTtl, maximumBytes, cache, clock, budget) {
  let bytes;
  try { bytes = await budget.run(() => cache.get(key, maximumBytes + HEADER, budget.signal)); }
  catch (error) {
    budget.check();
    if (error && typeof error === 'object' && 'code' in error && error.code === 'RESOURCE_LIMIT') throw error;
    throw dnsFailure('CACHE_FAILED', 'DNS cache operation failed.', error);
  }
  if (!bytes) return undefined;
  try {
    const { storedAt, validFor, wire } = unwrap(bytes), now = clock.now();
    if (!Number.isSafeInteger(storedAt) || storedAt <= 0 || storedAt > now || !Number.isInteger(validFor) || validFor <= 0 || validFor > 86400) return undefined;
    let elapsed = Math.max(0, Math.floor((now - storedAt) / 1000));
    if (elapsed >= Math.min(validFor, maxTtl)) return undefined;
    if (wire.length > maximumBytes) throw new TypeError('Oversized DNS cache entry.');
    const message = parseMessage(wire); message.id = query.id;
    if (encodeResponse(message, encodeMessage(query), 65535) === null) throw new TypeError('Mismatched DNS cache entry.');
    message.questions = structuredClone(query.questions);
    elapsed = Math.max(0, Math.floor((clock.now() - storedAt) / 1000));
    if (elapsed >= Math.min(validFor, maxTtl)) return undefined;
    budget.check(); ageMessage(message, elapsed);
    return lifetime(message, Math.floor(clock.now() / 1000)) > 0 ? message : undefined;
  } catch (error) {
    budget.check();
    if (error && typeof error === 'object' && 'code' in error && error.code === 'RESOURCE_LIMIT') throw error;
    throw dnsFailure('CACHE_FAILED', 'DNS cache entry is invalid.', error);
  }
}
/** @param {string} key @param {DnsMessage} message @param {number} maxTtl @param {number} receivedAt @param {import('../platform-ports.js').CachePort} cache @param {import('../platform-ports.js').ClockPort} clock @param {import('../platform-ports.js').RequestBudget} budget */
export async function writeCache(key, message, maxTtl, receivedAt, cache, clock, budget) {
  const validFor = Math.min(maxTtl, lifetime(message, Math.floor(clock.now() / 1000)));
  const ttl = validFor - Math.max(0, Math.floor((clock.now() - receivedAt) / 1000));
  if (ttl <= 0) return;
  const wire = encodeMessage(message); wire[0] = 0; wire[1] = 0;
  try { await budget.run(() => cache.put(key, envelope(receivedAt, validFor, wire), ttl, budget.signal)); }
  catch (error) {
    budget.check();
    if (error && typeof error === 'object' && 'code' in error && error.code === 'RESOURCE_LIMIT') throw error;
    throw dnsFailure('CACHE_FAILED', 'DNS cache operation failed.', error);
  }
}
export { reusableResponse, httpFreshness };
