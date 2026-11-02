import { decodeEcs, decodeRdata, encodeEcs, encodeRdata, TYPES } from '../dns-wasm/index.js';
import { resourceLimit } from './errors.js';
import { validateCachePolicy } from './cache.js';

/** @typedef {{transport: 'https'; url: string} | {transport: 'tcp'; address: string; port: number}} DnsUpstream */
/** @typedef {{mode: 'client'; upstreams: ReadonlySet<string>; ipv4Prefix: number; ipv6Prefix: number} | {mode: 'fixed'; upstreams: ReadonlySet<string>; ecs: import('../dns-wasm/index.js').Ecs}} EcsPolicy */
/** @typedef {{upstreams: Readonly<Record<string, DnsUpstream>>; cache: {read: boolean; write: boolean; maxTtl: number}; ecs: EcsPolicy | null}} DnsResources */
const upstreamName = (/** @type {unknown} */ value) => typeof value === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(value);
const hostname = (/** @type {string} */ value) => value.length > 0 && value.length <= 253 && value.replace(/\.$/, '').split('.').every((/** @type {string} */ label) => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
/** @param {unknown} value */
function tcpAddress(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) throw new TypeError('Invalid TCP upstream address.');
  if (/^[0-9.]+$/.test(value)) { encodeRdata(TYPES.A, { A: { addr: value } }); return; }
  if (value.includes(':')) { encodeRdata(TYPES.AAAA, { Aaaa: { addr: value } }); return; }
  if (!hostname(value)) throw new TypeError('Invalid TCP upstream hostname.');
}
/** @param {string} name @param {unknown} raw @returns {DnsUpstream} */
function definition(name, raw) {
  if (!upstreamName(name) || !raw || typeof raw !== 'object' || Array.isArray(raw)) throw new TypeError('Invalid named upstream definition.');
  const value = /** @type {{transport?: unknown; url?: unknown; address?: unknown; port?: unknown}} */ (raw);
  if (value.transport === 'https') {
    if (Object.keys(raw).some(key => !['transport', 'url'].includes(key)) || typeof value.url !== 'string' || value.url.length === 0 || value.url.length > 2048 || value.url.includes('#')) throw new TypeError('Invalid HTTPS upstream definition.');
    const url = new URL(value.url);
    if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.hash) throw new TypeError('Invalid HTTPS upstream URL.');
    return Object.freeze({ transport: 'https', url: value.url });
  }
  if (value.transport === 'tcp') {
    if (Object.keys(raw).some(key => !['transport', 'address', 'port'].includes(key)) || typeof value.address !== 'string') throw new TypeError('Invalid TCP upstream definition.');
    tcpAddress(value.address);
    const port = value.port === undefined ? 53 : value.port;
    if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid TCP upstream port.');
    return Object.freeze({ transport: 'tcp', address: value.address, port });
  }
  throw new TypeError('Only explicit HTTPS or ordinary TCP upstreams are supported.');
}
/** @param {unknown} raw @param {Record<string, DnsUpstream>} upstreams @param {number} maximum */
function configureEcs(raw, upstreams, maximum) {
  if (raw === undefined || raw === false || raw === 'false') return null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new TypeError('Invalid DNS ECS policy.');
  const value = /** @type {{mode?: unknown; upstreams?: unknown; ipv4Prefix?: unknown; ipv6Prefix?: unknown; subnet?: unknown}} */ (raw);
  if (Object.keys(raw).some(key => !['mode', 'upstreams', 'ipv4Prefix', 'ipv6Prefix', 'subnet'].includes(key)) || !Array.isArray(value.upstreams) || value.upstreams.length === 0 || value.upstreams.length > maximum) throw new TypeError('Invalid DNS ECS policy.');
  const selected = new Set();
  for (const name of value.upstreams) { if (!upstreamName(name) || selected.has(name) || !Object.hasOwn(upstreams, name)) throw new TypeError('Invalid DNS ECS upstream reference.'); selected.add(name); }
  if (value.mode === 'client') {
    if (Object.keys(raw).some(key => !['mode', 'upstreams', 'ipv4Prefix', 'ipv6Prefix'].includes(key))) throw new TypeError('Invalid client ECS policy.');
    const ipv4Prefix = value.ipv4Prefix === undefined ? 24 : value.ipv4Prefix, ipv6Prefix = value.ipv6Prefix === undefined ? 56 : value.ipv6Prefix;
    if (typeof ipv4Prefix !== 'number' || !Number.isInteger(ipv4Prefix) || ipv4Prefix < 0 || ipv4Prefix > 24 || typeof ipv6Prefix !== 'number' || !Number.isInteger(ipv6Prefix) || ipv6Prefix < 0 || ipv6Prefix > 56) throw new TypeError('Invalid client ECS prefix.');
    return Object.freeze({ mode: 'client', upstreams: selected, ipv4Prefix, ipv6Prefix });
  }
  if (value.mode !== 'fixed' || Object.keys(raw).some(key => !['mode', 'upstreams', 'subnet'].includes(key)) || typeof value.subnet !== 'string') throw new TypeError('Invalid fixed ECS policy.');
  const slash = value.subnet.lastIndexOf('/');
  if (slash < 1 || !/^\d+$/.test(value.subnet.slice(slash + 1))) throw new TypeError('Invalid ECS subnet.');
  const address = value.subnet.slice(0, slash), addressBytes = address.includes(':') ? encodeRdata(TYPES.AAAA, { Aaaa: { addr: address } }) : encodeRdata(TYPES.A, { A: { addr: address } });
  const family = address.includes(':') ? 128 : 32, prefix = Number(value.subnet.slice(slash + 1));
  if (prefix < 0 || prefix > (family === 32 ? 24 : 56)) throw new TypeError('ECS subnet is too broad.');
  const canonicalAddress = /** @type {any} */ (decodeRdata(family === 32 ? TYPES.A : TYPES.AAAA, addressBytes));
  const parsed = family === 32 ? canonicalAddress.A.addr : canonicalAddress.Aaaa.addr;
  const ecs = importEcs(parsed, prefix);
  return Object.freeze({ mode: 'fixed', upstreams: selected, ecs });
}
/** @param {string} address @param {number} prefix */
function importEcs(address, prefix) { return /** @type {import('../dns-wasm/index.js').Ecs} */ (decodeEcs(encodeEcs({ address, source_prefix: prefix }))); }
/** @param {unknown} raw @param {import('../library-protocol.js').RequestLimits} limits @returns {DnsResources} */
export function configureDnsResources(raw, limits) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(key => !['upstreams', 'cache', 'ecs'].includes(key))) throw new TypeError('Invalid DNS resources.');
  const config = /** @type {{upstreams?: unknown; cache?: unknown; ecs?: unknown}} */ (raw);
  if (config.upstreams !== undefined && (!config.upstreams || typeof config.upstreams !== 'object' || Array.isArray(config.upstreams))) throw new TypeError('Invalid DNS upstream map.');
  const entries = Object.entries(config.upstreams === undefined ? {} : config.upstreams);
  if (entries.length > limits.maxUpstreams) throw resourceLimit('DNS upstream limit exceeded.');
  const upstreams = Object.create(null);
  for (const [name, value] of entries) upstreams[name] = definition(name, value);
  const cache = validateCachePolicy(config.cache);
  const ecs = configureEcs(config.ecs, upstreams, limits.maxUpstreams);
  return Object.freeze({ upstreams: Object.freeze(upstreams), cache, ecs });
}
