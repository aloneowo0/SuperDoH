import { decodeEcs, encodeEcs, getEcs, getEdns, setEcs, setEdns, TYPES } from '../dns-wasm/index.js';

/** @typedef {import('../dns-wasm/index.js').DnsMessage} DnsMessage */
/** @typedef {import('../dns-wasm/index.js').Ecs} Ecs */
/** @typedef {{address: string; source_prefix: number; scope_prefix: number; family: 32 | 128}} IncomingEcs */

/** Decode an IP address into its family without importing application code. @param {string} address */
function familyOf(address) { return address.includes(':') ? 128 : 32; }
/** @param {Ecs & {scope_prefix: number}} value @param {number[] | Uint8Array} bytes */
function canonical(value, bytes) {
  const encoded = encodeEcs(value);
  return encoded.length === bytes.length && encoded.every((byte, index) => byte === bytes[index]);
}
/** Reject malformed, duplicate, noncanonical, or scoped request ECS. This is deliberately
 * independent of whether an upstream operation will run, so session initialization can
 * enforce it for answer-only plans as well.
 * @param {DnsMessage} query @returns {IncomingEcs | null}
 */
export function validateIncomingEcs(query) {
  const opts = query.additional.filter(rr => rr.rtype === TYPES.OPT);
  if (opts.length > 1 || opts.some(rr => !('Opt' in rr.rdata))) throw new TypeError('Invalid or unsupported DNS query.');
  const options = opts[0] && 'Opt' in opts[0].rdata ? opts[0].rdata.Opt.options : [];
  const entries = options.filter(option => option.code === 8);
  if (entries.length > 1) throw new TypeError('Invalid or unsupported DNS query.');
  if (entries.length === 0) return null;
  try {
    const raw = entries[0].data;
    const decoded = decodeEcs(raw);
    const family = familyOf(decoded.address);
    if (decoded.scope_prefix !== 0 || decoded.source_prefix < 0 || decoded.source_prefix > family || !canonical(decoded, raw)) throw new Error();
    return Object.freeze({ ...decoded, family: /** @type {32 | 128} */ (family) });
  } catch { throw new TypeError('Invalid or unsupported DNS query.'); }
}

/** @param {string} address @param {number} prefix @returns {Ecs} */
function truncate(address, prefix) {
  const family = familyOf(address);
  const encoded = encodeEcs({ address, source_prefix: family });
  const bytes = Uint8Array.from(encoded.slice(4));
  let remaining = prefix;
  for (let index = 0; index < bytes.length; index++) {
    const bits = Math.max(0, Math.min(8, remaining));
    if (bits === 0) bytes[index] = 0;
    else if (bits < 8) bytes[index] &= (0xff << (8 - bits)) & 0xff;
    remaining -= bits;
  }
  const raw = new Uint8Array(4 + Math.ceil(prefix / 8));
  raw[0] = family === 32 ? 0 : 0; raw[1] = family === 32 ? 1 : 2; raw[2] = prefix; raw[3] = 0;
  raw.set(bytes.subarray(0, raw.length - 4), 4);
  return decodeEcs(raw);
}
/** @param {DnsMessage} query */
function ensureOpt(query) { if (!query.additional.some(rr => rr.rtype === TYPES.OPT)) setEdns(query, { udp_payload_size: 1232 }); }

/** Apply a configured ECS policy to a private query copy. Incoming identities are only
 * truncated further; /0 is never replaced. @param {any} policy @param {DnsMessage} query @param {IncomingEcs | null} incoming @param {string | undefined} clientIp */
export function applyOutgoingEcs(policy, query, incoming, clientIp) {
  const output = structuredClone(query);
  if (!policy) return output;
  if (incoming) {
    if (incoming.source_prefix === 0) return output;
    const limit = incoming.family === 32
      ? (policy.mode === 'client' ? policy.ipv4Prefix : 24)
      : (policy.mode === 'client' ? policy.ipv6Prefix : 56);
    const prefix = Math.min(incoming.source_prefix, limit);
    setEcs(output, { ...truncate(incoming.address, prefix), scope_prefix: 0 });
    return output;
  }
  let selected;
  if (policy.mode === 'fixed') selected = policy.ecs;
  else if (clientIp) {
    const family = familyOf(clientIp), prefix = family === 32 ? policy.ipv4Prefix : policy.ipv6Prefix;
    if (prefix > 0) selected = truncate(clientIp, prefix);
  }
  if (selected) {
    ensureOpt(output);
    setEcs(output, { ...selected, scope_prefix: 0 });
  }
  return output;
}

/** Validate upstream ECS identity against the exact ECS sent upstream. @param {DnsMessage} response @param {DnsMessage} query */
export function validateEcsResponse(response, query) {
  const opts = response.additional.filter(rr => rr.rtype === TYPES.OPT);
  if (opts.length > 1 || opts.some(rr => !('Opt' in rr.rdata))) throw new TypeError('Invalid upstream ECS response.');
  const options = opts[0] && 'Opt' in opts[0].rdata ? opts[0].rdata.Opt.options : [];
  const entries = options.filter(option => option.code === 8);
  if (entries.length > 1) throw new TypeError('Invalid upstream ECS response.');
  if (entries.length === 0) return response;
  let actual;
  try {
    actual = decodeEcs(entries[0].data);
    if (!canonical(actual, entries[0].data)) throw new Error();
  } catch { throw new TypeError('Invalid upstream ECS response.'); }
  const expected = getEcs(query);
  if (!expected) throw new TypeError('Invalid upstream ECS response.');
  const family = familyOf(actual.address);
  if (family !== familyOf(expected.address) || actual.source_prefix !== expected.source_prefix || actual.scope_prefix > family) throw new TypeError('Invalid upstream ECS response.');
  const requestBytes = encodeEcs({ ...expected, scope_prefix: 0 });
  const responseBytes = encodeEcs({ ...actual, scope_prefix: 0 });
  for (let index = 0; index < requestBytes.length; index++) if (index !== 3 && requestBytes[index] !== responseBytes[index]) throw new TypeError('Invalid upstream ECS response.');
  return response;
}

/** Remove private upstream ECS and restore only the caller's identity with the server scope.
 * @param {DnsMessage} response @param {IncomingEcs | null} incoming */
export function finalizeEcsResponse(response, incoming) {
  const output = structuredClone(response);
  const opt = output.additional.find(rr => rr.rtype === TYPES.OPT);
  if (!opt || !('Opt' in opt.rdata)) return output;
  const received = opt.rdata.Opt.options.find(option => option.code === 8);
  opt.rdata.Opt.options = opt.rdata.Opt.options.filter(option => option.code !== 8);
  if (incoming && received) {
    const server = decodeEcs(received.data);
    setEcs(output, { address: incoming.address, source_prefix: incoming.source_prefix, scope_prefix: server.scope_prefix });
  }
  return output;
}
