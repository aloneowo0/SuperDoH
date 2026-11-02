import { encodeMessage, buildQuery, buildResponse, parseMessage, typeCode, TYPES } from '../dns-wasm/index.js';
import { configureDnsResources } from './upstreams.js';
import { inferRdataType, validateRdata, operations as recordOperations } from './records.js';
import { applyEch, queryDns } from './services.js';
import { resourceLimit } from './errors.js';

const protectedAnswerTypes = new Set([TYPES.OPT, TYPES.RRSIG, TYPES.TSIG, 24]);
/** @typedef {string | {from: 'query.name' | 'original.name'}} NameReference */
/** @typedef {{records: AnswerRecord[]; rcode: number}} AnswerInput */
/** @typedef {{query: import('../dns-wasm/index.js').DnsMessage; original: import('../dns-wasm/index.js').ParsedMessage; response: import('../dns-wasm/index.js').DnsMessage | null}} DnsView */
/** @typedef {import('../library-protocol.js').OperationContext} DnsOperationContext */
/** @typedef {import('../library-protocol.js').ValidationContext} DnsValidationContext */
/** @typedef {import('./upstreams.js').DnsResources} DnsResources */
/** @typedef {{name: NameReference; rtype: number; class: number; ttl: number; rdata: import('../dns-wasm/index.js').Rdata}} AnswerRecord */
/** @param {unknown} name @returns {NameReference} */
function validateName(name) {
  if (typeof name === 'string') return parseMessage(buildQuery(name)).questions[0].name;
  if (name && typeof name === 'object' && !Array.isArray(name)) {
    const reference = /** @type {{from?: unknown}} */ (name);
    if (Object.keys(name).length === 1 && (reference.from === 'query.name' || reference.from === 'original.name')) return { from: reference.from };
  }
  throw new TypeError('Invalid DNS answer record name.');
}
/** @param {unknown} value @returns {number} */
function validateRecordType(value) {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 65535) return value;
  if (typeof value === 'string') return typeCode(value);
  throw new TypeError('Invalid DNS record type.');
}
/** @param {unknown} input @param {DnsValidationContext} context */
function validateAnswer(input, context) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => key !== 'records' && key !== 'rcode')) throw new TypeError('Invalid dns.answer input.');
  const value = /** @type {{records?: unknown; rcode?: unknown}} */ (input);
  if (!Array.isArray(value.records)) throw new TypeError('dns.answer.records must be an array.');
  if (value.records.length > context.limits.maxRecords) throw resourceLimit('DNS answer record limit exceeded.');
  const rcode = value.rcode === undefined ? 0 : value.rcode;
  if (typeof rcode !== 'number' || !Number.isInteger(rcode) || rcode < 0 || rcode > 15) throw new TypeError('Invalid DNS answer response code.');
  const records = value.records.map(raw => {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new TypeError('Invalid DNS answer record.');
    const record = /** @type {{name?: unknown; type?: unknown; class?: unknown; ttl?: unknown; rdata?: unknown}} */ (raw);
    if (Object.keys(raw).some(key => !['name', 'type', 'class', 'ttl', 'rdata'].includes(key))) throw new TypeError('Invalid DNS answer record.');
    const name = validateName(record.name), rtype = validateRecordType(record.type), rrclass = record.class === undefined ? 1 : record.class;
    if (protectedAnswerTypes.has(rtype)) throw new TypeError('Protected DNS record types cannot be configured as answers.');
    if (typeof rrclass !== 'number' || !Number.isInteger(rrclass) || rrclass < 0 || rrclass > 65535 || typeof record.ttl !== 'number' || !Number.isInteger(record.ttl) || record.ttl < 0 || record.ttl > 0xffffffff) throw new TypeError('Invalid DNS answer record class or TTL.');
    if (!record.rdata || typeof record.rdata !== 'object' || Array.isArray(record.rdata) || Object.keys(record.rdata).length !== 1) throw new TypeError('Invalid DNS answer RDATA.');
    const rdata = /** @type {import('../dns-wasm/index.js').Rdata} */ (record.rdata);
    validateRdata(rtype, rdata);
    return { name, rtype, class: rrclass, ttl: record.ttl, rdata };
  });
  return { records, rcode };
}
/** @param {NameReference} name @param {DnsOperationContext} context */
function resolveRecordName(name, context) {
  if (typeof name === 'string') return name;
  const view = /** @type {DnsView} */ (context.view);
  return name.from === 'original.name' ? view.original.questions[0].name : view.query.questions[0].name;
}
/** @param {unknown} input @param {DnsValidationContext} context */
function validateQueryInput(input, context) {
  const request = /** @type {{upstream?: unknown}} */ (input);
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 1 || typeof request.upstream !== 'string') throw new TypeError('dns.query requires one named upstream.');
  const config = /** @type {DnsResources} */ (context.libraryConfig);
  if (!Object.hasOwn(config.upstreams, request.upstream)) throw new TypeError('Unknown DNS upstream reference.');
  return { upstream: request.upstream };
}
/** @param {{upstream: string}} input @param {DnsOperationContext} context */
async function queryUpstream(input, context) {
  const response = await queryDns({ upstream: input.upstream }, context);
  if (typeof context.prepareCandidate !== 'function') return { candidate: { response } };
  const candidate = Object.freeze({}), responseWire = encodeMessage(response);
  if (responseWire.byteLength > context.limits.maxResponseBytes) throw resourceLimit('DNS response exceeds its byte limit.');
  return { candidate, preparedCandidate: await context.prepareCandidate(candidate, { kind: 'dns-response-wire', responseWire, responseIdentity: 'current' }) };
}

/** @param {unknown} value */
function isResultReference(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const reference = /** @type {{ref?: unknown}} */ (value);
  return Object.keys(value).length === 1 && typeof reference.ref === 'string' && /^results\.[A-Za-z][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z][A-Za-z0-9_-]{0,63})*$/.test(reference.ref);
}
/** @param {unknown} value */
function containsReference(value) { return isResultReference(value) || (Array.isArray(value) ? value.some(containsReference) : !!value && typeof value === 'object' && Object.values(value).some(containsReference)); }
/** @param {unknown} value @param {string} key @param {number} rtype @param {string} [variant] @param {boolean} [byteElement] @returns {unknown} */
function replaceDeferredRdata(value, key, rtype, variant = '', byteElement = false) {
  if (isResultReference(value)) {
    if (byteElement && ['Raw', 'data', 'signature', 'key', 'salt', 'fingerprint'].includes(key)) return 0;
    if (key === 'addr') return rtype === 1 ? '192.0.2.1' : rtype === 28 ? '2001:db8::1' : 'preflight.example';
    if (['name', 'cname', 'dname', 'target', 'exchange', 'mname', 'rname', 'nsdname', 'ptrdname', 'replacement'].includes(key)) return 'preflight.example';
    if (variant === 'Hinfo' && ['cpu', 'os'].includes(key)) return 'x';
    if (variant === 'Naptr' && ['flags', 'services', 'regexp'].includes(key)) return 'x';
    if (variant === 'Caa' && key === 'tag') return 'x';
    if (variant === 'Txt' && key === 'Txt') return 'x';
    if (variant === 'Caa' && key === 'value') return [0];
    if (key === 'public_key' || key === 'digest') return 'AA==';
    if (['Raw', 'data', 'address', 'signature', 'key', 'salt', 'fingerprint'].includes(key)) return [0];
    if (key === 'class' || key === 'ttl' || /priority|preference|weight|port|minimum|maximum|serial|refresh|retry|expire|flags|protocol|algorithm|digest_type|iteration|key_tag|order|pref|length|usage|selector|matching_type|gateway_type|precedence/i.test(key)) return 1;
    return 1;
  }
  if (Array.isArray(value)) return value.map(item => replaceDeferredRdata(item, key, rtype, variant, ['Raw', 'data', 'signature', 'key', 'salt', 'fingerprint'].includes(key)));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([field, item]) => [field, replaceDeferredRdata(item, field, rtype, variant || (Object.keys(value).length === 1 ? field : ''))]));
  return value;
}
/** @param {unknown} input @param {DnsValidationContext} context */
function preflightAnswer(input, context) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => key !== 'records' && key !== 'rcode')) throw new TypeError('Invalid dns.answer input.');
  const value = /** @type {{records?: unknown; rcode?: unknown}} */ (input);
  if (!isResultReference(value.records)) {
    if (!Array.isArray(value.records)) throw new TypeError('dns.answer.records must be an array.');
    if (value.records.length > context.limits.maxRecords) throw resourceLimit('DNS answer record limit exceeded.');
  }
  if (!isResultReference(value.rcode) && value.rcode !== undefined && (typeof value.rcode !== 'number' || !Number.isInteger(value.rcode) || value.rcode < 0 || value.rcode > 15)) throw new TypeError('Invalid DNS answer response code.');
  if (isResultReference(value.records)) return;
  const records = /** @type {unknown[]} */ (value.records);
  for (const raw of records) {
    if (isResultReference(raw)) continue;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(key => !['name', 'type', 'class', 'ttl', 'rdata'].includes(key))) throw new TypeError('Invalid DNS answer record.');
    const record = /** @type {{name?: unknown; type?: unknown; class?: unknown; ttl?: unknown; rdata?: unknown}} */ (raw);
    if (!isResultReference(record.name)) validateName(record.name);
    const rtype = isResultReference(record.type) ? undefined : validateRecordType(record.type);
    if (rtype !== undefined && protectedAnswerTypes.has(rtype)) throw new TypeError('Protected DNS record types cannot be configured as answers.');
    const rrclass = isResultReference(record.class) ? record.class : record.class === undefined ? 1 : record.class;
    if (!isResultReference(record.class) && (typeof rrclass !== 'number' || !Number.isInteger(rrclass) || rrclass < 0 || rrclass > 65535)) throw new TypeError('Invalid DNS answer record class.');
    if (!isResultReference(record.ttl) && (typeof record.ttl !== 'number' || !Number.isInteger(record.ttl) || record.ttl < 0 || record.ttl > 0xffffffff)) throw new TypeError('Invalid DNS answer record TTL.');
    if (isResultReference(record.rdata)) continue;
    if (!record.rdata || typeof record.rdata !== 'object' || Array.isArray(record.rdata) || Object.keys(record.rdata).length !== 1) throw new TypeError('Invalid DNS answer RDATA.');
    if (rtype === undefined) {
      const dataType = inferRdataType(record.rdata);
      if (protectedAnswerTypes.has(dataType)) throw new TypeError('Protected DNS record types cannot be configured as answers.');
      validateRdata(dataType, containsReference(record.rdata) ? replaceDeferredRdata(record.rdata, '', dataType) : record.rdata);
      continue;
    }
    const hasDeferredField = containsReference(record.rdata);
    validateRdata(rtype, hasDeferredField ? replaceDeferredRdata(record.rdata, '', rtype) : record.rdata);
  }
}
/** @param {unknown} input @param {DnsValidationContext} context */
function preflightQueryInput(input, context) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => key !== 'upstream')) throw new TypeError('dns.query requires one named upstream.');
  const upstream = /** @type {{upstream?: unknown}} */ (input).upstream;
  if (isResultReference(upstream)) return;
  if (typeof upstream !== 'string') throw new TypeError('dns.query requires one named upstream.');
  context.resolveResource('dns', 'upstreams', upstream);
}

export const library = Object.freeze({
  id: 'dns', version: '1.0.0', apiVersion: '1', dependencies: Object.freeze({}), resources: Object.freeze(['upstreams', 'cache', 'ecs']),
  configure(/** @type {unknown} */ raw, /** @type {{limits: import('../library-protocol.js').RequestLimits}} */ context) { return configureDnsResources(raw, context.limits); },
  services: Object.freeze({
    currentQuery(/** @type {unknown} */ _input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return /** @type {DnsView} */ (context.view).query; },
    query: queryDns,
    applyEch: applyEch,
  }),
  operations: Object.freeze({
    answer: Object.freeze({ preflight: preflightAnswer, validate: validateAnswer, async execute(/** @type {AnswerInput} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) {
      const records = input.records.map(record => ({ ...record, name: resolveRecordName(record.name, context) }));
      const responseWire = buildResponse(/** @type {DnsView} */ (context.view).query, { rcode: input.rcode, answers: records });
      if (responseWire.byteLength > context.limits.maxResponseBytes) throw resourceLimit('DNS response exceeds its byte limit.');
      if (typeof context.prepareCandidate === 'function') {
        const candidate = Object.freeze({});
        return { candidate, preparedCandidate: await context.prepareCandidate(candidate, { kind: 'dns-response-wire', responseWire, responseIdentity: 'current', stripAuthentication: true }) };
      }
      return { candidate: { response: parseMessage(responseWire) } };
    } }),
    query: Object.freeze({ preflight: preflightQueryInput, validate: validateQueryInput, execute: queryUpstream }),
    addRecords: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.addRecords.preflight(input, context); }, validate(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.addRecords.validate(input, context); }, execute(/** @type {unknown} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return recordOperations.addRecords.execute(input, context); } }),
    removeRecords: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.removeRecords.preflight(input, context); }, validate(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.removeRecords.validate(input, context); }, execute(/** @type {unknown} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return recordOperations.removeRecords.execute(input, context); } }),
    replaceRecords: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.replaceRecords.preflight(input, context); }, validate(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.replaceRecords.validate(input, context); }, execute(/** @type {unknown} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return recordOperations.replaceRecords.execute(input, context); } }),
    setTtl: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.setTtl.preflight(input, context); }, validate(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.setTtl.validate(input, context); }, execute(/** @type {unknown} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return recordOperations.setTtl.execute(input, context); } }),
    setRecordName: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.setRecordName.preflight(input, context); }, validate(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.setRecordName.validate(input, context); }, execute(/** @type {unknown} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return recordOperations.setRecordName.execute(input, context); } }),
    rewriteQuery: Object.freeze({ preflight(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.rewriteQuery.preflight(input, context); }, validate(/** @type {unknown} */ input, /** @type {DnsValidationContext & {view: DnsView}} */ context) { return recordOperations.rewriteQuery.validate(input, context); }, execute(/** @type {unknown} */ input, /** @type {DnsOperationContext & {view: DnsView}} */ context) { return recordOperations.rewriteQuery.execute(input, context); } }),
  }),
});
