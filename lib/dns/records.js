import { decodeEcs, decodeRdata, encodeEcs, encodeRdata, encodeMessage, normalizeMessage, typeCode, TYPES } from '../dns-wasm/index.js';
import { resourceLimit } from './errors.js';

/** @typedef {import('../dns-wasm/index.js').DnsMessage} DnsMessage */
/** @typedef {import('../dns-wasm/index.js').DnsRecord} DnsRecord */
/** @typedef {import('../dns-wasm/index.js').Rdata} Rdata */
/** @typedef {import('../dns-wasm/index.js').ParsedMessage} ParsedMessage */
/** @typedef {{query: DnsMessage; original: ParsedMessage; response: DnsMessage | null}} DnsView */
/** @typedef {import('../library-protocol.js').ValidationContext & {view: DnsView}} RecordValidationContext */
/** @typedef {import('../library-protocol.js').OperationContext & {view: DnsView}} RecordOperationContext */
/** @typedef {{name: string | {from: 'query.name' | 'original.name'}; rtype: number; class: number; ttl: number; rdata: Rdata}} RecordInput */
/** @typedef {'answers' | 'authority' | 'additional'} SectionKey */
/** @typedef {{kind: string; value: any}} ValidatedInput */

const protectedTypes = new Set([TYPES.OPT, TYPES.RRSIG, TYPES.TSIG, 24]);
const rdataTypeNames = Object.freeze({ A: 'A', Aaaa: 'AAAA', Ns: 'NS', Md: 'MD', Mf: 'MF', Cname: 'CNAME', Mb: 'MB', Mg: 'MG', Mr: 'MR', Ptr: 'PTR', Dname: 'DNAME', Soa: 'SOA', Hinfo: 'HINFO', Minfo: 'MINFO', Mx: 'MX', Txt: 'TXT', Rp: 'RP', Srv: 'SRV', Naptr: 'NAPTR', Ds: 'DS', Sshfp: 'SSHFP', Ipseckey: 'IPSECKEY', Rrsig: 'RRSIG', Nsec: 'NSEC', Dnskey: 'DNSKEY', Nsec3: 'NSEC3', Nsec3param: 'NSEC3PARAM', Tlsa: 'TLSA', Cds: 'CDS', Cdnskey: 'CDNSKEY', Openpgpkey: 'OPENPGPKEY', Zonemd: 'ZONEMD', Caa: 'CAA', Opt: 'OPT', Svcb: 'SVCB', Https: 'HTTPS' });
/** @param {unknown} value @param {string} key */
const own = (value, key) => !!value && Object.prototype.hasOwnProperty.call(value, key);
/** @param {unknown} value @returns {Record<string, unknown>} */
function object(value) { if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Expected an object.'); return /** @type {Record<string, unknown>} */ (value); }
/** @param {unknown} value @param {string[]} allowed @returns {Record<string, unknown>} */
function fields(value, allowed) { const result = object(value); if (Object.keys(result).some(key => !allowed.includes(key))) throw new TypeError('Unexpected field.'); return result; }
/** @param {unknown} value @param {number} max @param {string} message @returns {number} */
function uint(value, max, message) { if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > max) throw new TypeError(message); return value; }
/** @param {unknown} value @returns {number} */
function recordType(value) { const type = typeof value === 'string' ? typeCode(value) : value; return uint(type, 65535, 'Invalid DNS record type.'); }
/** @param {unknown} value @returns {string} */
function domain(value) {
  if (typeof value !== 'string' || value.length > 254) throw new TypeError('Invalid DNS name.');
  if (value === '.') return value;
  const normalized = value.replace(/\.$/, '').toLowerCase();
  if (!normalized || normalized.length > 253 || normalized.split('.').some(label => !/^[a-z0-9_-]{1,63}$/.test(label))) throw new TypeError('Invalid DNS name.');
  return normalized;
}
/** @param {unknown} value @returns {string | {from: 'query.name' | 'original.name'}} */
function nameValue(value) {
  if (typeof value === 'string') return domain(value);
  const ref = fields(value, ['from']);
  if (Object.keys(ref).length !== 1 || (ref.from !== 'query.name' && ref.from !== 'original.name')) throw new TypeError('Invalid DNS name reference.');
  return { from: /** @type {'query.name' | 'original.name'} */ (ref.from) };
}
/** @param {RecordInput['name']} value @param {DnsView} view @returns {string} */
function resolveName(value, view) { return typeof value === 'string' ? value : domain((value.from === 'original.name' ? view.original : view.query).questions[0].name); }
/** @param {unknown} value @param {unknown} canonical */
function knownFields(value, canonical) {
  if (Array.isArray(value)) {
    if (!Array.isArray(canonical)) throw new TypeError('Invalid DNS record RDATA.');
    value.forEach((item, index) => knownFields(item, canonical[index]));
  } else if (value && typeof value === 'object') {
    const schema = object(canonical);
    for (const [key, child] of Object.entries(value)) { if (!own(schema, key)) throw new TypeError('Invalid DNS record RDATA.'); knownFields(child, schema[key]); }
  }
}
/** @param {unknown} raw @returns {number} */
export function inferRdataType(raw) {
  const rdata = object(raw), keys = Object.keys(rdata);
  if (keys.length !== 1) throw new TypeError('Invalid DNS record RDATA.');
  if (keys[0] === 'Raw') return 65280;
  const variant = /** @type {keyof typeof rdataTypeNames} */ (keys[0]);
  const type = rdataTypeNames[variant];
  if (!type) throw new TypeError('Invalid DNS record RDATA variant.');
  return typeCode(type);
}
/** @param {number} rtype @param {unknown} raw */
export function validateRdata(rtype, raw) {
  const rdata = object(raw);
  if (Object.keys(rdata).length !== 1) throw new TypeError('Invalid DNS record RDATA.');
  const bytes = encodeRdata(rtype, /** @type {Rdata} */ (rdata));
  if (!own(rdata, 'Raw')) knownFields(rdata, decodeRdata(rtype, bytes));
}
/** @param {unknown} raw @returns {RecordInput} */
function validateRecord(raw) {
  const rr = fields(raw, ['name', 'type', 'class', 'ttl', 'rdata']), rtype = recordType(rr.type);
  if (protectedTypes.has(rtype)) throw new TypeError('Protected DNS record types cannot be configured.');
  const rrclass = uint(rr.class === undefined ? 1 : rr.class, 65535, 'Invalid DNS record class.'), ttl = uint(rr.ttl, 0xffffffff, 'Invalid DNS record TTL.'), rdata = object(rr.rdata);
  if (Object.keys(rdata).length !== 1) throw new TypeError('Invalid DNS record RDATA.');
  validateRdata(rtype, rdata);
  return { name: nameValue(rr.name), rtype, class: rrclass, ttl, rdata: /** @type {Rdata} */ (structuredClone(rdata)) };
}
/** @param {unknown} records @param {RecordValidationContext['limits']} limits @returns {RecordInput[]} */
function validateRecords(records, limits) {
  if (!Array.isArray(records)) throw new TypeError('records must be an array.');
  if (records.length > limits.maxRecords) throw resourceLimit('DNS record limit exceeded.');
  return records.map(validateRecord);
}
/** @param {unknown} value @returns {'answers' | 'authority' | 'additional'} */
function validateSection(value) {
  const section = value === undefined ? 'answer' : value;
  if (section !== 'answer' && section !== 'authority' && section !== 'additional') throw new TypeError('Invalid DNS record section.');
  return section === 'answer' ? 'answers' : section;
}
/** @param {unknown} source @param {RecordValidationContext} context @returns {import('../library-protocol.js').PredicatePlan} */
function compileSelector(source, context) {
  if (typeof source !== 'string' || source.length === 0) throw new TypeError('Record selector must be a CEL source string.');
  return context.predicate.compile(source);
}
/** @param {DnsView} view @returns {DnsMessage} */
function currentResponse(view) { if (!view.response) throw new TypeError('This operation requires an existing DNS response.'); return view.response; }
/** @param {DnsMessage} response @param {RecordOperationContext['limits']} limits */
function count(response, limits) { if (response.answers.length + response.authority.length + response.additional.length > limits.maxRecords) throw resourceLimit('DNS response record limit exceeded.'); }
/** @param {DnsMessage} response @param {Array<'answers' | 'authority' | 'additional'>} [copied] */
function editedResponse(response, copied = ['answers', 'authority', 'additional']) {
  const output = { ...response };
  for (const section of copied) output[section] = response[section].slice();
  return output;
}
/** @param {RecordOperationContext} context @param {number} [amount] */
function spendWork(context, amount = 1) { context.budget.spendWork(amount); }
/** @param {RecordInput[]} records @param {DnsView} view @param {RecordOperationContext} context @returns {DnsRecord[]} */
function materialize(records, view, context) {
  return records.map(record => { spendWork(context); return { name: resolveName(record.name, view), rtype: record.rtype, class: record.class, ttl: record.ttl, rdata: structuredClone(record.rdata) }; });
}
/** @param {DnsRecord} record @param {'answers' | 'authority' | 'additional'} section @returns {Record<string, string | number | boolean>} */
function recordProjection(record, section) {
  /** @type {Record<string, string | number | boolean>} */
  const item = { name: record.name, type: record.rtype, ttl: record.ttl, section: section === 'answers' ? 'answer' : section };
  const data = record.rdata;
  const address = 'A' in data ? data.A.addr : 'Aaaa' in data ? data.Aaaa.addr : undefined;
  if (address) item.ip = address;
  const target = 'Cname' in data ? data.Cname.cname : 'Dname' in data ? data.Dname.dname : 'Ns' in data ? data.Ns.nsdname : 'Ptr' in data ? data.Ptr.ptrdname : 'Mx' in data ? data.Mx.exchange : 'Srv' in data ? data.Srv.target : 'Svcb' in data ? data.Svcb.target : 'Https' in data ? data.Https.target : undefined;
  if (target !== undefined) item.target = target;
  return item;
}
/** @param {DnsRecord} record @param {{addresses: Record<string, boolean>; matched: boolean} | undefined} addressFilter */
function addressSelected(record, addressFilter) {
  if (!addressFilter) return true;
  const address = 'A' in record.rdata ? record.rdata.A.addr : 'Aaaa' in record.rdata ? record.rdata.Aaaa.addr : undefined;
  if (address === undefined) return false;
  if (!own(addressFilter.addresses, address)) throw new TypeError('DNS address match map is missing a response address.');
  return addressFilter.addresses[address] === addressFilter.matched;
}
/** @param {RecordOperationContext} context @param {import('../library-protocol.js').PredicatePlan} plan @param {DnsRecord} record @param {'answers' | 'authority' | 'additional'} section @param {{addresses: Record<string, boolean>; matched: boolean} | undefined} [addressFilter] */
function selected(context, plan, record, section, addressFilter) {
  return context.predicate.evaluate(plan, { input: { item: recordProjection(record, section) } }) && addressSelected(record, addressFilter);
}
/** @param {unknown} value @param {RecordValidationContext['limits']} limits @returns {Record<string, boolean>} */
function validateAddressMap(value, limits) {
  const addresses = object(value), keys = Object.keys(addresses), maxEntries = Math.min(limits.maxRecords, limits.maxAttributionAddresses ?? limits.maxRecords);
  if (keys.length > maxEntries) throw resourceLimit('DNS address match limit exceeded.');
  /** @type {Record<string, boolean>} */
  const normalized = Object.create(null);
  for (const key of keys) {
    if (typeof addresses[key] !== 'boolean') throw new TypeError('DNS address match values must be booleans.');
    let canonical;
    try {
      const family = key.includes(':') ? 128 : 32;
      const decoded = decodeEcs(encodeEcs({ address: key, source_prefix: family }));
      if (decoded.address !== key || decoded.source_prefix !== family || decoded.scope_prefix !== 0) throw new Error('non-canonical');
      canonical = decoded.address;
    } catch { throw new TypeError('DNS address match keys must be canonical IP addresses.'); }
    if (own(normalized, canonical)) throw new TypeError('DNS address match keys must be unique.');
    normalized[canonical] = addresses[key];
  }
  return normalized;
}
/** @param {unknown} addresses @param {unknown} matched @param {RecordValidationContext['limits']} limits @returns {{addresses: Record<string, boolean>; matched: boolean} | undefined} */
function validateAddressFilter(addresses, matched, limits) {
  if (addresses === undefined && matched === undefined) return undefined;
  if (addresses === undefined || typeof matched !== 'boolean') throw new TypeError('addressMatches and boolean addressMatched must be provided together.');
  if (resultReference(addresses)) return { addresses: Object.create(null), matched };
  return { addresses: validateAddressMap(addresses, limits), matched };
}
/** @param {unknown} addresses @param {unknown} matched @param {RecordValidationContext['limits']} limits */
function preflightAddressFilter(addresses, matched, limits) {
  if (addresses === undefined && matched === undefined) return;
  if (addresses === undefined || typeof matched !== 'boolean') throw new TypeError('addressMatches and boolean addressMatched must be provided together.');
  if (!resultReference(addresses)) validateAddressMap(addresses, limits);
}
/** @param {DnsMessage} response @param {RecordOperationContext} context @param {Array<{name: string; rtype: number; class: number}>} changed @param {boolean} [allSignatures] */
async function responseCandidate(response, context, changed = [], allSignatures = false) {
  const clean = allSignatures ? {
    ...response, flags: response.flags & ~0x0020,
    answers: response.answers.filter(record => record.rtype !== TYPES.RRSIG),
    authority: response.authority.filter(record => record.rtype !== TYPES.RRSIG),
    additional: response.additional.filter(record => record.rtype !== TYPES.RRSIG),
  } : response;
  if (typeof context.prepareCandidate !== 'function') {
    return { candidate: { response: normalizeMessage(clean, { strip_message_authentication: true, ...(!allSignatures ? { invalidate_rrsets: changed } : {}) }) } };
  }
  const candidate = Object.freeze({});
  const wireOptions = { strip_message_authentication: true, ...(!allSignatures && changed.length ? { invalidate_rrsets: changed } : {}) };
  const responseWire = encodeMessage(clean, wireOptions);
  if (responseWire.byteLength > context.limits.maxResponseBytes) throw resourceLimit('DNS response exceeds its byte limit.');
  const view = context.view, current = view.query.questions[0], original = view.original.questions[0], source = response.questions[0];
  const responseIdentity = current && original && source && (current.name !== original.name || current.rtype !== original.rtype || current.class !== original.class) &&
    source.name === original.name && source.rtype === original.rtype && source.class === original.class ? 'original' : 'current';
  const evidence = { kind: 'dns-response-wire', responseWire, responseIdentity,
    ...(allSignatures ? { stripAuthentication: true } : {}), ...(!allSignatures && changed.length ? { invalidateRrsets: changed } : {}) };
  return { candidate, preparedCandidate: await context.prepareCandidate(candidate, evidence) };
}
/** @param {string} kind @param {unknown} value @returns {ValidatedInput} */
function validated(kind, value) { return Object.freeze({ kind, value }); }
/** @param {unknown} input @param {string} kind @returns {any} */
function checkKind(input, kind) {
  if (!input || typeof input !== 'object' || !('kind' in input) || input.kind !== kind || !('value' in input)) throw new TypeError('Invalid validated DNS operation input.');
  return input.value;
}
/** @param {unknown} input @param {RecordValidationContext} context */
function validateAddRecords(input, context) {
  const value = fields(input, ['records', 'section']);
  return validated('addRecords', { records: validateRecords(value.records, context.limits), section: validateSection(value.section) });
}
/** @param {unknown} input @param {RecordOperationContext} context */
async function executeAddRecords(input, context) {
  const data = /** @type {{records: RecordInput[]; section: SectionKey}} */ (checkKind(input, 'addRecords')), response = currentResponse(context.view);
  if (data.records.length === 0) return { candidate: { response } };
  const added = materialize(data.records, context.view, context), section = data.section, next = editedResponse(response, [section]);
  next[section].push(...added); count(next, context.limits);
  return responseCandidate(next, context, added.map(({ name, rtype, class: rrclass }) => ({ name, rtype, class: rrclass })));
}
/** @param {unknown} input @param {RecordValidationContext} context */
function validateRemoveRecords(input, context) {
  const value = fields(input, ['where', 'addressMatches', 'addressMatched']);
  if (!own(value, 'where')) throw new TypeError('removeRecords requires a selector.');
  return validated('removeRecords', { plan: compileSelector(value.where, context), addressFilter: validateAddressFilter(value.addressMatches, value.addressMatched, context.limits) });
}
/** @param {unknown} input @param {RecordOperationContext} context */
async function executeRemoveRecords(input, context) {
  const { plan, addressFilter } = checkKind(input, 'removeRecords'), response = currentResponse(context.view);
  /** @type {Array<{section: 'answers' | 'authority' | 'additional'; index: number; record: DnsRecord}>} */
  const removed = [];
  for (const section of /** @type {const} */ (['answers', 'authority', 'additional'])) for (let index = 0; index < response[section].length; index++) {
    spendWork(context); const record = response[section][index];
    if (!selected(context, plan, record, section, addressFilter)) continue;
    if (protectedTypes.has(record.rtype)) throw new TypeError('Protected DNS records cannot be edited.');
    removed.push({ section, index, record });
  }
  if (!removed.length) return { candidate: { response } };
  const sections = [...new Set(removed.map(item => item.section))], next = editedResponse(response, sections);
  for (const section of sections) { const indexes = new Set(removed.filter(item => item.section === section).map(item => item.index)); next[section] = next[section].filter((_, index) => !indexes.has(index)); }
  return responseCandidate(next, context, removed.map(({ record }) => ({ name: record.name, rtype: record.rtype, class: record.class })));
}
/** @param {unknown} input @param {RecordValidationContext} context */
function validateReplaceRecords(input, context) {
  const value = fields(input, ['records', 'section', 'where', 'addressMatches', 'addressMatched']);
  if (!own(value, 'where')) throw new TypeError('replaceRecords requires a selector.');
  return validated('replaceRecords', { plan: compileSelector(value.where, context), records: validateRecords(value.records, context.limits), section: validateSection(value.section), addressFilter: validateAddressFilter(value.addressMatches, value.addressMatched, context.limits) });
}
/** @param {unknown} input @param {RecordOperationContext} context */
async function executeReplaceRecords(input, context) {
  const data = /** @type {{plan: import('../library-protocol.js').PredicatePlan; records: RecordInput[]; section: SectionKey; addressFilter: {addresses: Record<string, boolean>; matched: boolean} | undefined}} */ (checkKind(input, 'replaceRecords')), response = currentResponse(context.view);
  /** @type {Array<{section: 'answers' | 'authority' | 'additional'; index: number; record: DnsRecord}>} */
  const removed = [];
  for (const section of /** @type {const} */ (['answers', 'authority', 'additional'])) for (let index = 0; index < response[section].length; index++) {
    spendWork(context); const record = response[section][index];
    if (!selected(context, data.plan, record, section, data.addressFilter)) continue;
    if (protectedTypes.has(record.rtype)) throw new TypeError('Protected DNS records cannot be edited.');
    removed.push({ section, index, record });
  }
  if (!removed.length) return { candidate: { response } };
  const added = materialize(data.records, context.view, context), destination = data.section;
  const sections = [...new Set([...removed.map(item => item.section), ...(added.length ? [destination] : [])])], next = editedResponse(response, sections);
  for (const section of sections) { const indexes = new Set(removed.filter(item => item.section === section).map(item => item.index)); next[section] = next[section].filter((_, index) => !indexes.has(index)); }
  next[destination].push(...added); count(next, context.limits);
  const changed = removed.map(({ record }) => ({ name: record.name, rtype: record.rtype, class: record.class }));
  changed.push(...added.map(({ name, rtype, class: rrclass }) => ({ name, rtype, class: rrclass })));
  return responseCandidate(next, context, changed);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function validateSetTtl(input, context) {
  const value = fields(input, ['ttl', 'where', 'addressMatches', 'addressMatched']);
  return validated('setTtl', { ttl: uint(value.ttl, 0xffffffff, 'Invalid DNS record TTL.'), plan: value.where === undefined ? undefined : compileSelector(value.where, context), addressFilter: validateAddressFilter(value.addressMatches, value.addressMatched, context.limits) });
}
/** @param {unknown} input @param {RecordOperationContext} context */
async function executeSetTtl(input, context) {
  const data = checkKind(input, 'setTtl'), source = currentResponse(context.view);
  /** @type {Partial<Record<'answers' | 'authority' | 'additional', DnsRecord[]>>} */
  const replacements = {};
  /** @type {Array<{name: string; rtype: number; class: number}>} */
  const changed = [];
  for (const section of /** @type {const} */ (['answers', 'authority', 'additional'])) for (let index = 0; index < source[section].length; index++) {
    spendWork(context); const rr = source[section][index];
    if (data.plan !== undefined && !selected(context, data.plan, rr, section, data.addressFilter)) continue;
    if (data.plan === undefined && !addressSelected(rr, data.addressFilter)) continue;
    if (protectedTypes.has(rr.rtype) || rr.ttl === data.ttl) continue;
    const records = replacements[section] ?? (replacements[section] = source[section].slice());
    records[index] = { ...rr, ttl: data.ttl }; changed.push({ name: rr.name, rtype: rr.rtype, class: rr.class });
  }
  if (!changed.length) return { candidate: { response: source } };
  return responseCandidate({ ...source, ...replacements }, context, changed);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function validateSetRecordName(input, context) {
  const value = fields(input, ['name', 'where', 'addressMatches', 'addressMatched']);
  if (!own(value, 'where')) throw new TypeError('setRecordName requires a selector.');
  return validated('setRecordName', { name: nameValue(value.name), plan: compileSelector(value.where, context), addressFilter: validateAddressFilter(value.addressMatches, value.addressMatched, context.limits) });
}
/** @param {unknown} input @param {RecordOperationContext} context */
async function executeSetRecordName(input, context) {
  const data = checkKind(input, 'setRecordName'), source = currentResponse(context.view), name = resolveName(data.name, context.view);
  /** @type {Partial<Record<'answers' | 'authority' | 'additional', DnsRecord[]>>} */
  const replacements = {};
  /** @type {Array<{name: string; rtype: number; class: number}>} */
  const changed = [];
  for (const section of /** @type {const} */ (['answers', 'authority', 'additional'])) for (let index = 0; index < source[section].length; index++) {
    spendWork(context); const rr = source[section][index];
    if (!selected(context, data.plan, rr, section, data.addressFilter)) continue;
    if (protectedTypes.has(rr.rtype)) throw new TypeError('Protected DNS records cannot be edited.');
    if (rr.name === name) continue;
    const records = replacements[section] ?? (replacements[section] = source[section].slice());
    records[index] = { ...rr, name }; changed.push({ name: rr.name, rtype: rr.rtype, class: rr.class }, { name, rtype: rr.rtype, class: rr.class });
  }
  if (!changed.length) return { candidate: { response: source } };
  return responseCandidate({ ...source, ...replacements }, context, changed);
}
/** @param {unknown} input @param {RecordValidationContext} _context */
function validateRewriteQuery(input, _context) {
  const value = fields(input, ['name', 'queryType']);
  if (!own(value, 'name') && !own(value, 'queryType')) throw new TypeError('rewriteQuery requires a name or queryType.');
  return validated('rewriteQuery', { ...(own(value, 'name') ? { name: nameValue(value.name) } : {}), ...(own(value, 'queryType') ? { queryType: recordType(value.queryType) } : {}) });
}
/** @param {unknown} input @param {RecordOperationContext} context */
async function executeRewriteQuery(input, context) {
  const data = checkKind(input, 'rewriteQuery'), view = context.view, question = view.query.questions[0];
  const name = data.name !== undefined ? resolveName(data.name, view) : question.name, rtype = data.queryType ?? question.rtype;
  if (name === question.name && rtype === question.rtype) return { candidate: {} };
  const query = { ...view.query, flags: view.query.flags & ~0x0020, questions: view.query.questions.map((item, index) => index === 0 ? { ...item, name, rtype } : { ...item }) };
  const wire = encodeMessage(query, { strip_message_authentication: true });
  if (wire.byteLength > context.limits.maxQueryBytes) throw resourceLimit('DNS query exceeds its byte limit.');
  if (typeof context.prepareCandidate === 'function') {
    const candidate = Object.freeze({});
    const preparedCandidate = await context.prepareCandidate(candidate, { kind: 'dns-query-wire', queryWire: wire, stripAuthentication: true });
    return { candidate, preparedCandidate };
  }
  const checked = normalizeMessage(query, { strip_message_authentication: true });
  /** @type {{query: DnsMessage; response?: DnsMessage}} */
  const candidate = { query: checked };
  if (view.response) {
    const response = view.response;
    candidate.response = normalizeMessage({ ...response, flags: response.flags & ~0x0020,
      answers: response.answers.filter(record => record.rtype !== TYPES.RRSIG),
      authority: response.authority.filter(record => record.rtype !== TYPES.RRSIG),
      additional: response.additional.filter(record => record.rtype !== TYPES.RRSIG),
    }, { strip_message_authentication: true });
  }
  return { candidate };
}

/** @param {unknown} value */
function resultReference(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const reference = /** @type {{ref?: unknown}} */ (value);
  return Object.keys(value).length === 1 && typeof reference.ref === 'string' && /^results\.[A-Za-z][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z][A-Za-z0-9_-]{0,63})*$/.test(reference.ref);
}
/** @param {unknown} value */
function containsReference(value) { return resultReference(value) || (Array.isArray(value) ? value.some(containsReference) : !!value && typeof value === 'object' && Object.values(value).some(containsReference)); }
/** @param {unknown} value @param {string} key @param {number | undefined} rtype @returns {unknown} */
function replaceDynamic(value, key, rtype, variant = '') {
  if (resultReference(value)) {
    if (key === 'name') return 'preflight.example';
    if (key === 'type') return 1;
    if (key === 'addr') return rtype === TYPES.AAAA ? '2001:db8::1' : '192.0.2.1';
    if (/cname|nsdname|exchange|target|ptrdname|mname|rname|dname|replacement|emailbx|rmailbx/i.test(key)) return 'preflight.example';
    if (variant === 'Txt' && key === 'Txt') return 'x';
    if (variant === 'Hinfo' && ['cpu', 'os'].includes(key)) return 'x';
    if (variant === 'Naptr' && ['flags', 'services', 'regexp'].includes(key)) return 'x';
    if (variant === 'Caa' && key === 'tag') return 'x';
    if (key === 'public_key') return 'AA==';
    if (key === 'digest') return 'AA==';
    if (key === 'value' && variant === 'Caa') return [0];
    if (['fingerprint', 'key', 'data'].includes(key) || key === 'Raw') return [0];
    if (key === 'class' || key === 'ttl' || /priority|preference|weight|port|minimum|maximum|serial|refresh|retry|expire|flags|protocol|algorithm|digest_type|iteration|salt|key_tag|order|pref|length|usage|selector|matching_type|gateway_type|precedence/i.test(key)) return 1;
    return 1;
  }
  if (Array.isArray(value)) return value.map(item => replaceDynamic(item, key, rtype, variant));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([child, item]) => [child, replaceDynamic(item, child, rtype, variant || (Object.keys(value).length === 1 ? child : ''))]));
  return value;
}
/** @param {number} rtype @returns {Rdata} */
function placeholderRdata(rtype) {
  if (rtype === TYPES.A) return { A: { addr: '192.0.2.1' } };
  if (rtype === TYPES.AAAA) return { Aaaa: { addr: '2001:db8::1' } };
  if (rtype === TYPES.CNAME) return { Cname: { cname: 'preflight.example' } };
  if (rtype === TYPES.NS) return { Ns: { nsdname: 'preflight.example' } };
  if (rtype === TYPES.PTR) return { Ptr: { ptrdname: 'preflight.example' } };
  if (rtype === TYPES.HTTPS) return { Https: { priority: 1, target: '.', params: [] } };
  if (rtype === TYPES.SVCB) return { Svcb: { priority: 1, target: '.', params: [] } };
  return { Raw: [] };
}
/** @param {unknown} records @param {RecordValidationContext} context */
function preflightRecordList(records, context) {
  if (resultReference(records)) return [];
  if (!Array.isArray(records)) throw new TypeError('records must be an array.');
  if (records.length > context.limits.maxRecords) throw resourceLimit('DNS record limit exceeded.');
  return records.map(raw => {
    if (resultReference(raw)) return { name: 'preflight.example', type: 1, ttl: 1, rdata: { A: { addr: '192.0.2.1' } } };
    const value = { ...fields(raw, ['name', 'type', 'class', 'ttl', 'rdata']) };
    const dynamicType = resultReference(value.type);
    if (resultReference(value.name)) value.name = 'preflight.example';
    if (dynamicType) value.type = 1;
    for (const key of ['class', 'ttl']) if (resultReference(value[key])) value[key] = 1;
    if (resultReference(value.rdata)) value.rdata = placeholderRdata(dynamicType ? TYPES.A : recordType(value.type));
    else if (dynamicType) {
      const dataType = inferRdataType(value.rdata);
      if (protectedTypes.has(dataType)) throw new TypeError('Protected DNS record types cannot be configured.');
      validateRdata(dataType, containsReference(value.rdata) ? replaceDynamic(value.rdata, '', dataType) : value.rdata);
      value.rdata = placeholderRdata(TYPES.A);
    } else value.rdata = replaceDynamic(value.rdata, '', recordType(value.type));
    return validateRecord(value);
  });
}
/** @param {unknown} value @param {RecordValidationContext} context */
function preflightSelector(value, context) { compileSelector(resultReference(value) ? 'true' : value, context); }
/** @param {unknown} value */
function preflightSection(value) { validateSection(resultReference(value) ? 'answer' : value); }
/** @param {unknown} input @param {RecordValidationContext} context */
function preflightAddRecords(input, context) {
  const value = fields(input, ['records', 'section']);
  preflightRecordList(value.records, context); preflightSection(value.section);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function preflightRemoveRecords(input, context) {
  const value = fields(input, ['where', 'addressMatches', 'addressMatched']); if (!own(value, 'where')) throw new TypeError('removeRecords requires a selector.');
  preflightSelector(value.where, context); preflightAddressFilter(value.addressMatches, value.addressMatched, context.limits);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function preflightReplaceRecords(input, context) {
  const value = fields(input, ['records', 'section', 'where', 'addressMatches', 'addressMatched']);
  preflightRecordList(value.records, context); preflightSection(value.section); preflightAddressFilter(value.addressMatches, value.addressMatched, context.limits);
  if (!own(value, 'where')) throw new TypeError('replaceRecords requires a selector.');
  preflightSelector(value.where, context);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function preflightSetTtl(input, context) {
  const value = fields(input, ['ttl', 'where', 'addressMatches', 'addressMatched']);
  validateSetTtl({ ttl: resultReference(value.ttl) ? 1 : value.ttl, where: resultReference(value.where) ? 'true' : value.where }, context);
  preflightAddressFilter(value.addressMatches, value.addressMatched, context.limits);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function preflightSetRecordName(input, context) {
  const value = fields(input, ['name', 'where', 'addressMatches', 'addressMatched']);
  validateSetRecordName({ ...value, name: resultReference(value.name) ? 'preflight.example' : value.name, where: resultReference(value.where) ? 'true' : value.where, addressMatches: undefined, addressMatched: undefined }, context);
  preflightAddressFilter(value.addressMatches, value.addressMatched, context.limits);
}
/** @param {unknown} input @param {RecordValidationContext} context */
function preflightRewriteQuery(input, context) {
  const value = fields(input, ['name', 'queryType']);
  validateRewriteQuery({ ...value, ...(resultReference(value.name) ? { name: 'preflight.example' } : {}), ...(resultReference(value.queryType) ? { queryType: 1 } : {}) }, context);
}

export const operations = Object.freeze({
  addRecords: Object.freeze({ preflight: preflightAddRecords, validate: validateAddRecords, execute: executeAddRecords }),
  removeRecords: Object.freeze({ preflight: preflightRemoveRecords, validate: validateRemoveRecords, execute: executeRemoveRecords }),
  replaceRecords: Object.freeze({ preflight: preflightReplaceRecords, validate: validateReplaceRecords, execute: executeReplaceRecords }),
  setTtl: Object.freeze({ preflight: preflightSetTtl, validate: validateSetTtl, execute: executeSetTtl }),
  setRecordName: Object.freeze({ preflight: preflightSetRecordName, validate: validateSetRecordName, execute: executeSetRecordName }),
  rewriteQuery: Object.freeze({ preflight: preflightRewriteQuery, validate: validateRewriteQuery, execute: executeRewriteQuery }),
});
