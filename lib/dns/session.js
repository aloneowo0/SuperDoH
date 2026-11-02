import { FLAGS, encodeMessage, encodeResponse, getEdns, getRcode, matchResponse, normalizeMessage, parseMessage, typeCode, TYPES } from '../dns-wasm/index.js';
import { validateIncomingEcs, validateEcsResponse } from './ecs.js';
import { domain } from '../../src/rules/values.js';

/** @param {string} code @param {string} message */
function codedError(code, message) { return Object.assign(new Error(message), { code }); }

/** @typedef {{kind: 'dns-query-wire'; queryWire: Uint8Array; stripAuthentication?: boolean; invalidateRrsets?: Array<{name: string; rtype: number; class: number}>} | {kind: 'dns-response-wire'; responseWire: Uint8Array; responseIdentity?: 'current'|'original'; stripAuthentication?: boolean; invalidateRrsets?: Array<{name: string; rtype: number; class: number}>}} DnsCandidatePreparationEvidence */
/** @typedef {Readonly<{name: string; rtype: number; class: number}>} DnsRrsetIdentity */
/** @type {WeakMap<object, {state: unknown; transaction: unknown; candidate: unknown; nextState: unknown}>} */
const preparedCandidateEvidence = new WeakMap();

/** @typedef {{originalWire: Uint8Array; original: import('../dns-wasm/index.js').ParsedMessage; query: import('../dns-wasm/index.js').DnsMessage; queryWire: Uint8Array; response: import('../dns-wasm/index.js').DnsMessage | null; responseWire: Uint8Array | undefined}} DnsSessionState */
/** @param {unknown} value @returns {DnsSessionState} */
function state(value) { return /** @type {DnsSessionState} */ (value); }
/** @template T @param {T} value @param {WeakSet<object>} [seen] @returns {T} */
function freezeModel(value, seen = new WeakSet()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return value;
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer || value instanceof Map || value instanceof Set) throw new TypeError('DNS session state must use normalized plain protocol data.');
  seen.add(value);
  for (const child of Object.values(value)) freezeModel(child, seen);
  return /** @type {T} */ (Object.freeze(value));
}
/** @param {Uint8Array} wire */
function parseDnsQuery(wire) {
  /** @type {import('../dns-wasm/index.js').ParsedMessage} */
  let query;
  try { query = parseMessage(wire); }
  catch { throw codedError('INVALID_QUERY', 'Invalid or unsupported DNS query.'); }
  const edns = getEdns(query);
  if (query.is_response || query.opcode !== 0 || query.truncated || query.rcode !== 0 || query.questions.length !== 1 || query.answers.length || query.authority.length || query.additional.some(record => record.rtype !== TYPES.OPT) || (edns && (edns.version !== 0 || edns.extended_rcode !== 0))) throw codedError('INVALID_QUERY', 'Invalid or unsupported DNS query.');
  try { domain(query.questions[0]?.name); }
  catch { throw codedError('INVALID_QUERY', 'Invalid or unsupported DNS query.'); }
  try { validateIncomingEcs(query); }
  catch { throw codedError('INVALID_QUERY', 'Invalid or unsupported DNS query.'); }
  return query;
}
/** @param {import('../dns-wasm/index.js').DnsMessage} response @param {import('../dns-wasm/index.js').ParsedMessage} original @param {Uint8Array} originalWire @param {number} maximum @param {boolean} questionChanged */
function encodeClientResponse(response, original, originalWire, maximum, questionChanged) {
  const clientResponse = questionChanged ? {
    ...response,
    flags: response.flags & ~FLAGS.AD,
    answers: response.answers.filter(record => record.rtype !== TYPES.RRSIG),
    authority: response.authority.filter(record => record.rtype !== TYPES.RRSIG),
    additional: response.additional.filter(record => record.rtype !== TYPES.RRSIG),
  } : response;
  const output = { ...clientResponse, id: original.id, questions: original.questions.map(question => ({ ...question })), flags: (clientResponse.flags & ~(FLAGS.RD | FLAGS.CD)) | (original.flags & (FLAGS.RD | FLAGS.CD)) };
  const wire = encodeResponse(output, originalWire, maximum);
  if (!wire) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
  return wire;
}
/** Verify producer-supplied RRset invalidation evidence against the one parsed wire snapshot. @param {import('../dns-wasm/index.js').DnsMessage} message @param {Array<{name: string; rtype: number; class: number}>} rrsets */
function verifyInvalidatedRrsets(message, rrsets) {
  const signatures = [...message.answers, ...message.authority, ...message.additional].filter(record => record.rtype === TYPES.RRSIG);
  for (const rrset of rrsets) {
    if (signatures.some(signature => {
      const data = /** @type {{type_covered?: unknown} | undefined} */ ((/** @type {{Rrsig?: {type_covered?: unknown}}} */ (/** @type {unknown} */ (signature.rdata))).Rrsig);
      const covered = typeof data?.type_covered === 'number' ? data.type_covered : typeof data?.type_covered === 'string' ? typeCode(data.type_covered) : -1;
      return signature.name === rrset.name && signature.class === rrset.class && covered === rrset.rtype;
    })) throw codedError('INVALID_RESPONSE', 'DNS candidate wire did not apply RRset authentication invalidation.');
  }
}
/** @param {unknown} value @param {unknown} change @param {unknown} transaction @param {{limits: import('../library-protocol.js').RequestLimits; signal: AbortSignal; platform: import('../platform-ports.js').PlatformPorts}} options @param {unknown} sourceEvidence */
function prepareDnsCandidate(value, change, transaction, options, sourceEvidence) {
  const current = state(value);
  if (change === undefined) return undefined;
  if (sourceEvidence !== undefined) {
    if (!change || typeof change !== 'object' || Array.isArray(change) || ![Object.prototype, null].includes(Object.getPrototypeOf(change)) || Reflect.ownKeys(change).length !== 0 || !sourceEvidence || typeof sourceEvidence !== 'object' || Array.isArray(sourceEvidence)) throw new TypeError('Invalid DNS candidate source evidence.');
    const source = /** @type {Record<string, unknown>} */ (sourceEvidence);
    const kind = source.kind;
    const allowed = kind === 'dns-query-wire' ? ['kind', 'queryWire', 'stripAuthentication', 'invalidateRrsets']
      : kind === 'dns-response-wire' ? ['kind', 'responseWire', 'responseIdentity', 'stripAuthentication', 'invalidateRrsets'] : [];
    if (!allowed.length || Object.keys(source).some(key => !allowed.includes(key))) throw new TypeError('Invalid DNS candidate source evidence.');
    if (source.responseIdentity !== undefined && source.responseIdentity !== 'current' && source.responseIdentity !== 'original') throw new TypeError('Invalid DNS candidate source evidence.');
    if (source.stripAuthentication !== undefined && typeof source.stripAuthentication !== 'boolean') throw new TypeError('Invalid DNS candidate source evidence.');
    if (source.invalidateRrsets !== undefined && (!Array.isArray(source.invalidateRrsets) || source.invalidateRrsets.some(item => !item || typeof item !== 'object' || Array.isArray(item) || Object.keys(item).length !== 3 || typeof item.name !== 'string' || !Number.isInteger(item.rtype) || !Number.isInteger(item.class)))) throw new TypeError('Invalid DNS candidate source evidence.');
    let query = current.query, queryWire = current.queryWire, response = current.response, responseWire = current.responseWire;
    const questionChanged = (/** @type {import('../dns-wasm/index.js').DnsMessage} */ q) => q.questions[0]?.name !== current.original.questions[0]?.name || q.questions[0]?.rtype !== current.original.questions[0]?.rtype || q.questions[0]?.class !== current.original.questions[0]?.class;
    if (kind === 'dns-query-wire') {
      if (!(source.queryWire instanceof Uint8Array)) throw new TypeError('Invalid DNS query wire evidence.');
      const bytes = source.queryWire.slice();
      if (bytes.byteLength > options.limits.maxQueryBytes) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
      query = freezeModel(parseDnsQuery(bytes)); queryWire = bytes;
      let same = bytes.byteLength === current.queryWire.byteLength;
      for (let index = 0; same && index < bytes.byteLength; index++) same = bytes[index] === current.queryWire[index];
      if (same) { query = current.query; queryWire = current.queryWire; }
      const invalidated = /** @type {Array<{name: string; rtype: number; class: number}>} */ (source.invalidateRrsets ?? []);
      if (response && (source.stripAuthentication === true || questionChanged(query) || invalidated.length > 0)) {
        if (questionChanged(query) || source.stripAuthentication === true) {
          response = freezeModel({
            ...response, flags: response.flags & ~FLAGS.AD,
            answers: response.answers.filter(record => record.rtype !== TYPES.RRSIG),
            authority: response.authority.filter(record => record.rtype !== TYPES.RRSIG),
            additional: response.additional.filter(record => record.rtype !== TYPES.RRSIG),
          });
        } else if (invalidated.length && response) {
          response = freezeModel(normalizeMessage(response, { strip_message_authentication: true, invalidate_rrsets: invalidated }));
        }
        if (!response) throw codedError('INVALID_RESPONSE', 'Invalid or unsupported DNS response.');
        responseWire = encodeClientResponse(response, current.original, current.originalWire, options.limits.maxResponseBytes, questionChanged(query) || source.stripAuthentication === true);
      }
    } else {
      if (!(source.responseWire instanceof Uint8Array)) throw new TypeError('Invalid DNS response wire evidence.');
      const bytes = source.responseWire.slice();
      if (bytes.byteLength > options.limits.maxResponseBytes) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
      const responseIdentity = source.responseIdentity ?? 'current';
      const matchedQueryWire = responseIdentity === 'original' ? current.originalWire : queryWire;
      const matchedQuery = responseIdentity === 'original' ? current.original : query;
      try { matchResponse(bytes, matchedQueryWire); }
      catch { throw codedError('INVALID_RESPONSE', 'Invalid or unsupported DNS response.'); }
      const parsed = parseMessage(bytes);
      const edns = getEdns(parsed);
      if (edns && edns.version !== 0) throw codedError('INVALID_RESPONSE', 'Invalid or unsupported DNS response.');
      try { validateEcsResponse(parsed, matchedQuery); }
      catch { throw codedError('INVALID_RESPONSE', 'Invalid or unsupported DNS response.'); }
      if (parsed.answers.length + parsed.authority.length + parsed.additional.length > options.limits.maxRecords) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
      const invalidated = /** @type {Array<{name: string; rtype: number; class: number}>} */ (source.invalidateRrsets ?? []);
      if (invalidated.length) {
        verifyInvalidatedRrsets(parsed, invalidated);
        if (parsed.flags & FLAGS.AD || [...parsed.answers, ...parsed.authority, ...parsed.additional].some(record => record.rtype === TYPES.TSIG || record.rtype === 24)) throw codedError('INVALID_RESPONSE', 'DNS candidate wire did not apply authentication invalidation.');
      }
      const allRecords = [...parsed.answers, ...parsed.authority, ...parsed.additional];
      if (source.stripAuthentication === true && (!invalidated.length && allRecords.some(record => record.rtype === TYPES.RRSIG) || allRecords.some(record => record.rtype === TYPES.TSIG || record.rtype === 24) || (parsed.flags & FLAGS.AD))) throw codedError('INVALID_RESPONSE', 'DNS candidate wire did not apply authentication invalidation.');
      const changedQuestion = questionChanged(query);
      response = freezeModel(changedQuestion ? {
        ...parsed, flags: parsed.flags & ~FLAGS.AD,
        answers: parsed.answers.filter(record => record.rtype !== TYPES.RRSIG),
        authority: parsed.authority.filter(record => record.rtype !== TYPES.RRSIG),
        additional: parsed.additional.filter(record => record.rtype !== TYPES.RRSIG),
      } : parsed);
      const responseMatchesClient = response.id === current.original.id
        && response.questions.length === current.original.questions.length
        && response.questions.every((question, index) => question.name === current.original.questions[index]?.name && question.rtype === current.original.questions[index]?.rtype && question.class === current.original.questions[index]?.class)
        && (response.flags & (FLAGS.RD | FLAGS.CD)) === (current.original.flags & (FLAGS.RD | FLAGS.CD))
        && ![...response.answers, ...response.authority, ...response.additional].some(record => record.rtype === TYPES.TSIG || record.rtype === 24);
      responseWire = !questionChanged(query) && responseMatchesClient ? bytes
        : encodeClientResponse(response, current.original, current.originalWire, options.limits.maxResponseBytes, questionChanged(query));
    }
    const nextState = query === current.query && queryWire === current.queryWire && response === current.response && responseWire === current.responseWire
      ? current : { ...current, query, queryWire, response, responseWire };
    const token = Object.freeze({});
    preparedCandidateEvidence.set(token, { state: value, transaction, candidate: change, nextState });
    return token;
  }
  if (!change || typeof change !== 'object' || Array.isArray(change) || Object.keys(change).some(key => key !== 'query' && key !== 'response')) throw new TypeError('Invalid DNS candidate.');
  const candidate = /** @type {{query?: import('../dns-wasm/index.js').DnsMessage; response?: import('../dns-wasm/index.js').DnsMessage | null}} */ (change);
  let query = current.query;
  let queryWire = current.queryWire;
  if (candidate.query) {
    const bytes = encodeMessage(candidate.query);
    if (bytes.byteLength > options.limits.maxQueryBytes) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
    const parsed = parseDnsQuery(bytes);
    let equal = bytes.byteLength === current.queryWire.byteLength;
    for (let index = 0; equal && index < bytes.byteLength; index++) equal = bytes[index] === current.queryWire[index];
    if (!equal) { query = freezeModel(parsed); queryWire = bytes; }
  }
  const response = Object.hasOwn(candidate, 'response') ? candidate.response ?? null : current.response;
  let nextState = current;
  if (!(response === current.response && query === current.query)) {
    if (!response) nextState = { ...current, query, queryWire, response: null, responseWire: undefined };
    else if (response === current.response) {
      const questionChanged = query.questions[0]?.name !== current.original.questions[0]?.name || query.questions[0]?.rtype !== current.original.questions[0]?.rtype || query.questions[0]?.class !== current.original.questions[0]?.class;
      const committedResponse = questionChanged ? freezeModel({
        ...response, flags: response.flags & ~FLAGS.AD,
        answers: response.answers.filter(record => record.rtype !== TYPES.RRSIG),
        authority: response.authority.filter(record => record.rtype !== TYPES.RRSIG),
        additional: response.additional.filter(record => record.rtype !== TYPES.RRSIG),
      }) : response;
      const responseWire = encodeClientResponse(committedResponse, current.original, current.originalWire, options.limits.maxResponseBytes, questionChanged);
      nextState = { ...current, query, queryWire, response: committedResponse, responseWire };
    }
    else {
      const count = response.answers.length + response.authority.length + response.additional.length;
      if (count > options.limits.maxRecords) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
      const questionChanged = query.questions[0]?.name !== current.original.questions[0]?.name || query.questions[0]?.rtype !== current.original.questions[0]?.rtype || query.questions[0]?.class !== current.original.questions[0]?.class;
      const responseWire = encodeClientResponse(response, current.original, current.originalWire, options.limits.maxResponseBytes, questionChanged);
      const committedResponse = freezeModel(parseMessage(responseWire));
      nextState = { ...current, query, queryWire, response: committedResponse, responseWire };
    }
  }
  const evidence = Object.freeze({});
  preparedCandidateEvidence.set(evidence, { state: value, transaction, candidate: change, nextState });
  return evidence;
}

/** @param {unknown} value @param {import('../library-protocol.js').OperationResult} operationResult @param {unknown} transaction @param {{limits: import('../library-protocol.js').RequestLimits; signal: AbortSignal; platform: import('../platform-ports.js').PlatformPorts}} options @param {unknown} prepared */
function commitDnsCandidate(value, operationResult, transaction, options, prepared) {
  const current = state(value), change = operationResult?.candidate;
  if (change === undefined) {
    if (prepared !== undefined) throw new TypeError('Unexpected prepared DNS candidate evidence.');
    return current;
  }
  const evidence = prepared === undefined
    ? prepareDnsCandidate(value, change, transaction, options, undefined)
    : prepared && typeof prepared === 'object' ? prepared : undefined;
  if (!evidence || !preparedCandidateEvidence.has(evidence)) throw new TypeError('Invalid prepared DNS candidate evidence.');
  const verified = preparedCandidateEvidence.get(evidence);
  if (!verified || verified.state !== value || verified.transaction !== transaction || verified.candidate !== change) throw new TypeError('Prepared DNS candidate evidence does not match this action.');
  preparedCandidateEvidence.delete(evidence);
  return state(verified.nextState);
}

/** DNS library-owned parse, candidate validation/commit, and wire finalization adapter.
 * @returns {import('../library-protocol.js').SessionAdapter}
 */
export function createDnsSession() {
  return {
    initialize(/** @type {Uint8Array} */ queryWire, /** @type {{limits: import('../library-protocol.js').RequestLimits; signal: AbortSignal; platform: import('../platform-ports.js').PlatformPorts}} */ options) {
      if (queryWire.byteLength > options.limits.maxQueryBytes) throw codedError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
      const originalWire = queryWire.slice();
      const original = freezeModel(parseDnsQuery(originalWire));
      const query = freezeModel(structuredClone(original));
      return { originalWire, original, query, queryWire: encodeMessage(query), response: null, responseWire: undefined };
    },
    view(/** @type {unknown} */ value) {
      const current = state(value);
      return Object.freeze({ query: current.query, original: current.original, response: current.response });
    },
    conditionView(/** @type {unknown} */ value) {
      const current = state(value);
      const project = (/** @type {import('../dns-wasm/index.js').DnsMessage & {rcode?: number}} */ message, /** @type {boolean} */ includeQuestion) => {
        const output = { rcode: getRcode(message) };
        const question = includeQuestion ? message.questions[0] : undefined;
        if (question) Object.assign(output, { name: question.name, type: question.rtype, class: question.class });
        return Object.freeze(output);
      };
      return Object.freeze({
        query: project(current.query, true),
        original: project(current.original, true),
        ...(current.response ? { response: project(current.response, false) } : {}),
      });
    },
    begin() { return Object.freeze({}); },
    prepareCandidate(/** @type {unknown} */ value, /** @type {unknown} */ candidate, /** @type {unknown} */ transaction, /** @type {{limits: import('../library-protocol.js').RequestLimits; signal: AbortSignal; platform: import('../platform-ports.js').PlatformPorts}} */ options, /** @type {unknown} */ sourceEvidence) {
      return prepareDnsCandidate(value, candidate, transaction, options, sourceEvidence);
    },
    commit(/** @type {unknown} */ value, /** @type {import('../library-protocol.js').OperationResult} */ operationResult, /** @type {unknown} */ transaction, /** @type {{limits: import('../library-protocol.js').RequestLimits; signal: AbortSignal; platform: import('../platform-ports.js').PlatformPorts}} */ options, /** @type {unknown} */ preparedCandidate) {
      return commitDnsCandidate(value, operationResult, transaction, options, preparedCandidate);
    },
    finish(/** @type {unknown} */ value) {
      const current = state(value);
      if (!current.response || !current.responseWire) throw codedError('NO_RESPONSE', 'Native execution produced no DNS response.');
      return current.responseWire.slice();
    },
  };
}
