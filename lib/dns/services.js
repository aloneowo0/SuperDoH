// @ts-check
import { encodeMessage, encodeResponse, parseMessage, typeCode, getEdns, matchResponse, encodeSvcParam, getSvcParam, setSvcParam, TYPES } from '../dns-wasm/index.js';
import { applyOutgoingEcs, finalizeEcsResponse, validateEcsResponse, validateIncomingEcs } from './ecs.js';
import { ageMessage, cacheKey, httpFreshness, normalizeNegative, readCache, reusable, reusableResponse, resolveCachePolicy, writeCache } from './cache.js';
import { dnsFailure, resourceLimit } from './errors.js';

/** @typedef {import('../library-protocol.js').OperationContext} OperationContext */
/** @typedef {import('../dns-wasm/index.js').DnsMessage} DnsMessage */
/** @typedef {{upstreams: Readonly<Record<string, import('./upstreams.js').DnsUpstream>>; cache: {read: boolean; write: boolean; maxTtl: number}; ecs: import('./upstreams.js').EcsPolicy | null}} DnsResources */
/** @typedef {{query: DnsMessage; original: import('../dns-wasm/index.js').ParsedMessage; response: DnsMessage | null}} DnsView */

/** @param {Response} response @param {number} maximum @param {OperationContext & {budget: import('../platform-ports.js').RequestBudget}} context */
async function responseBody(response, maximum, context) {
  const cancel = () => { try { void response.body?.cancel().catch(() => {}); } catch { /* Best-effort cleanup. */ } };
  const length = response.headers.get('content-length');
  if (length !== null && /^\d+$/.test(length.trim()) && Number(length.trim()) > maximum) { cancel(); throw resourceLimit('DNS upstream response exceeds its byte limit.'); }
  if (!response.body) { cancel(); throw dnsFailure('UPSTREAM_INVALID', 'DNS upstream response body is missing.'); }
  const reader = response.body.getReader(), chunks = [];
  let size = 0;
  try {
    while (true) {
      const item = await context.budget.run(() => reader.read());
      if (item.done) break;
      size += item.value.byteLength;
      if (size > maximum) throw resourceLimit('DNS upstream response exceeds its byte limit.');
      chunks.push(item.value);
    }
    const output = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.byteLength; }
    return output;
  } catch (error) {
    try { void reader.cancel().catch(() => {}); } catch { /* Best-effort cleanup. */ }
    if (error && typeof error === 'object' && 'code' in error && ['RESOURCE_LIMIT', 'UPSTREAM_TIMEOUT', 'EXECUTION_TIMEOUT', 'REQUEST_CANCELLED'].includes(String(error.code))) throw error;
    throw dnsFailure('UPSTREAM_FAILED', 'DNS upstream response body could not be read.', error);
  } finally { try { reader.releaseLock(); } catch { /* A cancelled read may still be settling. */ } }
}

/** @param {unknown} input @param {OperationContext} context */
export function validateQueryServiceInput(input, context) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => !['upstream', 'name', 'queryType', 'cache'].includes(key))) throw new TypeError('Invalid DNS query service input.');
  const value = /** @type {{upstream?: unknown; name?: unknown; queryType?: unknown; cache?: unknown}} */ (input);
  const config = /** @type {DnsResources} */ (context.libraryConfig);
  if (typeof value.upstream !== 'string' || !Object.hasOwn(config.upstreams, value.upstream)) throw new TypeError('Unknown DNS upstream reference.');
  const view = /** @type {DnsView} */ (context.view), baseQuestion = view.query.questions[0];
  if (!baseQuestion) throw new TypeError('DNS query has no question.');
  const name = value.name === undefined ? baseQuestion.name : typeof value.name === 'string' ? parseMessage(buildQueryWire(value.name)).questions[0].name : undefined;
  const queryType = value.queryType === undefined ? baseQuestion.rtype : typeof value.queryType === 'string' ? typeCode(value.queryType) : value.queryType;
  if (typeof name !== 'string' || typeof queryType !== 'number' || !Number.isInteger(queryType) || queryType < 0 || queryType > 65535) throw new TypeError('Invalid DNS query service question.');
  const cache = value.cache === undefined ? undefined : resolveCachePolicy(value.cache, config.cache);
  return Object.freeze({ upstream: value.upstream, name, queryType, ...(cache === undefined ? {} : { cache }) });
}
/** @param {string} name */
function buildQueryWire(name) {
  return encodeMessage({ id: 0, flags: 0x0100, questions: [{ name, rtype: 1, class: 1 }], answers: [], authority: [], additional: [] });
}

/** Query one explicitly named upstream. Returns data only and never mutates/commits session state.
 * @param {unknown} input @param {OperationContext} context
 */
export async function queryDns(input, context) {
  const request = validateQueryServiceInput(input, context);
  const view = /** @type {DnsView} */ (context.view), config = /** @type {DnsResources} */ (context.libraryConfig);
  const original = view.query, question = original.questions[0], query = structuredClone(original);
  query.questions = [{ ...question, name: request.name, rtype: request.queryType }];
  const incoming = validateIncomingEcs(original);
  const ecsPolicy = config.ecs?.upstreams.has(request.upstream) ? config.ecs : null;
  const outgoing = applyOutgoingEcs(ecsPolicy, query, incoming, context.context.client?.ip);
  const wire = encodeMessage(outgoing);
  if (wire.byteLength > context.limits.maxQueryBytes) throw resourceLimit('DNS query exceeds its byte limit.');
  const cachePolicy = request.cache ? { ...config.cache, ...request.cache } : config.cache;
  const target = config.upstreams[request.upstream];
  const key = reusable(outgoing, true) && cachePolicy.maxTtl > 0 && (cachePolicy.read || cachePolicy.write) ? await cacheKey(target, request.upstream, outgoing, context.budget) : undefined;
  if (key && cachePolicy.read) {
    const hit = await readCache(key, outgoing, cachePolicy.maxTtl, context.limits.maxResponseBytes, context.platform.cache, context.platform.clock, context.budget);
    if (hit) {
      if (hit.answers.length + hit.authority.length + hit.additional.length > context.limits.maxRecords) throw resourceLimit('DNS response record limit exceeded.');
      return finalizeEcsResponse(hit, incoming);
    }
  }
  const child = context.budget.child(context.limits.upstreamTimeoutMs);
  let httpResponse, consumed = false;
  try {
    let responseWire;
    if (target.transport === 'tcp') {
      try { responseWire = await child.run(() => context.platform.network.queryTcp(target, wire, context.limits.maxResponseBytes, child)); }
      catch (error) {
        child.check();
        if (error && typeof error === 'object' && 'code' in error && error.code === 'RESOURCE_LIMIT') throw resourceLimit('DNS TCP upstream response exceeds its byte limit.');
        if (error && typeof error === 'object' && 'code' in error && ['UPSTREAM_INVALID', 'UPSTREAM_TIMEOUT', 'EXECUTION_TIMEOUT', 'REQUEST_CANCELLED'].includes(String(error.code))) throw error;
        throw dnsFailure('UPSTREAM_FAILED', 'DNS TCP upstream request failed.', error);
      }
    } else {
      const requestMessage = new Request(target.url, { method: 'POST', headers: { Accept: 'application/dns-message', 'Content-Type': 'application/dns-message' }, body: wire, redirect: 'manual', cache: 'no-store', signal: child.signal });
      const pendingResponse = context.platform.network.fetch(requestMessage, child.signal);
      pendingResponse.then(late => { if (child.signal.aborted) { try { void late.body?.cancel().catch(() => {}); } catch { /* Best-effort late-response cleanup. */ } } }, () => {});
      try { httpResponse = await child.run(() => pendingResponse); }
      catch (error) { child.check(); throw dnsFailure('UPSTREAM_FAILED', 'DNS HTTPS upstream request failed.', error); }
      if (!httpResponse.ok || httpResponse.redirected || (httpResponse.status >= 300 && httpResponse.status < 400) || httpResponse.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/dns-message') {
        try { void httpResponse.body?.cancel().catch(() => {}); } catch { /* Best-effort cleanup. */ }
        throw dnsFailure('UPSTREAM_INVALID', 'DNS HTTPS upstream response is invalid.');
      }
      responseWire = await responseBody(httpResponse, context.limits.maxResponseBytes, { ...context, budget: child });
      consumed = true;
    }
    child.check();
    let answer;
    try {
      matchResponse(responseWire, wire);
      answer = parseMessage(responseWire);
      const edns = getEdns(answer);
      if (edns && edns.version !== 0) throw new TypeError('Unsupported upstream EDNS version.');
      if (answer.answers.length + answer.authority.length + answer.additional.length > context.limits.maxRecords) throw resourceLimit('DNS upstream response record limit exceeded.');
      validateEcsResponse(answer, outgoing);
    } catch (error) {
      child.check();
      if (error && typeof error === 'object' && 'code' in error && ['RESOURCE_LIMIT', 'UPSTREAM_INVALID'].includes(String(error.code))) throw error;
      throw dnsFailure('UPSTREAM_INVALID', 'Invalid DNS upstream response.', error);
    }
    const canReuse = reusableResponse(outgoing, answer);
    answer = { ...answer,
      answers: answer.answers.filter(record => record.rtype !== TYPES.TSIG && record.rtype !== 24),
      authority: answer.authority.filter(record => record.rtype !== TYPES.TSIG && record.rtype !== 24),
      additional: answer.additional.filter(record => record.rtype !== TYPES.TSIG && record.rtype !== 24),
    };
    normalizeNegative(answer);
    const freshness = httpResponse ? httpFreshness(httpResponse.headers, context.platform.clock.now()) : { age: 0, maxTtl: Infinity };
    ageMessage(answer, freshness.age);
    const receivedAt = context.platform.clock.now();
    if (key && cachePolicy.write && canReuse) await writeCache(key, answer, Math.min(cachePolicy.maxTtl, freshness.maxTtl), receivedAt, context.platform.cache, context.platform.clock, context.budget);
    ageMessage(answer, Math.max(0, Math.floor((context.platform.clock.now() - receivedAt) / 1000)));
    child.check();
    return finalizeEcsResponse(answer, incoming);
  } finally {
    if (httpResponse && !consumed) { try { void httpResponse.body?.cancel().catch(() => {}); } catch { /* Best-effort cleanup. */ } }
    child.dispose();
  }
}

/** @param {unknown} input @param {OperationContext} context */
export async function applyEch(input, context) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => !['config', 'selector'].includes(key))) throw new TypeError('Invalid DNS ECH application input.');
  const value = /** @type {{config?: unknown; selector?: unknown}} */ (input), config = /** @type {{base64?: unknown; source?: unknown}} */ (value.config);
  if (!config || typeof config !== 'object' || Array.isArray(config) || Object.keys(config).length !== 2 || Object.keys(config).some(key => !['base64', 'source'].includes(key)) || typeof config.base64 !== 'string' || !['direct', 'https', 'probe'].includes(String(config.source))) throw new TypeError('Invalid ECH configuration value.');
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(config.base64)) throw new TypeError('Invalid ECH configuration encoding.');
  const bytes = Uint8Array.from(atob(config.base64), char => char.charCodeAt(0));
  if (!bytes.length || btoa(String.fromCharCode(...bytes)) !== config.base64) throw new TypeError('Invalid ECH configuration encoding.');
  encodeSvcParam(5, config.base64);
  const view = /** @type {DnsView} */ (context.view), source = view.response;
  if (!source) throw new TypeError('ECH application requires a DNS response.');
  const next = { ...source, answers: source.answers.slice() }, changed = [];
  let selected = 0;
  for (let index = 0; index < source.answers.length; index++) {
    const rr = source.answers[index]; context.budget.spendWork();
    if (rr.rtype !== TYPES.HTTPS || !('Https' in rr.rdata) || rr.rdata.Https.priority === 0) continue;
    const projection = { name: rr.name, type: rr.rtype, ttl: rr.ttl, section: 'answer' };
    if (value.selector !== undefined && !context.predicate.evaluate(value.selector, { input: { item: projection } })) continue;
    selected++;
    if (getSvcParam(rr, 5) === config.base64) continue;
    const edited = structuredClone(rr); setSvcParam(edited, 5, config.base64); next.answers[index] = edited;
    changed.push({ name: rr.name, rtype: rr.rtype, class: rr.class });
  }
  if (!selected) throw new TypeError('No HTTPS ServiceMode records matched the ECH application.');
  if (!changed.length) return { candidate: { response: source } };
  const responseWire = encodeMessage(next, { strip_message_authentication: true, invalidate_rrsets: changed });
  if (responseWire.byteLength > context.limits.maxResponseBytes) throw resourceLimit('DNS response exceeds its byte limit.');
  if (typeof context.prepareCandidate === 'function') {
    const candidate = Object.freeze({}), current = view.query.questions[0], original = view.original.questions[0], sourceQuestion = source.questions[0];
    const responseIdentity = current && original && sourceQuestion && (current.name !== original.name || current.rtype !== original.rtype || current.class !== original.class) &&
      sourceQuestion.name === original.name && sourceQuestion.rtype === original.rtype && sourceQuestion.class === original.class ? 'original' : 'current';
    return { candidate, preparedCandidate: await context.prepareCandidate(candidate, { kind: 'dns-response-wire', responseWire, responseIdentity, stripAuthentication: true, invalidateRrsets: changed }) };
  }
  return { candidate: { response: parseMessage(responseWire) } };
}
