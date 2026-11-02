import { compileList, exportSnapshot, restoreSnapshot } from '../../../lib/ip-list/index.js';
import { ip } from '../../../lib/ip-list/ip.js';
import { httpFreshness } from '../../../lib/http-freshness.js';

/** @typedef {{maxIpLists:number,maxIpListEntries:number,maxIpListBytes:number,maxIpListStateBytes:number,ipListTimeoutMs:number,maxDomainLists:number,maxDomainListEntries:number,maxDomainListBytes:number,maxDomainListStateBytes:number,domainListTimeoutMs:number,maxAddressSources:number,maxAttributionAddresses:number,maxAttributionBytes:number,attributionTimeoutMs:number,maxDataCacheStates:number,maxDataCacheBytes:number}} DataLimits */
/** @typedef {import('../../../lib/ip-list/index.js').Index} IpListIndex */
/** @typedef {{kind:'domain',entries:number,bytes:number,has(query:string):boolean,suffix(query:string):boolean,exportEntries():string[]}} DomainListIndex */
/** @typedef {IpListIndex|DomainListIndex} ListIndex */
/** @typedef {{kind:'inline',index:ListIndex}|{kind:'embedded',index:ListIndex}} PreparedList */
/** @typedef {{kind:'remote',url:string,format:'text'|'json',cacheTtl:number,maxBytes:number,timeoutMs:number}} RemoteList */
/** @typedef {{url:string,format:'text'|'json',cacheTtl:number}} RemoteSource */
/** @typedef {PreparedList|RemoteList} ListDefinition */
/** @typedef {{name:string,url:string,ipParam:string,params:Readonly<Record<string,string>>,fields:Readonly<Record<string,readonly string[]>>,cacheTtl:number,maxBytes:number,timeoutMs:number}} AddressSource */
/** @typedef {{limits:DataLimits,domainLists:Map<string,ListDefinition>,ipLists:Map<string,ListDefinition>,addressSources:Map<string,AddressSource>}} DataState */
/** @typedef {{readonly schema:'native-data-v1'}} PreparedData */
/** @typedef {{from:'query.name'|'original.name'}} DomainDataReference */
/** @typedef {{from:'client.ip'}} IpDataReference */
/** @typedef {{from:'response.answers'}} ResponseAddressReference */
/** @typedef {{query?:{questions?:Array<{name?:unknown}>};original?:{questions?:Array<{name?:unknown}>};response?:{answers?:unknown[],authority?:unknown[],additional?:unknown[]}|null}} DataView */
/** @typedef {{operation:'loadList',input:{type:'domain'|'ip',name:string},prepared:PreparedData}|{operation:'matchDomain',input:{name:string,domain:string|DomainDataReference,subdomains:boolean},prepared:PreparedData}|{operation:'matchIp',input:{name:string,address:string|IpDataReference,addresses?:never}|{name:string,addresses:ResponseAddressReference,address?:never},prepared:PreparedData}|{operation:'enrichAddress',input:{source:string,requested?:string[]},prepared:PreparedData}} CompiledDataAction */
/** @typedef {{clock:{now():number,setTimeout(callback:()=>void,delay:number):ReturnType<typeof setTimeout>,clearTimeout(timer:ReturnType<typeof setTimeout>):void},network:{fetch(request:Request,signal:AbortSignal):Promise<Response>},cache:{get(key:string,maximumBytes:number,signal:AbortSignal):Promise<Uint8Array|undefined>,put(key:string,value:Uint8Array,ttlSeconds:number,signal:AbortSignal):Promise<void>}}} DataPlatform */
/** @typedef {{signal:AbortSignal,check():void,run<T>(callback:()=>T|Promise<T>):Promise<T>,child(timeoutMs:number):NativeDataBudget,dispose():void,spendNetwork():void,spendWork(amount?:number):void}} NativeDataBudget */
/** @typedef {import('../../../lib/library-protocol.js').RequestContext} RequestContext */
/** @typedef {{view:DataView,context:RequestContext,platform:DataPlatform,budget:NativeDataBudget,signal:AbortSignal}} DataExecutionContext */
/** @typedef {{value:boolean|Readonly<Record<string,unknown>>}} DataOperationResult */
/** @typedef {{snapshot:ListIndex,sourceBytes:number,storedAt:number,expiresAt:number}} LoadedSnapshot */
/** @typedef {{snapshot:ListIndex,sourceBytes:number,size:number,storedAt:number,expiresAt:number}} MemoryListEntry */
/** @typedef {{attributes:Readonly<Record<string,unknown>>,bytes:number,expiresAt:number}} MemoryAttributionEntry */
/** @typedef {{domainLists?:Record<string,unknown>,ipLists?:Record<string,unknown>}} EmbeddedData */
/** @typedef {{limits?:Record<string,unknown>,embedded?:EmbeddedData,bindings?:Record<string,unknown>}} ConfigureOptions */
/** @typedef {{client:Readonly<Record<string,unknown>>,edge:Readonly<Record<string,unknown>>,addresses:Readonly<Record<string,Readonly<Record<string,unknown>>>>}} DataProjection */

/** @type {WeakMap<PreparedData, DataState>} */
const resourceStates = new WeakMap();
/** @type {Map<string, MemoryListEntry>} */
const MEMORY = new Map();
/** @type {Map<string, MemoryAttributionEntry>} */
const ATTRIBUTION_MEMORY = new Map();
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
const NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const DATA_CACHE_PREFIX = 'https://superdoh-native-data.invalid/v1/';
const ATTR_CACHE_PREFIX = 'https://superdoh-native-attribution.invalid/v1/';

export class NativeDataError extends Error {
  /** @param {string} code @param {string} message */
  constructor(code, message) { super(message); this.name = 'NativeDataError'; this.code = code; }
}

/** @param {string} code @param {string} message @returns {never} */
function fail(code, message) { throw new NativeDataError(code, message); }
/** @param {unknown} value @param {string} [message] @returns {Record<string, unknown>} */
function object(value, message = 'Native data configuration must be an object.') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('DATA_CONFIG_INVALID', message);
  return /** @type {Record<string, unknown>} */ (value);
}
/** @param {unknown} value @param {string[]} allowed @param {string} [message] @returns {Record<string, unknown>} */
function exact(value, allowed, message = 'Native data configuration contains unsupported fields.') {
  const result = object(value, message);
  if (Object.keys(result).some(key => !allowed.includes(key))) fail('DATA_CONFIG_INVALID', message);
  return result;
}
/** @param {unknown} value @param {string} label @returns {string} */
function name(value, label) {
  if (typeof value !== 'string' || !NAME.test(value)) fail('DATA_CONFIG_INVALID', `Invalid Native data ${label}.`);
  return value;
}
/** @param {unknown} value @param {number} min @param {number} max @param {string} label @returns {number} */
function integer(value, min, max, label) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) fail('DATA_CONFIG_INVALID', `Invalid Native data ${label}.`);
  return value;
}
/** @param {Record<string, unknown> | undefined} limits @param {string} key @param {number} fallback @param {number} ceiling @returns {number} */
function bound(limits, key, fallback, ceiling) {
  const value = limits?.[key] ?? fallback;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > ceiling) fail('DATA_CONFIG_INVALID', `Invalid Native data limit ${key}.`);
  return value;
}
/** @param {Uint8Array | ArrayBuffer} value @returns {Uint8Array} */
function asBytes(value) { return value instanceof Uint8Array ? value : new Uint8Array(value); }
/** @param {Response} response @param {'text'|'json'} format @returns {boolean} */
function mediaMatches(response, format) {
  const raw = response.headers.get('content-type');
  if (raw === null) return true;
  const type = raw.split(';', 1)[0].trim().toLowerCase();
  return format === 'json'
    ? type === 'application/json' || (type.startsWith('application/') && type.endsWith('+json'))
    : type === 'text/plain' || type.startsWith('text/');
}
/** @param {Response} response @param {number} maximum */
function checkContentLength(response, maximum) {
  const raw = response.headers.get('content-length');
  if (raw === null) return;
  if (!/^\d+$/.test(raw.trim())) fail('DATA_SOURCE_INVALID', 'The configured Native data response is invalid.');
  if (Number(raw.trim()) > maximum) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
}
/** @param {ReadableStream<Uint8Array> | null} body */
function cancelBody(body) {
  if (!body) return;
  try { const pending = body.cancel(); pending?.catch?.(() => {}); } catch { /* best-effort, never await stream cancellation */ }
}
/** @param {ReadableStreamDefaultReader<Uint8Array> | undefined} reader */
function cancelReader(reader) {
  if (!reader) return;
  try { const pending = reader.cancel(); pending?.catch?.(() => {}); } catch { /* best-effort, never await stream cancellation */ }
}
/** @param {Response} response @param {number} maximum @param {NativeDataBudget} budget @returns {Promise<Uint8Array>} */
async function boundedBody(response, maximum, budget) {
  /** @type {ReadableStreamDefaultReader<Uint8Array> | undefined} */
  let reader;
  /** @type {Uint8Array[]} */
  const chunks = [];
  let total = 0;
  try {
    checkContentLength(response, maximum);
    if (!response.body) return new Uint8Array();
    const activeReader = response.body.getReader();
    reader = activeReader;
    while (true) {
      budget.check();
      const { done, value } = await budget.run(() => activeReader.read());
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maximum) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
      chunks.push(value);
    }
    budget.check();
  } catch (error) {
    cancelReader(reader);
    if (!reader) cancelBody(response.body);
    if (error instanceof NativeDataError) throw error;
    budget.check();
    fail('DATA_SOURCE_FAILED', 'The configured Native data source is unavailable.');
  } finally {
    try { reader?.releaseLock(); } catch { /* stream already released */ }
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}
/** @param {unknown} value @returns {string} */
function normalizeDomain(value) {
  if (typeof value !== 'string' || value.length > 254) throw new Error();
  const normalized = value.replace(/\.$/, '').toLowerCase();
  if (value === '.') return '.';
  if (!normalized || normalized.length > 253 || normalized.split('.').some(label => !/^[a-z0-9_-]{1,63}$/.test(label))) throw new Error();
  return normalized;
}
/** @param {unknown} entries @param {number} maxEntries @param {number} [maxStateBytes] @returns {DomainListIndex} */
/** @param {unknown} entries @param {number} maxEntries @param {number} [maxStateBytes] @returns {DomainListIndex} */
function compileDomains(entries, maxEntries, maxStateBytes = 16777216) {
  if (!Array.isArray(entries) || entries.length > maxEntries) fail('DOMAIN_LIST_INVALID', 'The configured domain list is invalid.');
  const values = new Set();
  try { for (const item of entries) values.add(normalizeDomain(item)); }
  catch { fail('DOMAIN_LIST_INVALID', 'The configured domain list is invalid.'); }
  const bytes = 256 + [...values].reduce((sum, item) => sum + item.length * 2 + 32, 0);
  if (bytes > maxStateBytes) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  /** @param {string} query @returns {boolean} */
  const has = query => values.has(query);
  /** @param {string} query @returns {boolean} */
  const suffix = query => {
    let current = query;
    while (true) {
      if (values.has(current)) return true;
      if (current === '.') return false;
      const dot = current.indexOf('.');
      current = dot < 0 ? '.' : current.slice(dot + 1);
    }
  };
  /** @returns {string[]} */
  const exportEntries = () => [...values];
  return Object.freeze({ kind: 'domain', entries: values.size, bytes, has, suffix, exportEntries });
}
/** @param {unknown} error @returns {boolean} */
function isResourceLimit(error) { return !!error && typeof error === 'object' && 'code' in error && error.code === 'RESOURCE_LIMIT'; }
/** @param {Uint8Array} bytes @param {'ip'|'domain'} type @param {'text'|'json'} format @param {DataLimits} limits @returns {ListIndex} */
function parseList(bytes, type, format, limits) {
  let text = '';
  try { text = decoder.decode(bytes); }
  catch { fail(type === 'domain' ? 'DOMAIN_LIST_INVALID' : 'IP_LIST_INVALID', 'The configured Native data list is invalid UTF-8.'); }
  if (type === 'ip') {
    try {
      const index = compileList(bytes, format, limits.maxIpListEntries, limits.maxIpListBytes);
      if (index.bytes > limits.maxIpListStateBytes) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
      return index;
    } catch (error) {
      if (error instanceof NativeDataError) throw error;
      if (isResourceLimit(error)) throw new NativeDataError('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
      fail('IP_LIST_INVALID', 'The configured IP list is invalid.');
    }
  }
  /** @type {unknown[]} */
  let entries;
  if (format === 'json') {
    try { entries = JSON.parse(text); }
    catch { fail('DOMAIN_LIST_INVALID', 'The configured JSON domain list is invalid.'); }
    if (!Array.isArray(entries)) fail('DOMAIN_LIST_INVALID', 'The configured JSON domain list is invalid.');
  } else entries = text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (entries.length > limits.maxDomainListEntries) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  return compileDomains(entries, limits.maxDomainListEntries, limits.maxDomainListStateBytes);
}
/** @param {Record<string, unknown> | undefined} bindings @returns {Record<string, unknown>} */
function normalizedBindings(bindings) { return bindings === undefined ? {} : object(bindings, 'Native data bindings must be an object.'); }
/** @param {unknown} raw @returns {string} */
function httpsUrl(raw) {
  if (typeof raw !== 'string' || !raw || raw.length > 2048 || raw.includes('#')) fail('DATA_CONFIG_INVALID', 'Invalid Native data source URL.');
  /** @type {URL} */
  let url;
  try { url = new URL(raw); }
  catch { fail('DATA_CONFIG_INVALID', 'Invalid Native data source URL.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) fail('DATA_CONFIG_INVALID', 'Native data sources require HTTPS without URL credentials or fragments.');
  return url.href;
}
/** @param {unknown} raw @param {Record<string, unknown>} bindings @returns {RemoteSource} */
function sourceUrl(raw, bindings) {
  const value = exact(raw, ['url', 'urlSecret', 'format', 'cacheTtl'], 'Invalid Native data remote source.');
  if ((value.url === undefined) === (value.urlSecret === undefined)) fail('DATA_CONFIG_INVALID', 'A Native data source needs exactly one URL or URL binding.');
  const binding = value.urlSecret === undefined ? undefined : name(value.urlSecret, 'URL binding');
  if (binding !== undefined && !Object.hasOwn(bindings, binding)) fail('DATA_CONFIG_INVALID', 'A Native data URL binding is missing.');
  const rawUrl = binding === undefined ? value.url : bindings[binding];
  if (value.format !== 'text' && value.format !== 'json') fail('DATA_CONFIG_INVALID', 'Invalid Native data source format.');
  const cacheTtl = integer(value.cacheTtl === undefined ? 3600 : value.cacheTtl, 0, 86400, 'cache TTL');
  return Object.freeze({ url: httpsUrl(rawUrl), format: value.format, cacheTtl });
}
/** @param {unknown} raw @param {'ip'|'domain'} type @param {DataLimits} limits @param {{domainLists:Record<string,unknown>,ipLists:Record<string,unknown>}} embedded @param {Record<string,unknown>} bindings @returns {Map<string,ListDefinition>} */
function listDefinitions(raw, type, limits, embedded, bindings) {
  const input = object(raw, `Native ${type}Lists must be an object.`);
  const entries = Object.entries(input);
  const maximum = type === 'ip' ? limits.maxIpLists : limits.maxDomainLists;
  if (entries.length > maximum) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  const result = new Map();
  for (const [rawName, rawDefinition] of entries) {
    const listName = name(rawName, 'list name');
    const definition = exact(rawDefinition, ['kind', 'entries', 'id', 'url', 'urlSecret', 'format', 'cacheTtl'], `Invalid Native ${type} list definition.`);
    if (definition.kind === 'inline') {
      if (Object.keys(definition).some(key => !['kind', 'entries'].includes(key))) fail('DATA_CONFIG_INVALID', `Invalid inline ${type} list.`);
      const entriesValue = definition.entries;
      if (type === 'domain') result.set(listName, { kind: 'inline', index: compileDomains(entriesValue, limits.maxDomainListEntries, limits.maxDomainListStateBytes) });
      else {
        if (!Array.isArray(entriesValue)) fail('IP_LIST_INVALID', 'The configured IP list is invalid.');
        const bytes = encoder.encode(JSON.stringify(entriesValue));
        try {
          const index = compileList(bytes, 'json', limits.maxIpListEntries, limits.maxIpListBytes);
          if (index.bytes > limits.maxIpListStateBytes) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
          result.set(listName, { kind: 'inline', index });
        } catch (error) {
          if (error instanceof NativeDataError) throw error;
          if (isResourceLimit(error)) throw new NativeDataError('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
          fail('IP_LIST_INVALID', 'The configured IP list is invalid.');
        }
      }
    } else if (definition.kind === 'embedded') {
      if (Object.keys(definition).some(key => !['kind', 'id'].includes(key))) fail('DATA_CONFIG_INVALID', `Invalid embedded ${type} list.`);
      const id = name(definition.id, 'embedded list id');
      const snapshots = type === 'ip' ? embedded.ipLists : embedded.domainLists;
      if (!Object.hasOwn(snapshots, id)) fail(type === 'ip' ? 'IP_LIST_UNAVAILABLE' : 'DOMAIN_LIST_UNAVAILABLE', `Embedded ${type} list is unavailable.`);
      if (type === 'domain') result.set(listName, { kind: 'embedded', index: compileDomains(snapshots[id], limits.maxDomainListEntries, limits.maxDomainListStateBytes) });
      else {
        const value = snapshots[id];
        if (!value || typeof value !== 'object' || Array.isArray(value)) fail('IP_LIST_INVALID', 'The embedded IP list metadata is invalid.');
        const metadata = /** @type {Record<string, unknown>} */ (value);
        if (Object.keys(metadata).sort().join(',') !== 'fetchedAt,sha256,snapshot' || typeof metadata.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(metadata.sha256) || typeof metadata.fetchedAt !== 'string' || !Number.isFinite(Date.parse(metadata.fetchedAt))) fail('IP_LIST_INVALID', 'The embedded IP list metadata is invalid.');
        try { result.set(listName, { kind: 'embedded', index: restoreSnapshot(metadata.snapshot, limits.maxIpListEntries, limits.maxIpListBytes, limits.maxIpListStateBytes) }); }
        catch { fail('IP_LIST_INVALID', 'The embedded IP list snapshot is invalid.'); }
      }
    } else if (definition.kind === 'remote') {
      if (Object.keys(definition).some(key => !['kind', 'url', 'urlSecret', 'format', 'cacheTtl'].includes(key))) fail('DATA_CONFIG_INVALID', `Invalid remote ${type} list.`);
      const { kind: _kind, ...remoteDefinition } = definition;
      const remote = sourceUrl(remoteDefinition, bindings);
      if (remote.cacheTtl < 1) fail('DATA_CONFIG_INVALID', 'Remote Native data lists require a positive cache TTL.');
      const maxBytes = type === 'ip' ? limits.maxIpListBytes : limits.maxDomainListBytes;
      const timeoutMs = type === 'ip' ? limits.ipListTimeoutMs : limits.domainListTimeoutMs;
      result.set(listName, { kind: 'remote', ...remote, maxBytes, timeoutMs });
    } else fail('DATA_CONFIG_INVALID', `Invalid Native ${type} list kind.`);
  }
  return result;
}
/** @param {unknown} value @param {string} label @returns {readonly string[]} */
function fieldPath(value, label) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16 || value.some(part => typeof part !== 'string' || !part || part.length > 128 || /[\x00-\x1f\x7f]/.test(part))) fail('DATA_CONFIG_INVALID', `Invalid attribution ${label} field path.`);
  return Object.freeze([...value]);
}
/** @param {unknown} raw @param {DataLimits} limits @param {Record<string,unknown>} bindings @returns {Map<string,AddressSource>} */
function addressSources(raw, limits, bindings) {
  const input = object(raw, 'Native addressSources must be an object.');
  const entries = Object.entries(input);
  if (entries.length > limits.maxAddressSources) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  const result = new Map();
  for (const [rawName, rawSource] of entries) {
    const sourceName = name(rawName, 'address source name');
    const value = exact(rawSource, ['url', 'urlSecret', 'ipParam', 'params', 'fields', 'cacheTtl'], 'Invalid Native address source.');
    const rawUrlSource = { url: value.url, urlSecret: value.urlSecret, format: 'json', cacheTtl: value.cacheTtl === undefined ? 0 : value.cacheTtl };
    const remote = sourceUrl(rawUrlSource, bindings);
    const ipParam = value.ipParam;
    if (typeof ipParam !== 'string' || !ipParam || ipParam.length > 128 || /[\x00-\x1f\x7f]/.test(ipParam)) fail('DATA_CONFIG_INVALID', 'Invalid address source IP parameter.');
    const params = object(value.params === undefined ? {} : value.params, 'Address source params must be an object.');
    if (Object.keys(params).length > 64) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
    const parsedUrl = new URL(remote.url);
    if (parsedUrl.searchParams.has(ipParam)) fail('DATA_CONFIG_INVALID', 'Address source URL already contains its IP parameter.');
    /** @type {Record<string,string>} */
    const safeParams = Object.create(null);
    for (const [key, item] of Object.entries(params)) {
      if (!key || key.length > 128 || /[\x00-\x1f\x7f]/.test(key) || typeof item !== 'string' || item.length > 2048 || /[\x00-\x1f\x7f]/.test(item) || key === ipParam) fail('DATA_CONFIG_INVALID', 'Invalid address source parameters.');
      safeParams[key] = item;
    }
    const fields = exact(value.fields, ['ip', 'asn', 'country', 'region', 'city'], 'Invalid address source field mappings.');
    if (fields.ip === undefined || !['asn', 'country', 'region', 'city'].some(key => fields[key] !== undefined)) fail('DATA_CONFIG_INVALID', 'Address source must map an IP and at least one attribute.');
    /** @type {Record<string,readonly string[]>} */
    const safeFields = Object.create(null);
    for (const key of ['ip', 'asn', 'country', 'region', 'city']) if (fields[key] !== undefined) safeFields[key] = fieldPath(fields[key], key);
    result.set(sourceName, Object.freeze({ name: sourceName, url: remote.url, ipParam, params: Object.freeze(safeParams), fields: Object.freeze(safeFields), cacheTtl: remote.cacheTtl, maxBytes: limits.maxAttributionBytes, timeoutMs: limits.attributionTimeoutMs }));
  }
  return result;
}

/** Pure synchronous resource validation/preparation. It never makes network or cache calls.
 * @param {unknown} raw @param {ConfigureOptions} [options] @returns {PreparedData}
 */
export function configureDataResources(raw, options = {}) {
  const { limits = {}, embedded = {}, bindings = {} } = options;
  try {
    const config = exact(raw, ['domainLists', 'ipLists', 'addressSources'], 'Invalid Native data resource configuration.');
    const effective = Object.freeze({
      maxIpLists: bound(limits, 'maxIpLists', 16, 64),
      maxIpListEntries: bound(limits, 'maxIpListEntries', 4096, 65536),
      maxIpListBytes: bound(limits, 'maxIpListBytes', 262144, 2097152),
      maxIpListStateBytes: bound(limits, 'maxIpListStateBytes', 4194304, 16777216),
      ipListTimeoutMs: bound(limits, 'ipListTimeoutMs', 2000, 10000),
      maxDomainLists: bound(limits, 'maxDomainLists', 16, 64),
      maxDomainListEntries: bound(limits, 'maxDomainListEntries', 4096, 65536),
      maxDomainListBytes: bound(limits, 'maxDomainListBytes', 262144, 2097152),
      maxDomainListStateBytes: bound(limits, 'maxDomainListStateBytes', 4194304, 16777216),
      domainListTimeoutMs: bound(limits, 'domainListTimeoutMs', 1500, 10000),
      maxAddressSources: bound(limits, 'maxAddressSources', 16, 64),
      maxAttributionAddresses: bound(limits, 'maxAttributionAddresses', 16, 256),
      maxAttributionBytes: bound(limits, 'maxAttributionBytes', 16384, 262144),
      attributionTimeoutMs: bound(limits, 'attributionTimeoutMs', 1500, 10000),
      maxDataCacheStates: bound(limits, 'maxDataCacheStates', 64, 64),
      maxDataCacheBytes: bound(limits, 'maxDataCacheBytes', 4194304, 16777216),
    });
    const embeddedData = object(embedded, 'Embedded Native data must be an object.');
    /** @type {PreparedData} */
    const prepared = Object.freeze({ schema: 'native-data-v1' });
    resourceStates.set(prepared, {
      limits: effective,
      domainLists: listDefinitions(config.domainLists === undefined ? {} : config.domainLists, 'domain', effective, { domainLists: object(embeddedData.domainLists === undefined ? {} : embeddedData.domainLists), ipLists: object(embeddedData.ipLists === undefined ? {} : embeddedData.ipLists) }, normalizedBindings(bindings)),
      ipLists: listDefinitions(config.ipLists === undefined ? {} : config.ipLists, 'ip', effective, { domainLists: object(embeddedData.domainLists === undefined ? {} : embeddedData.domainLists), ipLists: object(embeddedData.ipLists === undefined ? {} : embeddedData.ipLists) }, normalizedBindings(bindings)),
      addressSources: addressSources(config.addressSources === undefined ? {} : config.addressSources, effective, normalizedBindings(bindings)),
    });
    return prepared;
  } catch (error) {
    if (error instanceof NativeDataError) throw error;
    fail('DATA_CONFIG_INVALID', 'Invalid Native data resource configuration.');
  }
}

/** @param {unknown} prepared @returns {DataState} */
function requireState(prepared) {
  if (!prepared || typeof prepared !== 'object') fail('DATA_CONFIG_INVALID', 'Native data resources were not prepared by this application.');
  const state = resourceStates.get(/** @type {PreparedData} */ (prepared));
  if (!state) fail('DATA_CONFIG_INVALID', 'Native data resources were not prepared by this application.');
  return state;
}
/** @param {DataState} state @param {'ip'|'domain'} type @param {string} listName @returns {ListDefinition} */
function lookupDefinition(state, type, listName) {
  const table = type === 'ip' ? state.ipLists : state.domainLists;
  const definition = table.get(listName);
  if (!definition) fail(type === 'ip' ? 'IP_LIST_UNAVAILABLE' : 'DOMAIN_LIST_UNAVAILABLE', `Configured ${type} list is unavailable.`);
  return definition;
}
/** @param {CompiledDataAction['operation']} operation @param {Record<string,unknown>} input @param {PreparedData} prepared @returns {CompiledDataAction} */
function freezePlan(operation, input, prepared) {
  return /** @type {CompiledDataAction} */ (Object.freeze({ operation, input: Object.freeze(input), prepared }));
}
/** @param {unknown} value @returns {string|DomainDataReference} */
function compileDomainValue(value) {
  if (typeof value === 'string') {
    try { return normalizeDomain(value); }
    catch { fail('DATA_ACTION_INVALID', 'Invalid domain match value.'); }
  }
  const reference = exact(value, ['from'], 'Invalid domain data reference.');
  if (reference.from !== 'query.name' && reference.from !== 'original.name') fail('DATA_ACTION_INVALID', 'Unsupported domain data reference.');
  return Object.freeze({ from: reference.from });
}
/** @param {unknown} value @returns {string|IpDataReference} */
function compileIpValue(value) {
  if (typeof value === 'string') {
    try { return canonicalAddress(value); }
    catch { fail('DATA_ACTION_INVALID', 'Invalid IP match value.'); }
  }
  const reference = exact(value, ['from'], 'Invalid IP data reference.');
  if (reference.from !== 'client.ip') fail('DATA_ACTION_INVALID', 'Unsupported IP data reference.');
  return Object.freeze({ from: 'client.ip' });
}
/** Validate and compile one Native data operation; remote fetch is deferred to explicit loadList/enrichAddress execution.
 * @param {unknown} raw @param {PreparedData} prepared @param {{limits?:Record<string,unknown>}} [_options] @returns {CompiledDataAction}
 */
export function compileDataAction(raw, prepared, _options = {}) {
  const state = requireState(prepared);
  const action = exact(raw, ['operation', 'input'], 'Invalid Native data action.');
  const operation = action.operation;
  if (typeof operation !== 'string' || !['loadList', 'matchDomain', 'matchIp', 'enrichAddress'].includes(operation)) fail('DATA_ACTION_INVALID', 'Unknown Native data operation.');
  const input = object(action.input, 'Native data action input must be an object.');
  if (operation === 'loadList') {
    const args = exact(input, ['type', 'name'], 'Invalid loadList input.');
    const listName = name(args.name, 'list name');
    if (args.type !== 'domain' && args.type !== 'ip') fail('DATA_ACTION_INVALID', 'Invalid list type.');
    lookupDefinition(state, args.type, listName);
    return freezePlan('loadList', { type: args.type, name: listName }, prepared);
  }
  if (operation === 'matchDomain') {
    const args = exact(input, ['name', 'domain', 'subdomains'], 'Invalid matchDomain input.');
    const listName = name(args.name, 'domain list name');
    lookupDefinition(state, 'domain', listName);
    const query = compileDomainValue(args.domain);
    if (args.subdomains !== undefined && typeof args.subdomains !== 'boolean') fail('DATA_ACTION_INVALID', 'Invalid domain suffix matching option.');
    return freezePlan('matchDomain', { name: listName, domain: query, subdomains: args.subdomains ?? false }, prepared);
  }
  if (operation === 'matchIp') {
    const args = exact(input, ['name', 'address', 'addresses'], 'Invalid matchIp input.');
    const listName = name(args.name, 'IP list name');
    lookupDefinition(state, 'ip', listName);
    if ((args.address === undefined) === (args.addresses === undefined)) fail('DATA_ACTION_INVALID', 'matchIp requires exactly one address selector.');
    if (args.addresses !== undefined) {
      const reference = exact(args.addresses, ['from'], 'Invalid response-address IP-list selector.');
      if (reference.from !== 'response.answers') fail('DATA_ACTION_INVALID', 'Unsupported response-address IP-list selector.');
      return freezePlan('matchIp', { name: listName, addresses: Object.freeze({ from: 'response.answers' }) }, prepared);
    }
    const address = compileIpValue(args.address);
    return freezePlan('matchIp', { name: listName, address }, prepared);
  }
  const args = exact(input, ['source', 'address'], 'Invalid enrichAddress input.');
  const sourceName = name(args.source, 'address source name');
  if (!state.addressSources.has(sourceName)) fail('ADDRESS_SOURCE_UNAVAILABLE', 'Configured address source is unavailable.');
  /** @type {string[]|undefined} */
  let requested;
  if (args.address !== undefined) {
    try { requested = [canonicalAddress(args.address)]; }
    catch { fail('DATA_ACTION_INVALID', 'Invalid attribution IP address.'); }
  }
  return freezePlan('enrichAddress', { source: sourceName, requested }, prepared);
}

/** Preflight one Native data input while allowing a Native-owned result reference only at its dynamic scalar leaf.
 * The application remains responsible for validating the reference's result name, scope, and path syntax.
 * @param {'loadList'|'matchDomain'|'matchIp'|'enrichAddress'} operation
 * @param {unknown} input
 * @param {PreparedData} prepared
 * @param {{limits?:Record<string,unknown>}} [options]
 */
export function preflightDataAction(operation, input, prepared, options = {}) {
  const value = object(input, 'Native data action input must be an object.');
  const dynamicField = operation === 'matchDomain' ? 'domain' : operation === 'matchIp' ? 'address' : undefined;
  let sanitized = value;
  if (dynamicField !== undefined && Object.hasOwn(value, dynamicField) && value[dynamicField] && typeof value[dynamicField] === 'object' && !Array.isArray(value[dynamicField]) && Object.hasOwn(value[dynamicField], 'ref')) {
    const reference = exact(value[dynamicField], ['ref'], 'Invalid Native result reference.');
    if (typeof reference.ref !== 'string') fail('DATA_ACTION_INVALID', 'Invalid Native result reference.');
    sanitized = { ...value, [dynamicField]: operation === 'matchDomain' ? { from: 'query.name' } : { from: 'client.ip' } };
  }
  compileDataAction({ operation, input: sanitized }, prepared, options);
}

/** @param {unknown} value @returns {string} */
function canonicalAddress(value) {
  const parsed = ip(value);
  if (parsed.family === 32) return [24n, 16n, 8n, 0n].map(shift => Number((parsed.bits >> shift) & 255n)).join('.');
  const words = Array.from({ length: 8 }, (_, index) => Number((parsed.bits >> BigInt((7 - index) * 16)) & 65535n).toString(16));
  let bestStart = -1, bestLength = 1;
  for (let index = 0; index < words.length;) {
    if (words[index] !== '0') { index++; continue; }
    let end = index + 1;
    while (end < words.length && words[end] === '0') end++;
    if (end - index > bestLength) { bestStart = index; bestLength = end - index; }
    index = end;
  }
  if (bestStart < 0) return words.join(':');
  if (bestStart === 0 && bestStart + bestLength === 8) return '::';
  return words.slice(0, bestStart).join(':') + '::' + words.slice(bestStart + bestLength).join(':');
}
/** @param {Extract<CompiledDataAction,{operation:'matchDomain'|'matchIp'}>} plan @param {DataExecutionContext} context @returns {Promise<DataOperationResult>} */
async function membership(plan, context) {
  const state = requireState(plan.prepared);
  const listName = plan.input.name;
  const type = plan.operation === 'matchIp' ? 'ip' : 'domain';
  const definition = lookupDefinition(state, type, listName);
  /** @type {ListIndex} */
  let index;
  if (definition.kind === 'remote') {
    const identity = await digest(listIdentity(type, listName, definition, state.limits), context.budget);
    const key = `${type}:${listName}:${identity}`;
    const cached = memoryGet(key, context.platform.clock.now());
    if (!cached) fail(type === 'ip' ? 'IP_LIST_UNAVAILABLE' : 'DOMAIN_LIST_UNAVAILABLE', `Configured ${type} list has not been loaded or has expired.`);
    index = cached.snapshot;
  } else index = definition.index;
  if (plan.operation === 'matchDomain') {
    const domainIndex = /** @type {DomainListIndex} */ (index);
    const query = resolveDomainReference(plan.input.domain, context);
    return Object.freeze({ value: plan.input.subdomains ? domainIndex.suffix(query) : domainIndex.has(query) });
  }
  const ipIndex = /** @type {IpListIndex} */ (index);
  if (plan.input.addresses) {
    const addresses = Object.create(null);
    for (const address of responseAnswerAddresses(context.view, state.limits.maxAttributionAddresses, context.budget)) {
      context.budget.spendWork(1);
      addresses[address] = ipIndex.containsKey(ip(address).key);
    }
    const matched = Object.values(addresses).some(value => value === true);
    return Object.freeze({ value: Object.freeze({ matched, addresses: Object.freeze(addresses) }) });
  }
  const address = resolveIpReference(plan.input.address, context);
  return Object.freeze({ value: ipIndex.containsKey(ip(address).key) });
}

/** Resolve a bounded, deduplicated projection of response answer A/AAAA records only.
 * @param {DataView} view @param {number} maximum @param {NativeDataBudget} budget @returns {string[]}
 */
function responseAnswerAddresses(view, maximum, budget) {
  const response = view.response;
  if (!response || typeof response !== 'object') fail('NO_RESPONSE', 'Response address matching requires an existing DNS response.');
  const unique = new Map();
  for (const rawRecord of response.answers ?? []) {
    budget.spendWork(1);
    if (!rawRecord || typeof rawRecord !== 'object' || Array.isArray(rawRecord)) continue;
    const record = /** @type {Record<string, unknown>} */ (rawRecord);
    const type = record.rtype;
    if (type !== 1 && type !== 28) continue;
    const rawRdata = record.rdata;
    if (!rawRdata || typeof rawRdata !== 'object' || Array.isArray(rawRdata)) fail('DATA_VALUE_INVALID', 'The DNS response contains an invalid address record.');
    const rdata = /** @type {Record<string, unknown>} */ (rawRdata);
    const rawAddress = type === 1 ? (rdata.A && typeof rdata.A === 'object' ? /** @type {Record<string, unknown>} */ (rdata.A).addr : undefined)
      : (rdata.Aaaa && typeof rdata.Aaaa === 'object' ? /** @type {Record<string, unknown>} */ (rdata.Aaaa).addr : undefined);
    if (typeof rawAddress !== 'string') fail('DATA_VALUE_INVALID', 'The DNS response contains an invalid address record.');
    let address;
    try { address = canonicalAddress(rawAddress); }
    catch { fail('DATA_VALUE_INVALID', 'The DNS response contains an invalid address record.'); }
    const key = ip(address).key;
    if (!unique.has(key)) {
      unique.set(key, address);
      if (unique.size > maximum) fail('RESOURCE_LIMIT', 'Native response address limit exceeded.');
    }
  }
  return [...unique.values()];
}

/** @param {string|DomainDataReference} value @param {DataExecutionContext} context @returns {string} */
function resolveDomainReference(value, context) {
  if (typeof value === 'string') return value;
  const questions = value.from === 'query.name' ? context.view.query?.questions : context.view.original?.questions;
  const raw = questions?.[0]?.name;
  if (typeof raw !== 'string' || !raw) fail('DATA_VALUE_UNAVAILABLE', 'The referenced DNS name is unavailable.');
  try { return normalizeDomain(raw); }
  catch { fail('DATA_VALUE_INVALID', 'The referenced DNS name is invalid.'); }
}

/** @param {string|IpDataReference} value @param {DataExecutionContext} context @returns {string} */
function resolveIpReference(value, context) {
  if (typeof value === 'string') return value;
  const raw = context.context?.client?.ip;
  if (typeof raw !== 'string' || !raw) fail('DATA_VALUE_UNAVAILABLE', 'The referenced client IP address is unavailable.');
  try { return canonicalAddress(raw); }
  catch { fail('DATA_VALUE_INVALID', 'The referenced client IP address is invalid.'); }
}
/** @param {unknown} value @param {NativeDataBudget} budget @returns {Promise<string>} */
async function digest(value, budget) {
  const hash = await budget.run(() => crypto.subtle.digest('SHA-256', encoder.encode(JSON.stringify(value))));
  return Array.from(new Uint8Array(hash), item => item.toString(16).padStart(2, '0')).join('');
}
/** @param {string} prefix @param {string} identity @returns {string} */
function cacheKey(prefix, identity) { return prefix + identity; }
/** @param {'ip'|'domain'} type @param {string} listName @param {ListDefinition} definition @param {DataLimits} limits @returns {unknown[]} */
function listIdentity(type, listName, definition, limits) {
  return ['native-data-v1', type, listName, definition, limits.maxIpListEntries, limits.maxIpListBytes, limits.maxIpListStateBytes, limits.maxDomainListEntries, limits.maxDomainListBytes, limits.maxDomainListStateBytes];
}
/** @param {ListIndex} snapshot @returns {number} */
function snapshotSize(snapshot) { return snapshot.bytes; }
/** @param {string} key @param {number} now @returns {MemoryListEntry | undefined} */
function memoryGet(key, now) {
  const item = MEMORY.get(key);
  if (!item) return undefined;
  if (item.expiresAt <= now) { MEMORY.delete(key); return undefined; }
  MEMORY.delete(key); MEMORY.set(key, item);
  return item;
}
/** @param {string} key @param {LoadedSnapshot} loaded @param {DataLimits} limits */
function memoryPut(key, loaded, limits) {
  const size = snapshotSize(loaded.snapshot);
  if (size > limits.maxDataCacheBytes) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  if (MEMORY.has(key)) MEMORY.delete(key);
  while (MEMORY.size >= limits.maxDataCacheStates || [...MEMORY.values()].reduce((sum, item) => sum + item.size, 0) + size > limits.maxDataCacheBytes) {
    const oldest = MEMORY.keys().next().value;
    if (oldest === undefined) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
    MEMORY.delete(oldest);
  }
  MEMORY.set(key, { ...loaded, size });
}
/** @param {'ip'|'domain'} type @param {ListIndex} snapshot @param {number} sourceBytes @param {number} storedAt */
function cacheRepresentation(type, snapshot, sourceBytes, storedAt) {
  if (type === 'ip') return { ...exportSnapshot(/** @type {IpListIndex} */ (snapshot), sourceBytes), storedAt, type };
  return { version: 1, storedAt, type, entries: /** @type {DomainListIndex} */ (snapshot).exportEntries() };
}
/** @param {unknown} value @param {'ip'|'domain'} type @param {RemoteList} definition @param {DataLimits} limits @param {number} now @returns {LoadedSnapshot | undefined} */
function restoreCache(value, type, definition, limits, now) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const cached = /** @type {Record<string, unknown>} */ (value);
  if (cached.version !== 1 || cached.type !== type || typeof cached.storedAt !== 'number' || !Number.isSafeInteger(cached.storedAt) || cached.storedAt > now) return undefined;
  const storedAt = cached.storedAt;
  const expiresAt = storedAt + definition.cacheTtl * 1000;
  if (expiresAt <= now) return undefined;
  if (type === 'domain') {
    if (!Array.isArray(cached.entries) || cached.entries.length > limits.maxDomainListEntries) return undefined;
    const entries = /** @type {unknown[]} */ (cached.entries);
    try { return { snapshot: compileDomains(entries, limits.maxDomainListEntries, limits.maxDomainListStateBytes), sourceBytes: Math.max(1, encoder.encode(JSON.stringify(entries)).byteLength), storedAt, expiresAt }; }
    catch { return undefined; }
  }
  if (typeof cached.entries !== 'number' || typeof cached.sourceBytes !== 'number' || !Array.isArray(cached.ranges)) return undefined;
  try {
    const snapshot = restoreSnapshot({ version: 1, entries: cached.entries, sourceBytes: cached.sourceBytes, ranges: cached.ranges }, limits.maxIpListEntries, limits.maxIpListBytes, limits.maxIpListStateBytes);
    return { snapshot, sourceBytes: cached.sourceBytes, storedAt, expiresAt };
  } catch { return undefined; }
}
/** @param {string} identity @param {'ip'|'domain'} type @param {RemoteList} definition @param {DataPlatform} platform @param {NativeDataBudget} budget @param {DataLimits} limits @param {number} now @returns {Promise<LoadedSnapshot | undefined>} */
async function cachedSnapshot(identity, type, definition, platform, budget, limits, now) {
  const key = cacheKey(DATA_CACHE_PREFIX, identity);
  try {
    const bytes = await budget.run(() => platform.cache.get(key, limits.maxDataCacheBytes, budget.signal));
    budget.check();
    if (!bytes || bytes.byteLength > limits.maxDataCacheBytes) return undefined;
    const raw = JSON.parse(decoder.decode(asBytes(bytes)));
    return restoreCache(raw, type, definition, limits, now);
  } catch {
    budget.check();
    return undefined;
  }
}
/** @param {string} identity @param {'ip'|'domain'} type @param {RemoteList} definition @param {ListIndex} snapshot @param {number} sourceBytes @param {number} storedAt @param {DataPlatform} platform @param {NativeDataBudget} budget @param {DataLimits} limits */
async function writeSnapshotCache(identity, type, definition, snapshot, sourceBytes, storedAt, platform, budget, limits) {
  if (definition.cacheTtl <= 0) return;
  const payload = encoder.encode(JSON.stringify(cacheRepresentation(type, snapshot, sourceBytes, storedAt)));
  if (payload.byteLength > limits.maxDataCacheBytes) return;
  try { await budget.run(() => platform.cache.put(cacheKey(DATA_CACHE_PREFIX, identity), payload, definition.cacheTtl, budget.signal)); }
  catch { budget.check(); }
}
/** @param {Extract<CompiledDataAction,{operation:'loadList'}>} plan @param {DataExecutionContext} context @returns {Promise<DataOperationResult>} */
async function loadList(plan, context) {
  const state = requireState(plan.prepared), type = plan.input.type, listName = plan.input.name;
  const definition = lookupDefinition(state, type, listName);
  if (definition.kind === 'inline' || definition.kind === 'embedded') return Object.freeze({ value: Object.freeze({ name: listName, type, entries: definition.index.entries }) });
  const { platform, budget } = context;
  const now = platform.clock.now();
  const identity = await digest(listIdentity(type, listName, definition, state.limits), budget);
  const key = `${type}:${listName}:${identity}`;
  /** @type {LoadedSnapshot|undefined} */
  let loaded = memoryGet(key, now);
  if (!loaded) {
    loaded = await cachedSnapshot(identity, type, definition, platform, budget, state.limits, now);
    if (loaded) memoryPut(key, loaded, state.limits);
  }
  if (!loaded) {
    const child = budget.child(definition.timeoutMs);
    let response;
    try {
      const request = new Request(definition.url, { method: 'GET', headers: { Accept: definition.format === 'json' ? 'application/json' : 'text/plain' }, redirect: 'manual', cache: 'no-store', signal: child.signal });
      response = await child.run(() => platform.network.fetch(request, child.signal));
      if (!response?.ok || response.redirected || (response.status >= 300 && response.status < 400)) fail('DATA_SOURCE_FAILED', 'The configured Native data source is unavailable.');
      if (!mediaMatches(response, definition.format)) fail('DATA_SOURCE_INVALID', 'The configured Native data response has an invalid media type.');
      const bytes = await boundedBody(response, definition.maxBytes, child);
      const snapshot = parseList(bytes, type, definition.format, state.limits);
      child.check();
      const storedAt = platform.clock.now();
      loaded = { snapshot, sourceBytes: bytes.byteLength, storedAt, expiresAt: storedAt + definition.cacheTtl * 1000 };
      memoryPut(key, loaded, state.limits);
      await writeSnapshotCache(identity, type, definition, snapshot, bytes.byteLength, storedAt, platform, child, state.limits);
    } catch (error) {
      if (error instanceof NativeDataError) throw error;
      child.check();
      fail(type === 'ip' ? 'IP_LIST_UNAVAILABLE' : 'DOMAIN_LIST_UNAVAILABLE', `Configured ${type} list is unavailable.`);
    } finally {
      if (response?.body && !response.bodyUsed) cancelBody(response.body);
      child.dispose();
    }
  }
  return Object.freeze({ value: Object.freeze({ name: listName, type, entries: loaded.snapshot.entries }) });
}
/** @param {unknown} value @param {readonly string[]} path @returns {{found:false}|{found:true,value:unknown}} */
function ownPath(value, path) {
  let current = value;
  for (const segment of path) {
    if (!current || typeof current !== 'object' || !Object.hasOwn(current, segment)) return { found: false };
    current = /** @type {Record<string,unknown>} */ (current)[segment];
  }
  return { found: true, value: current };
}
/** @param {unknown} value @param {string} requestedKey @param {AddressSource} source @returns {Readonly<Record<string,unknown>>} */
function mapAttribution(value, requestedKey, source) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('ADDRESS_SOURCE_INVALID', 'The address attribution response is invalid.');
  const ipPath = source.fields.ip;
  if (!ipPath) fail('ADDRESS_SOURCE_INVALID', 'The configured address source has no IP field mapping.');
  const rawIp = ownPath(value, ipPath);
  if (!rawIp.found || typeof rawIp.value !== 'string') fail('ADDRESS_SOURCE_INVALID', 'The address attribution response is invalid.');
  let parsed;
  try { parsed = ip(rawIp.value); }
  catch { fail('ADDRESS_SOURCE_INVALID', 'The address attribution response is invalid.'); }
  if (parsed.key !== ip(requestedKey).key) fail('ADDRESS_SOURCE_INVALID', 'The address attribution response does not match the requested address.');
  /** @type {Record<string,unknown>} */
  const attributes = { ip: canonicalAddress(rawIp.value) };
  for (const field of ['asn', 'country', 'region', 'city']) {
    const path = source.fields[field];
    if (!path) continue;
    const selected = ownPath(value, path);
    if (!selected.found) continue;
    if (field === 'asn') {
      if (typeof selected.value !== 'number' || !Number.isInteger(selected.value) || selected.value < 0 || selected.value > 0xffffffff) fail('ADDRESS_SOURCE_INVALID', 'The address attribution response is invalid.');
    } else if (typeof selected.value !== 'string' || !selected.value || selected.value.length > 128 || /[\x00-\x1f\x7f]/.test(selected.value)) fail('ADDRESS_SOURCE_INVALID', 'The address attribution response is invalid.');
    attributes[field] = selected.value;
  }
  return Object.freeze(attributes);
}
/** @param {DataView} view @returns {string[]} */
function responseAddresses(view) {
  const response = view?.response;
  if (!response || typeof response !== 'object') fail('NO_RESPONSE', 'Address attribution requires an existing DNS response.');
  const unique = new Map();
  for (const section of [response.answers, response.authority, response.additional]) {
    if (!Array.isArray(section)) continue;
    for (const record of section) {
      const item = record && typeof record === 'object' && !Array.isArray(record) ? /** @type {Record<string,unknown>} */ (record) : undefined;
      const rawRdata = item?.rdata;
      if (!rawRdata || typeof rawRdata !== 'object' || Array.isArray(rawRdata)) continue;
      const rdata = /** @type {Record<string,unknown>} */ (rawRdata);
      const rawAddress = Object.hasOwn(rdata, 'A') ? rdata.A : Object.hasOwn(rdata, 'Aaaa') ? rdata.Aaaa : undefined;
      if (!rawAddress || typeof rawAddress !== 'object' || Array.isArray(rawAddress)) continue;
      const address = /** @type {Record<string,unknown>} */ (rawAddress).addr;
      if (typeof address !== 'string') continue;
      try { const canonical = canonicalAddress(address); unique.set(ip(canonical).key, canonical); }
      catch { fail('ADDRESS_SOURCE_INVALID', 'The DNS response contains an invalid address.'); }
    }
  }
  return [...unique.values()];
}
/** @param {AddressSource} source @param {string} address @param {DataLimits} limits @returns {unknown[]} */
function attributionIdentity(source, address, limits) { return ['native-attribution-v1', source, ip(address).key, limits.maxAttributionBytes, limits.attributionTimeoutMs]; }
/** @param {string} identity @param {number} storedAt @param {number} _ttl @returns {Readonly<Record<string,unknown>>|undefined} */
function attrMemoryGet(identity, storedAt, _ttl) {
  const value = ATTRIBUTION_MEMORY.get(identity);
  if (!value) return undefined;
  if (value.expiresAt <= storedAt) { ATTRIBUTION_MEMORY.delete(identity); return undefined; }
  ATTRIBUTION_MEMORY.delete(identity); ATTRIBUTION_MEMORY.set(identity, value);
  return value.attributes;
}
/** @param {string} identity @param {Readonly<Record<string,unknown>>} attributes @param {number} storedAt @param {number} ttl @param {DataLimits} limits */
function attrMemoryPut(identity, attributes, storedAt, ttl, limits) {
  const bytes = encoder.encode(JSON.stringify(attributes)).byteLength + 256;
  if (bytes > limits.maxDataCacheBytes) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  if (ATTRIBUTION_MEMORY.has(identity)) ATTRIBUTION_MEMORY.delete(identity);
  while (ATTRIBUTION_MEMORY.size >= limits.maxDataCacheStates || [...ATTRIBUTION_MEMORY.values()].reduce((sum, value) => sum + value.bytes, 0) + bytes > limits.maxDataCacheBytes) {
    const oldest = ATTRIBUTION_MEMORY.keys().next().value;
    if (oldest === undefined) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
    ATTRIBUTION_MEMORY.delete(oldest);
  }
  ATTRIBUTION_MEMORY.set(identity, { attributes, bytes, expiresAt: storedAt + ttl * 1000 });
}
/** @param {NativeDataBudget} budget @returns {never} */
function cacheFailure(budget) {
  budget.check();
  fail('CACHE_FAILED', 'Native data cache operation failed.');
}
/** @param {Extract<CompiledDataAction,{operation:'enrichAddress'}>} plan @param {DataExecutionContext} context @returns {Promise<DataOperationResult>} */
async function enrichAddress(plan, context) {
  const state = requireState(plan.prepared), source = state.addressSources.get(plan.input.source);
  if (!source) fail('ADDRESS_SOURCE_UNAVAILABLE', 'Configured address source is unavailable.');
  const requested = plan.input.requested ?? responseAddresses(context.view);
  if (requested.length > state.limits.maxAttributionAddresses) fail('RESOURCE_LIMIT', 'Native data resource limit exceeded.');
  /** @type {Record<string,Readonly<Record<string,unknown>>>} */
  const addresses = Object.create(null);
  for (const address of requested) {
    context.budget.check();
    const parsed = ip(address), identity = await digest(attributionIdentity(source, address, state.limits), context.budget);
    const now = context.platform.clock.now();
    let attributes = source.cacheTtl ? attrMemoryGet(identity, now, source.cacheTtl) : undefined;
    if (!attributes && source.cacheTtl) {
      const key = cacheKey(ATTR_CACHE_PREFIX, identity);
      let bytes;
      try { bytes = await context.budget.run(() => context.platform.cache.get(key, state.limits.maxAttributionBytes, context.budget.signal)); }
      catch { cacheFailure(context.budget); }
      if (bytes !== undefined) {
        try {
          if (!(bytes instanceof Uint8Array) || bytes.byteLength > state.limits.maxAttributionBytes) throw new TypeError('Invalid cached attribution bytes.');
          const cached = object(JSON.parse(decoder.decode(bytes)), 'Invalid cached attribution entry.');
          if (Object.keys(cached).sort().join(',') !== 'address,attributes,ip,storedAt,validFor' ||
            typeof cached.storedAt !== 'number' || !Number.isSafeInteger(cached.storedAt) || cached.storedAt < 0 || cached.storedAt > now ||
            typeof cached.validFor !== 'number' || !Number.isSafeInteger(cached.validFor) || cached.validFor < 1 || cached.validFor > 86400 ||
            cached.address !== parsed.key || typeof cached.ip !== 'string' || ip(cached.ip).key !== parsed.key) throw new TypeError('Invalid cached attribution entry.');
          const elapsed = Math.max(0, Math.floor((now - cached.storedAt) / 1000));
          if (elapsed < Math.min(cached.validFor, source.cacheTtl)) attributes = cloneAttributes({ ip: cached.ip, ...object(cached.attributes, 'Invalid cached attribution attributes.') });
        } catch { cacheFailure(context.budget); }
      }
    }
    if (!attributes) {
      const child = context.budget.child(source.timeoutMs);
      let response;
      let responseReceivedAt = 0;
      try {
        const url = new URL(source.url);
        for (const [key, value] of Object.entries(source.params)) url.searchParams.set(key, value);
        url.searchParams.set(source.ipParam, address);
        const request = new Request(url, { method: 'GET', headers: { Accept: 'application/json' }, redirect: 'manual', cache: 'no-store', signal: child.signal });
        response = await child.run(() => context.platform.network.fetch(request, child.signal));
        responseReceivedAt = context.platform.clock.now();
        if (!response?.ok || response.redirected || (response.status >= 300 && response.status < 400)) fail('ADDRESS_SOURCE_FAILED', 'The address attribution source is unavailable.');
        if (response.headers.get('content-type') === null || !mediaMatches(response, 'json')) fail('ADDRESS_SOURCE_INVALID', 'The address attribution response has an invalid media type.');
        const freshness = httpFreshness(response.headers, responseReceivedAt);
        const lifetime = source.cacheTtl > 0 ? Math.min(source.cacheTtl - freshness.age, freshness.maxTtl) : 0;
        const body = await boundedBody(response, source.maxBytes, child);
        let json;
        try { json = JSON.parse(decoder.decode(body)); }
        catch { fail('ADDRESS_SOURCE_INVALID', 'The address attribution response is invalid.'); }
        attributes = mapAttribution(json, address, source);
        child.check();
        if (lifetime > 0) {
          const writtenAt = context.platform.clock.now();
          const remaining = lifetime - Math.max(0, Math.floor((writtenAt - responseReceivedAt) / 1000));
          if (remaining > 0) {
            const payload = encoder.encode(JSON.stringify({ storedAt: responseReceivedAt, validFor: lifetime, address: parsed.key, ip: attributes.ip, attributes: Object.fromEntries(Object.entries(attributes).filter(([key]) => key !== 'ip')) }));
            try { await child.run(() => context.platform.cache.put(cacheKey(ATTR_CACHE_PREFIX, identity), payload, remaining, child.signal)); }
            catch { cacheFailure(child); }
            attrMemoryPut(identity, attributes, responseReceivedAt, lifetime, state.limits);
          }
        }
      } catch (error) {
        if (error instanceof NativeDataError) throw error;
        child.check();
        fail('ADDRESS_SOURCE_FAILED', 'The address attribution source is unavailable.');
      } finally {
        if (response?.body && !response.bodyUsed) cancelBody(response.body);
        child.dispose();
      }
    }
    addresses[address] = attributes;
  }
  return Object.freeze({ value: Object.freeze({ addresses: Object.freeze(addresses) }) });
}
/** Execute one explicitly selected Native data operation without committing session state.
 * @param {CompiledDataAction} plan @param {DataExecutionContext} context @returns {Promise<DataOperationResult>}
 */
export async function executeDataAction(plan, context) {
  if (!plan || typeof plan !== 'object' || !['loadList', 'matchDomain', 'matchIp', 'enrichAddress'].includes(plan.operation)) fail('DATA_ACTION_INVALID', 'Invalid compiled Native data operation.');
  context.budget.check();
  if (plan.operation === 'matchDomain' || plan.operation === 'matchIp') return membership(plan, context);
  if (plan.operation === 'loadList') return loadList(plan, context);
  return enrichAddress(plan, context);
}
/** @param {unknown} value @returns {Readonly<Record<string,unknown>>} */
function cloneAttributes(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) fail('DATA_PROJECTION_INVALID', 'Native data projection must contain plain attributes.');
  const source = /** @type {Record<string,unknown>} */ (value);
  const allowed = ['ip', 'asn', 'country', 'region', 'city'];
  if (Object.keys(source).some(key => !allowed.includes(key))) fail('DATA_PROJECTION_INVALID', 'Native data projection contains unsupported attributes.');
  const out = Object.create(null);
  for (const key of allowed) {
    if (!Object.hasOwn(source, key)) continue;
    const item = source[key];
    if (key === 'ip') {
      try { out.ip = canonicalAddress(item); }
      catch { fail('DATA_PROJECTION_INVALID', 'Native data projection contains an invalid address.'); }
    } else if (key === 'asn') {
      if (typeof item !== 'number' || !Number.isInteger(item) || item < 0 || item > 0xffffffff) fail('DATA_PROJECTION_INVALID', 'Native data projection contains invalid attributes.');
      out.asn = item;
    } else {
      if (typeof item !== 'string' || !item || item.length > 128 || /[\x00-\x1f\x7f]/.test(item)) fail('DATA_PROJECTION_INVALID', 'Native data projection contains invalid attributes.');
      out[key] = item;
    }
  }
  return Object.freeze(out);
}
/** Build the CEL-safe, read-only client/edge/enrichment projection; it exposes no list indexes or remote definitions.
 * @param {unknown} [value] @param {PreparedData} [_prepared] @returns {DataProjection}
 */
export function createDataProjection(value = {}, _prepared) {
  const input = object(value, 'Native data projection must be an object.');
  if (Object.keys(input).some(key => !['client', 'edge', 'addresses'].includes(key))) fail('DATA_PROJECTION_INVALID', 'Native data projection contains unsupported fields.');
  const client = cloneAttributes(input.client ?? {});
  const edgeInput = object(input.edge ?? {});
  if (Object.keys(edgeInput).some(key => !['colo'].includes(key))) fail('DATA_PROJECTION_INVALID', 'Native edge projection contains unsupported fields.');
  if (edgeInput.colo !== undefined && (typeof edgeInput.colo !== 'string' || !/^[A-Z]{3}$/.test(edgeInput.colo))) fail('DATA_PROJECTION_INVALID', 'Native edge location is invalid.');
  const edge = Object.freeze(edgeInput.colo === undefined ? {} : { colo: edgeInput.colo });
  const rawAddresses = object(input.addresses ?? {});
  /** @type {Record<string,Readonly<Record<string,unknown>>>} */
  const addresses = Object.create(null);
  for (const [rawIp, attrs] of Object.entries(rawAddresses)) {
    let key;
    try { key = ip(rawIp).key; }
    catch { fail('DATA_PROJECTION_INVALID', 'Native data projection contains an invalid address.'); }
    const normalized = canonicalAddress(rawIp);
    if (Object.hasOwn(addresses, normalized)) fail('DATA_PROJECTION_INVALID', 'Native data projection contains duplicate addresses.');
    const addressAttributes = cloneAttributes(attrs);
    if (!Object.hasOwn(addressAttributes, 'ip') || ip(addressAttributes.ip).key !== key) fail('DATA_PROJECTION_INVALID', 'Address attributes do not match their response address.');
    addresses[normalized] = addressAttributes;
  }
  return Object.freeze({ client, edge, addresses: Object.freeze(addresses) });
}
