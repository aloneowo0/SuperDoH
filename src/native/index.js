import { libraries, libraryOperations, libraryServices, libraryResources } from '../generated/libraries.js';
import { loadLimits, within } from '../rules/limits.js';
import { createNativeBudget } from './budget.js';
import { createIsolatedPorts } from '../platform/ports.js';
import { compileCondition } from './conditions.js';
import { RuleError, createReporter, normalizeFailure } from '../rules/errors.js';
import { configureDataResources, compileDataAction, executeDataAction, preflightDataAction } from './data/index.js';

const resultName = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const referencePath = /^results\.([A-Za-z][A-Za-z0-9_-]{0,63})(?:\.([A-Za-z][A-Za-z0-9_-]{0,63}))*$/;
const reservedNames = new Set(['input', 'results', 'lastAction', 'query', 'original', 'response', 'item', 'client', 'edge', '__proto__', 'prototype', 'constructor', 'toString', 'valueOf']);

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}
/** Validate and collect result references from JSON-like operation input. @param {unknown} value @param {Set<string>} visible */
function validateResultReferences(value, visible) {
  if (!value || typeof value !== 'object') return;
  if (Array.isArray(value)) { for (const item of value) validateResultReferences(item, visible); return; }
  const object = /** @type {Record<string, unknown>} */ (value);
  if (Object.hasOwn(object, 'ref')) {
    if (!isPlainObject(value) || Object.keys(object).length !== 1 || typeof object.ref !== 'string') throw new TypeError('Invalid Native result reference.');
    const match = referencePath.exec(object.ref);
    if (!match || !visible.has(match[1]) || object.ref.split('.').some(part => ['__proto__', 'prototype', 'constructor'].includes(part))) throw new TypeError('Invalid or unavailable Native result reference.');
    return;
  }
  for (const child of Object.values(object)) validateResultReferences(child, visible);
}
/** @param {unknown} value @returns {boolean} */
function containsResultReference(value) {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(containsResultReference);
  const object = /** @type {Record<string, unknown>} */ (value);
  if (Object.hasOwn(object, 'ref')) return true;
  return Object.values(object).some(containsResultReference);
}
/** @param {unknown} value @param {Map<string, unknown>} scope @returns {unknown} */
function resolveResultReferences(value, scope) {
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(item => resolveResultReferences(item, scope));
  const object = /** @type {Record<string, unknown>} */ (value);
  if (Object.hasOwn(object, 'ref')) {
    if (!isPlainObject(value) || Object.keys(object).length !== 1 || typeof object.ref !== 'string') throw new TypeError('Invalid Native result reference.');
    const match = referencePath.exec(object.ref);
    if (!match) throw new TypeError('Invalid Native result reference.');
    let resolved = scope.get(match[1]);
    if (resolved === undefined) throw new RuleError('NATIVE_RESULT_MISSING', 'A required Native result is unavailable.');
    const segments = object.ref.split('.').slice(2);
    for (const segment of segments) {
      if (!isPlainObject(resolved) || !Object.hasOwn(resolved, segment)) throw new RuleError('NATIVE_RESULT_MISSING', 'A required Native result is unavailable.');
      resolved = /** @type {Record<string, unknown>} */ (resolved)[segment];
    }
    return resolved;
  }
  return Object.fromEntries(Object.entries(object).map(([key, child]) => [key, resolveResultReferences(child, scope)]));
}
/** Clone an OperationResult value into bounded immutable JSON data. @param {unknown} value @param {number} maximumBytes @returns {unknown} */
function immutableResult(value, maximumBytes) {
  const encoder = new TextEncoder();
  const active = new WeakSet();
  const maximumNodes = Math.max(1, Math.min(8192, maximumBytes));
  let nodes = 0, estimatedBytes = 0;
  const debit = (/** @type {number} */ bytes) => {
    estimatedBytes += bytes;
    if (estimatedBytes > maximumBytes) throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
  };
  const stringBytes = (/** @type {string} */ text) => {
    if (text.length > maximumBytes) throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
    return encoder.encode(JSON.stringify(text)).byteLength;
  };
  const copy = (/** @type {unknown} */ input, /** @type {number} */ depth) => {
    nodes += 1;
    if (nodes > maximumNodes || depth > 64) throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
    if (input === null || typeof input === 'boolean') { debit(input === null ? 4 : 5); return input; }
    if (typeof input === 'string') { debit(stringBytes(input)); return input; }
    if (typeof input === 'number' && Number.isFinite(input)) { debit(24); return input; }
    if (!isPlainObject(input)) throw new TypeError('Native result values must be JSON scalars or plain objects.');
    if (active.has(input)) throw new TypeError('Native result values cannot contain cycles.');
    active.add(input);
    const output = {};
    let count = 0;
    for (const key in input) {
      if (!Object.hasOwn(input, key)) continue;
      count += 1;
      if (count > maximumNodes) throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
      if (['__proto__', 'constructor', 'prototype'].includes(key)) throw new TypeError('Native result contains an invalid key.');
      const descriptor = Object.getOwnPropertyDescriptor(input, key);
      if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) throw new TypeError('Native result properties must be enumerable data values.');
      debit(stringBytes(key) + 2);
      Object.defineProperty(output, key, { value: copy(descriptor.value, depth + 1), enumerable: true, configurable: false, writable: false });
    }
    active.delete(input);
    debit(2);
    return Object.freeze(output);
  };
  const result = copy(value, 0);
  const encoded = JSON.stringify(result);
  if (encoded === undefined || encoder.encode(encoded).byteLength > maximumBytes) throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
  return result;
}
/** @param {unknown} error */
function actionCode(error) { return normalizeFailure(error).code; }
/** @param {unknown} input @returns {import('../../lib/library-protocol.js').RequestContext} */
function normalizeRequestContext(input) {
  if (input === undefined) return Object.freeze({});
  const rawContext = /** @type {Record<string, unknown>} */ (input);
  if (!isPlainObject(input) || Object.keys(rawContext).some(key => !['client', 'edge'].includes(key))) throw new TypeError('Invalid trusted request context.');
  const normalize = (/** @type {unknown} */ source, /** @type {string[]} */ allowed) => {
    if (source === undefined) return undefined;
    if (!isPlainObject(source) || Object.keys(source).some(key => !allowed.includes(key))) throw new TypeError('Invalid trusted request context.');
    const result = {};
    for (const [key, value] of Object.entries(/** @type {Record<string, unknown>} */ (source))) {
      if (key === 'asn') { if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0 || value > 0xffffffff) throw new TypeError('Invalid trusted request context.'); }
      else if (typeof value !== 'string' || value.length === 0 || value.length > 128 || /[\x00-\x1f\x7f]/.test(value)) throw new TypeError('Invalid trusted request context.');
      Object.defineProperty(result, key, { value, enumerable: true, configurable: false, writable: false });
    }
    return Object.freeze(result);
  };
  const normalized = {};
  const client = normalize(rawContext.client, ['ip', 'asn', 'country', 'region', 'city']);
  const edge = normalize(rawContext.edge, ['colo']);
  if (client) Object.defineProperty(normalized, 'client', { value: client, enumerable: true });
  if (edge) Object.defineProperty(normalized, 'edge', { value: edge, enumerable: true });
  return Object.freeze(normalized);
}

/** @param {unknown} value @param {string[]} allowed */
function exactFields(value, allowed) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !allowed.includes(key))) throw new TypeError('Invalid or unsupported Native configuration.');
  return /** @type {Record<string, unknown>} */ (value);
}
/** Session adapters must return a frozen view whose nested values are immutable snapshots. @param {unknown} value */
function readonly(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) throw new TypeError('Session adapter returned a mutable view.');
  return value;
}
/** @param {string} libraryId @param {string} version @param {{libraries: Map<string, unknown>; libraryOperations: Map<string, readonly string[]>; libraryServices: Map<string, readonly string[]>; libraryResources: Map<string, readonly string[]>}} registry */
function checkDependency(libraryId, version, registry) {
  const implementation = /** @type {import('../../lib/library-protocol.js').LibraryDefinition | undefined} */ (registry.libraries.get(libraryId));
  if (!implementation || implementation.version !== version) throw new TypeError(`Invalid declared library dependency ${libraryId}@${version}.`);
  return implementation;
}
/** @param {import('../../lib/library-protocol.js').RequestLimits} limits @param {import('./budget.js').NativeBudget} budget */
function createPredicatePort(limits, budget) {
  const compile = (/** @type {string} */ source) => compileCondition(source, limits);
  return Object.freeze({
    compile,
    evaluate(/** @type {unknown} */ rawPlan, /** @type {{input: Record<string, unknown>}} */ bindings) {
      const plan = /** @type {ReturnType<typeof compileCondition>} */ (rawPlan);
      const result = plan.evaluate(/** @type {Parameters<ReturnType<typeof compileCondition>['evaluate']>[0]} */ (bindings), { spendWork: amount => budget.spendWork(amount) });
      if (typeof result !== 'boolean') throw new TypeError('Condition result must be boolean.');
      return result;
    },
  });
}
/**
 * Generic sequential dispatcher. DNS representation and wire handling are delegated to the application session adapter.
 * @param {Uint8Array} input
 * @param {unknown} configuration
 * @param {{session: import('../../lib/library-protocol.js').SessionAdapter; ports?: import('../../lib/platform-ports.js').PlatformPorts; limits?: unknown; signal?: AbortSignal; context?: import('../../lib/library-protocol.js').RequestContext; requestId?: string; onEvent?: (event: import('../rules/types.js').FailureEvent) => void; registry?: {libraries: Map<string, unknown>; libraryOperations: Map<string, readonly string[]>; libraryServices: Map<string, readonly string[]>; libraryResources: Map<string, readonly string[]>}; embedded?: {domainLists?: unknown; ipLists?: unknown}; bindings?: Record<string, string>}} options
 */
export async function executeNative(input, configuration, options) {
  const registry = options.registry ?? { libraries, libraryOperations, libraryServices, libraryResources };
  const requestContext = normalizeRequestContext(options.context);
  const report = createReporter({ requestId: options.requestId, onEvent: options.onEvent, context: requestContext, signal: options.signal });
  const ports = options.ports ?? createIsolatedPorts();
  const limits = loadLimits(options.limits);
  const budget = createNativeBudget(limits.maxExecutionTimeMs, ports.clock, ports.network, options.signal, limits.maxNetworkRequests, limits.maxWork);
  /** @type {import('../../lib/platform-ports.js').NetworkPort} */
  const controlledNetwork = Object.freeze({
    async fetch(/** @type {Request} */ request, /** @type {AbortSignal} */ signal) {
      budget.spendNetwork();
      if (!(signal instanceof AbortSignal)) throw new TypeError('Network operation requires an abort signal.');
      const networkSignal = signal === budget.signal ? signal : AbortSignal.any([signal, budget.signal]);
      const pending = Promise.resolve().then(() => ports.network.fetch(request, networkSignal));
      pending.then(response => { if (networkSignal.aborted && response) { try { void response.body?.cancel().catch(() => {}); } catch { /* Best-effort cleanup for a late response. */ } } }, () => {});
      return budget.run(() => pending);
    },
    queryTcp(/** @type {unknown} */ target, /** @type {Uint8Array} */ query, /** @type {number} */ maximumBytes, /** @type {import('../../lib/platform-ports.js').RequestBudget} */ requestBudget) {
      budget.spendNetwork();
      const makeGuardedBudget = (/** @type {import('../../lib/platform-ports.js').RequestBudget} */ source) => {
        if (!source || !(source.signal instanceof AbortSignal) || typeof source.check !== 'function' || typeof source.run !== 'function' || typeof source.dispose !== 'function' || typeof source.child !== 'function' || typeof source.spendNetwork !== 'function' || typeof source.spendWork !== 'function') throw new TypeError('TCP operations require a valid request budget.');
        const signal = source.signal === budget.signal ? source.signal : AbortSignal.any([source.signal, budget.signal]);
        return /** @type {import('../../lib/platform-ports.js').RequestBudget} */ (Object.freeze({
          signal,
          check() { budget.check(); source.check(); },
          run(/** @type {() => unknown | Promise<unknown>} */ callback) { return budget.run(() => source.run(callback)); },
          dispose() { source.dispose(); },
          child(/** @type {number} */ timeoutMs) { return makeGuardedBudget(source.child(timeoutMs)); },
          spendNetwork() { source.spendNetwork(); },
          spendWork(/** @type {number} */ amount = 1) { source.spendWork(amount); },
        }));
      };
      const guardedBudget = makeGuardedBudget(requestBudget);
      return guardedBudget.run(() => ports.network.queryTcp(target, query, maximumBytes, guardedBudget));
    },
    connect(/** @type {import('../../lib/platform-ports.js').SocketTarget} */ target, /** @type {import('../../lib/platform-ports.js').SocketConnectionOptions} */ connectionOptions = { secureTransport: 'off', allowHalfOpen: false }) {
      budget.spendNetwork();
      budget.check();
      if (!ports.network.connect) throw new TypeError('Network connect capability is not configured.');
      const socket = ports.network.connect(target, connectionOptions);
      let closed = false;
      const cleanup = () => budget.signal.removeEventListener('abort', abortSocket);
      const close = () => {
        if (closed) return Promise.resolve();
        closed = true; cleanup();
        try { return Promise.resolve(socket.close()).catch(() => {}); } catch { return Promise.resolve(); }
      };
      const abortSocket = () => { void close(); };
      budget.signal.addEventListener('abort', abortSocket, { once: true });
      if (budget.signal.aborted) abortSocket();
      const opened = Promise.resolve(socket.opened).catch(error => { void close(); throw error; });
      const socketClosed = Promise.resolve(socket.closed).finally(cleanup);
      void socketClosed.catch(() => {});
      return Object.freeze({ opened, closed: socketClosed, readable: socket.readable, writable: socket.writable, close });
    },
  });
  const mergeSignal = (/** @type {AbortSignal} */ signal) => {
    if (!(signal instanceof AbortSignal)) throw new TypeError('Platform operations require an abort signal.');
    return signal === budget.signal ? signal : AbortSignal.any([signal, budget.signal]);
  };
  /** @type {import('../../lib/platform-ports.js').CachePort} */
  const controlledCache = Object.freeze({
    get(/** @type {string} */ key, /** @type {number} */ maximumBytes, /** @type {AbortSignal} */ signal) { const combined = mergeSignal(signal); return budget.run(() => ports.cache.get(key, maximumBytes, combined)); },
    put(/** @type {string} */ key, /** @type {Uint8Array} */ value, /** @type {number} */ ttlSeconds, /** @type {AbortSignal} */ signal) { const combined = mergeSignal(signal); return budget.run(() => ports.cache.put(key, value, ttlSeconds, combined)); },
  });
  const controlledPorts = Object.freeze({ clock: ports.clock, network: controlledNetwork, cache: controlledCache });
  /** @type {RuleError | undefined} */
  let lastReported;
  /** @type {'preflight'|'execute'} */
  let phase = 'preflight';
  /** @type {number[]} */
  let preflightLocation = [];
  try {
    const config = exactFields(configuration, ['version', 'resources', 'steps']);
    const steps = config.steps;
    if (config.version !== 1 || !Array.isArray(steps) || steps.length === 0) throw new TypeError('Unsupported Native configuration version or steps.');
    within(new TextEncoder().encode(JSON.stringify(configuration)).byteLength, limits.maxConfigBytes);
    within(input.byteLength, limits.maxQueryBytes);
    within(steps.length, limits.maxActions);
    const rawResources = config.resources === undefined ? {} : config.resources;
    if (!rawResources || typeof rawResources !== 'object' || Array.isArray(rawResources)) throw new TypeError('Invalid Native resource configuration.');
    const libraryConfigs = new Map();
    const nativeConfig = Object.hasOwn(/** @type {Record<string, unknown>} */ (rawResources), 'native') ? /** @type {Record<string, unknown>} */ (rawResources).native : {};
    const nativeDataResources = configureDataResources(nativeConfig, {
      limits,
      embedded: {
        domainLists: /** @type {Record<string, unknown>} */ (options.embedded?.domainLists ?? Object.create(null)),
        ipLists: /** @type {Record<string, unknown>} */ (options.embedded?.ipLists ?? Object.create(null)),
      },
      bindings: options.bindings ?? {},
    });
    /** @param {string} id */
    const configureLibrary = id => {
      if (libraryConfigs.has(id)) return libraryConfigs.get(id);
      const library = /** @type {import('../../lib/library-protocol.js').LibraryDefinition | undefined} */ (registry.libraries.get(id));
      if (!library) throw new TypeError('Unknown Native resource library.');
      const declared = registry.libraryResources.get(id) ?? [];
      const raw = Object.hasOwn(/** @type {Record<string, unknown>} */ (rawResources), id) ? /** @type {Record<string, unknown>} */ (rawResources)[id] : {};
      if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(key => !declared.includes(key))) throw new TypeError('Invalid Native resource configuration.');
      if (typeof library.configure === 'function') {
        const prepared = library.configure(raw, { limits });
        libraryConfigs.set(id, prepared);
        return prepared;
      }
      if (Object.keys(raw).length) throw new TypeError('Library does not accept resource configuration.');
      libraryConfigs.set(id, undefined);
      return undefined;
    };
    /** @param {string} id @param {Set<string>} [seen] */
    const prepareLibrary = (id, seen = new Set()) => {
      if (seen.has(id)) throw new TypeError('Cyclic Native library dependency.');
      const library = /** @type {import('../../lib/library-protocol.js').LibraryDefinition | undefined} */ (registry.libraries.get(id));
      if (!library) throw new TypeError(`Unknown library: ${id}`);
      configureLibrary(id);
      const next = new Set(seen).add(id);
      for (const [dependencyId, version] of Object.entries(library.dependencies)) {
        checkDependency(dependencyId, version, registry);
        prepareLibrary(dependencyId, next);
      }
      return library;
    };
    for (const id of Object.keys(/** @type {Record<string, unknown>} */ (rawResources))) {
      if (id === 'native') continue;
      configureLibrary(id);
    }
    const state0 = await budget.run(() => options.session.initialize(input.slice(), { limits, signal: budget.signal, platform: controlledPorts }));
    const predicate = createPredicatePort(limits, budget);
    let totalSteps = 0;
    /** @param {unknown[]} rawSteps @param {Set<string>} inherited @param {number[]} parentPath @returns {{steps: any[]; definite: Set<string>; normalExit: boolean}} */
    const compileBlock = (rawSteps, inherited, parentPath) => {
      const visible = new Set(inherited);
      const definite = new Set(inherited);
      const output = [];
      let normalExit = true;
      for (let index = 0; index < rawSteps.length; index++) {
        totalSteps += 1;
        within(totalSteps, limits.maxActions);
        const location = [...parentPath, index];
        preflightLocation = location;
        const raw = rawSteps[index];
        if (isPlainObject(raw) && Object.hasOwn(raw, 'if')) {
          const branch = exactFields(raw, ['if', 'then', 'else', 'exports']);
          if (typeof branch.if !== 'string' || !Array.isArray(branch.then) || (Object.hasOwn(branch, 'else') && !Array.isArray(branch.else))) throw new TypeError('Invalid Native condition step.');
          const exports = branch.exports === undefined ? [] : branch.exports;
          if (!Array.isArray(exports) || new Set(exports).size !== exports.length || exports.some(name => typeof name !== 'string' || !resultName.test(name) || reservedNames.has(name) || visible.has(name))) throw new TypeError('Invalid Native branch exports.');
          const plan = predicate.compile(branch.if);
          for (const name of plan.resultReferences) if (!visible.has(name)) throw new TypeError('Condition references an unavailable Native result.');
          const thenBlock = compileBlock(branch.then, visible, [...location, 0]);
          const elseBlock = Object.hasOwn(branch, 'else') ? compileBlock(/** @type {unknown[]} */ (branch.else), visible, [...location, 1]) : { steps: [], definite: new Set(visible), normalExit: true };
          for (const name of exports) {
            if ((thenBlock.normalExit && !thenBlock.definite.has(name)) || (elseBlock.normalExit && !elseBlock.definite.has(name))) throw new TypeError('A Native branch export is not defined on every normal exit.');
          }
          if (thenBlock.normalExit || elseBlock.normalExit) for (const name of exports) { visible.add(name); definite.add(name); }
          output.push({ kind: 'if', plan, then: thenBlock.steps, otherwise: elseBlock.steps, exports, location });
          if (!thenBlock.normalExit && !elseBlock.normalExit) normalExit = false;
          continue;
        }
        const step = exactFields(raw, ['library', 'operation', 'data', 'input', 'as', 'onError', 'end']);
        if (Object.hasOwn(step, 'end')) {
          if (step.end !== 'return' || Object.keys(step).length !== 1) throw new TypeError('Invalid Native terminal step.');
          output.push({ kind: 'end', location });
          normalExit = false;
          continue;
        }
        if (Object.hasOwn(step, 'data')) {
          if (Object.hasOwn(step, 'library') || Object.hasOwn(step, 'operation') || typeof step.data !== 'string' || !Object.hasOwn(step, 'input') || (step.onError !== undefined && step.onError !== 'continue' && step.onError !== 'throw')) throw new TypeError('Invalid Native data call.');
          validateResultReferences(step.input, visible);
          const dynamicInput = containsResultReference(step.input);
          if (step.as !== undefined && (typeof step.as !== 'string' || !resultName.test(step.as) || reservedNames.has(step.as) || visible.has(step.as))) throw new TypeError('Invalid or duplicate Native result name.');
          const dataOperation = step.data;
          const validate = (/** @type {unknown} */ rawInput) => compileDataAction({ operation: dataOperation, input: rawInput }, nativeDataResources, { limits });
          let validatedInput;
          if (dynamicInput) {
            preflightDataAction(/** @type {'loadList'|'matchDomain'|'matchIp'|'enrichAddress'} */ (dataOperation), step.input, nativeDataResources, { limits });
            validatedInput = step.input;
          } else validatedInput = validate(step.input);
          if (step.as !== undefined) { visible.add(step.as); if (step.onError !== 'continue') definite.add(step.as); }
          output.push({ kind: 'call', execute: executeDataAction, validate, input: validatedInput, dynamicInput, library: { id: 'native', dependencies: {} }, operationName: dataOperation, libraryConfig: undefined, resolveResource: () => { throw new TypeError('Native data does not expose library resources.'); }, as: step.as, onError: step.onError ?? 'throw', location });
          continue;
        }
        if (typeof step.library !== 'string' || typeof step.operation !== 'string' || !Object.hasOwn(step, 'input') || (step.onError !== undefined && step.onError !== 'continue' && step.onError !== 'throw')) throw new TypeError('Invalid Native library call.');
        validateResultReferences(step.input, visible);
        const dynamicInput = containsResultReference(step.input);
        if (step.as !== undefined && (typeof step.as !== 'string' || !resultName.test(step.as) || reservedNames.has(step.as) || visible.has(step.as))) throw new TypeError('Invalid or duplicate Native result name.');
        if (step.as !== undefined) { visible.add(step.as); if (step.onError !== 'continue') definite.add(step.as); }
        const library = prepareLibrary(step.library);
        if (!registry.libraryOperations.get(step.library)?.includes(step.operation)) throw new TypeError('Unknown Native library operation.');
        const operation = library.operations[step.operation];
        if (!operation) throw new TypeError('Invalid Native library implementation.');
        const libraryConfig = configureLibrary(step.library);
        const resolveResource = (/** @type {string} */ providerId, /** @type {string} */ resourceName, /** @type {string} */ key) => {
          if (providerId !== step.library) {
            const version = library.dependencies[providerId];
            if (!version) throw new TypeError('Undeclared Native resource dependency.');
            checkDependency(providerId, version, registry);
          }
          if (!(registry.libraryResources.get(providerId) ?? []).includes(resourceName)) throw new TypeError('Undeclared Native resource.');
          const prepared = configureLibrary(providerId);
          if (!prepared || typeof prepared !== 'object' || !Object.hasOwn(prepared, resourceName)) throw new TypeError('Unknown Native resource.');
          const collection = /** @type {Record<string, unknown>} */ (prepared)[resourceName];
          if (!collection || typeof collection !== 'object' || !Object.hasOwn(collection, key)) throw new TypeError('Unknown Native resource reference.');
          return /** @type {Record<string, unknown>} */ (collection)[key];
        };
        const validationContext = { view: readonly(options.session.view(state0)), libraryConfig, predicate, limits, resolveResource };
        let validatedInput;
        if (dynamicInput) {
          if (typeof operation.preflight !== 'function') throw new TypeError('This Native operation does not support result references.');
          operation.preflight(step.input, validationContext);
          validatedInput = step.input;
        } else validatedInput = operation.validate(step.input, validationContext);
        output.push({ kind: 'call', execute: operation.execute, validate: operation.validate, input: validatedInput, dynamicInput, library, operationName: step.operation, libraryConfig, resolveResource, as: step.as, onError: step.onError ?? 'throw', location });
      }
      return { steps: output, definite, normalExit };
    };
    const compiled = compileBlock(/** @type {unknown[]} */ (steps), new Set(), []);
    phase = 'execute';

    /** @param {import('../../lib/library-protocol.js').LibraryDefinition} library @param {unknown} libraryConfig @param {unknown} view @param {unknown} transaction @returns {import('../../lib/library-protocol.js').OperationContext} */
    const operationContext = (library, libraryConfig, view, transaction) => {
      const serviceAccess = Object.create(null);
      for (const [id, version] of Object.entries(library.dependencies)) {
        const provider = checkDependency(id, version, registry);
        const providerContext = operationContext(provider, configureLibrary(id), view, transaction);
        const declaredServices = registry.libraryServices.get(id) ?? [];
        const methods = Object.create(null);
        for (const name of declaredServices) {
          const service = provider.services[name];
          if (typeof service !== 'function') throw new TypeError(`Missing declared internal service ${id}.${name}.`);
          methods[name] = (/** @type {unknown} */ serviceInput) => service(serviceInput, providerContext);
        }
        serviceAccess[id] = Object.freeze(methods);
      }
      const sessionOptions = { limits, signal: budget.signal, platform: controlledPorts };
      const prepare = options.session.prepareCandidate;
      /** @type {import('../../lib/library-protocol.js').OperationContext['prepareCandidate']} */
      const prepareCandidate = typeof prepare === 'function'
        ? (/** @type {unknown} */ candidate, /** @type {unknown} */ evidence) => budget.run(() => prepare.call(options.session, state, candidate, transaction, sessionOptions, evidence))
        : undefined;
      return Object.freeze({ view, libraryConfig, predicate, transaction, ...(prepareCandidate ? { prepareCandidate } : {}), platform: controlledPorts, signal: budget.signal, limits, budget, context: requestContext, services: Object.freeze(serviceAccess) });
    };
    let state = state0;
    /** @type {Readonly<{success: boolean; actionType: string; code?: string; location: Readonly<{steps: readonly number[]}>}> | undefined} */
    let lastAction;
    let totalResultBytes = 0;
    let fatalSharedResultLimit = false;
    const actionLocation = (/** @type {number[]} */ steps) => Object.freeze({ steps: Object.freeze(steps.slice(0, 32)) });
    const runBlock = async (/** @type {any[]} */ block, /** @type {Map<string, unknown>} */ scope) => {
      for (const step of block) {
        budget.check();
        if (step.kind === 'end') return true;
        if (step.kind === 'if') {
          if (typeof options.session.conditionView !== 'function') throw new TypeError('Session adapter does not provide a CEL condition view.');
          const sessionView = readonly(options.session.conditionView(state));
          const conditionInput = { .../** @type {Record<string, unknown>} */ (sessionView), results: Object.freeze(Object.fromEntries(scope)) };
          if (requestContext.client) Object.defineProperty(conditionInput, 'client', { value: requestContext.client, enumerable: true });
          if (requestContext.edge) Object.defineProperty(conditionInput, 'edge', { value: requestContext.edge, enumerable: true });
          if (lastAction) Object.defineProperty(conditionInput, 'lastAction', { value: Object.freeze({ success: lastAction.success, actionType: lastAction.actionType, ...(lastAction.code ? { code: lastAction.code } : {}) }), enumerable: true });
          /** @type {boolean} */
          let selected;
          try { selected = predicate.evaluate(step.plan, { input: Object.freeze(conditionInput) }); }
          catch (error) { throw normalizeFailure(error, { steps: step.location }); }
          const branchScope = new Map(scope);
          const returned = await runBlock(selected ? step.then : step.otherwise, branchScope);
          if (returned) return true;
          for (const name of step.exports) {
            if (!branchScope.has(name)) throw new RuleError('NATIVE_RESULT_MISSING', 'A required Native result is unavailable.');
            scope.set(name, branchScope.get(name));
          }
          continue;
        }
        if (step.kind !== 'call') throw new TypeError('Invalid compiled Native step.');
        budget.spendWork(1);
        const transaction = options.session.begin(state);
        const view = readonly(options.session.view(state));
        const context = operationContext(step.library, step.libraryConfig, view, transaction);
        const location = actionLocation(step.location);
        const actionType = `${step.library.id}.${step.operationName}`;
        try {
          const rawInput = step.dynamicInput ? resolveResultReferences(step.input, scope) : step.input;
          const validatedInput = step.dynamicInput
            ? step.validate(rawInput, { view, libraryConfig: step.libraryConfig, predicate, limits, resolveResource: step.resolveResource })
            : rawInput;
          const result = await budget.run(() => step.execute(validatedInput, context));
          if (!result || typeof result !== 'object' || Array.isArray(result) || Object.keys(result).some(key => key !== 'candidate' && key !== 'value' && key !== 'preparedCandidate')) throw new TypeError('Invalid Native operation result.');
          let value;
          if (Object.hasOwn(result, 'value')) {
            value = immutableResult(result.value, limits.maxConfigBytes);
            const resultBytes = new TextEncoder().encode(JSON.stringify(value)).byteLength;
            if (totalResultBytes + resultBytes > limits.maxConfigBytes) {
              fatalSharedResultLimit = true;
              throw new RuleError('RESOURCE_LIMIT', 'Configured resource limit exceeded.');
            }
            totalResultBytes += resultBytes;
          }
          if (step.as !== undefined && !Object.hasOwn(result, 'value')) throw new TypeError('Named Native operation did not produce a result value.');
          const commitOptions = { limits, signal: budget.signal, platform: controlledPorts };
          const prepareCandidate = options.session.prepareCandidate;
          const preparedCandidate = Object.hasOwn(result, 'preparedCandidate')
            ? result.preparedCandidate
            : typeof prepareCandidate === 'function'
              ? await budget.run(() => prepareCandidate.call(options.session, state, result.candidate, transaction, commitOptions))
              : undefined;
          if (Object.hasOwn(result, 'preparedCandidate') && preparedCandidate === undefined) throw new TypeError('Invalid prepared Native candidate evidence.');
          state = await budget.run(() => options.session.commit(state, result, transaction, commitOptions, preparedCandidate));
          if (step.as !== undefined) scope.set(step.as, value);
          lastAction = Object.freeze({ success: true, actionType, location });
        } catch (error) {
          if (fatalSharedResultLimit) {
            const safe = normalizeFailure(error, location);
            lastAction = Object.freeze({ success: false, actionType, code: safe.code, location });
            report(safe, actionType, false);
            lastReported = safe;
            throw safe;
          }
          try { budget.check(); }
          catch (fatal) {
            const safe = normalizeFailure(fatal, location);
            lastAction = Object.freeze({ success: false, actionType, code: safe.code, location });
            report(safe, actionType, false);
            lastReported = safe;
            throw safe;
          }
          const safe = normalizeFailure(error, location);
          const continued = step.onError === 'continue';
          lastAction = Object.freeze({ success: false, actionType, code: safe.code, location });
          report(safe, actionType, continued);
          if (!continued) { lastReported = safe; throw safe; }
        }
      }
      return false;
    };
    const returned = await runBlock(compiled.steps, new Map());
    void returned;
    budget.check();
    return await budget.run(() => options.session.finish(state, { limits, signal: budget.signal }));
  } catch (error) {
    const hasStableCode = error instanceof Error && 'code' in error && typeof error.code === 'string';
    const safe = error === lastReported ? /** @type {RuleError} */ (error)
      : phase === 'preflight' && !hasStableCode ? new RuleError('INVALID_CONFIG', 'Invalid or unsupported rule configuration.', { steps: preflightLocation })
        : normalizeFailure(error, phase === 'preflight' ? { steps: preflightLocation } : {});
    if (error !== lastReported) report(safe);
    throw safe;
  } finally { budget.dispose(); }
}
