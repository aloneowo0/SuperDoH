import { CelScalar, celEnv, isCelError, mapType, parse, plan } from '@bufbuild/cel';

/** @typedef {import('@bufbuild/cel-spec/cel/expr/syntax_pb.js').Expr} CelExpr */
/** @typedef {import('@bufbuild/cel').CelMapType<typeof CelScalar.STRING,typeof CelScalar.DYN>} InputMapType */
/** @typedef {import('@bufbuild/cel').CelInput<InputMapType>} InputMap */
/** @typedef {import('@bufbuild/cel').CelResult} CelResult */
/** @typedef {'string'|'bool'|'number'|'null'|'bytes'|'map'|'list'|'dyn'} CelStaticType */
/** @typedef {{maxSourceBytes:number,maxAstNodes:number,maxDepth:number,maxCost:number,maxInputBytes:number,maxInputNodes:number,maxInputDepth:number,maxStringBytes:number,maxKeyBytes:number}} EffectiveLimits */
/** @typedef {{nodes:number,depth:number,maxFieldBytes:number,maxAstNodes:number,maxDepth:number,maxKeyBytes:number,sizeCalls:number,comparisons:number,sourceBytes:number}} AstState */
/** @typedef {{nodes:number}} InputState */
/** @typedef {{spendWork?: (amount:number) => void}} PredicateRuntime */
/** @typedef {Readonly<{input:InputMap}>} PredicateBindings */
/** @typedef {Readonly<{evaluate:(readonlyBindings:PredicateBindings,runtime?:PredicateRuntime)=>boolean;resultReferences:readonly string[]}>} PredicatePlan */
/** @typedef {{evaluate:(bindings:{input:InputMap})=>CelResult,ast:CelExpr,nodes:number,depth:number,maxFieldBytes:number,sourceBytes:number}} CompiledExpression */

export const maxSourceBytes = 1024;
export const maxAstNodes = 128;
export const maxDepth = 64;
export const maxCost = 8192;
export const cacheCapacity = 16;
export const inputLimits = Object.freeze({
  root: 'input',
  maxInputBytes: 4096,
  maxInputNodes: 128,
  maxInputDepth: 8,
  maxStringBytes: 2048,
  maxKeyBytes: 64,
  deniedProperties: Object.freeze([
    '__proto__', 'prototype', 'constructor', 'toString', 'valueOf', 'hasOwnProperty',
    'isPrototypeOf', 'propertyIsEnumerable', '__defineGetter__', '__defineSetter__',
    '__lookupGetter__', '__lookupSetter__',
  ]),
});

const deniedProperties = new Set(inputLimits.deniedProperties);
const env = celEnv({ variables: { input: mapType(CelScalar.STRING, CelScalar.DYN) } });
/** @type {Map<string, CompiledExpression>} */
const cache = new Map();
const encoder = new TextEncoder();
const comparisonOperators = new Set(['_==_', '_!=_', '_<_', '_<=_', '_>_', '_>=_']);
const booleanOperators = new Set(['_&&_', '_||_', '!_']);
const indexOperator = '_[_]';

/** @param {string} message */
function runtimeLimitError(message) { return Object.assign(new RangeError(message), { code: 'RESOURCE_LIMIT' }); }

/** @param {CelExpr | undefined} expression @returns {string | undefined} */
function constantIndexKey(expression) {
  if (expression?.exprKind?.case !== 'constExpr') return undefined;
  const constant = expression.exprKind.value.constantKind;
  return constant?.case === 'stringValue' && typeof constant.value === 'string' ? constant.value : undefined;
}

/** @param {Record<string,unknown>} limits @param {string[]} names @param {number} ceiling @param {string} label @returns {number} */
function limitValue(limits, names, ceiling, label) {
  let value = ceiling;
  for (const name of names) {
    const candidate = limits[name];
    if (candidate === undefined) continue;
    if (typeof candidate !== 'number' || !Number.isSafeInteger(candidate) || candidate < 1) throw new TypeError(`Invalid condition limit: ${name}`);
    value = Math.min(value, candidate);
  }
  if (value < 1) throw new TypeError(`Invalid condition limit: ${label}`);
  return value;
}

/** @param {unknown} limits @returns {EffectiveLimits} */
function effectiveLimits(limits) {
  if (limits === undefined) limits = {};
  if (!limits || typeof limits !== 'object' || Array.isArray(limits)) throw new TypeError('Condition limits must be an object.');
  const values = /** @type {Record<string,unknown>} */ (limits);
  return {
    maxSourceBytes: limitValue(values, ['maxSourceBytes'], maxSourceBytes, 'maxSourceBytes'),
    maxAstNodes: limitValue(values, ['maxAstNodes', 'maxConditionNodes'], maxAstNodes, 'maxAstNodes'),
    maxDepth: limitValue(values, ['maxDepth', 'maxConditionDepth'], maxDepth, 'maxDepth'),
    maxCost: limitValue(values, ['maxCost', 'maxConditionSteps'], maxCost, 'maxCost'),
    maxInputBytes: limitValue(values, ['maxInputBytes'], inputLimits.maxInputBytes, 'maxInputBytes'),
    maxInputNodes: limitValue(values, ['maxInputNodes', 'maxConditionValues'], inputLimits.maxInputNodes, 'maxInputNodes'),
    maxInputDepth: limitValue(values, ['maxInputDepth'], inputLimits.maxInputDepth, 'maxInputDepth'),
    maxStringBytes: limitValue(values, ['maxStringBytes'], inputLimits.maxStringBytes, 'maxStringBytes'),
    maxKeyBytes: limitValue(values, ['maxKeyBytes'], inputLimits.maxKeyBytes, 'maxKeyBytes'),
  };
}

/** @param {string} source @param {EffectiveLimits} bounds */
function checkSourceBounds(source, bounds) {
  if (encoder.encode(source).byteLength > bounds.maxSourceBytes) throw new RangeError('Condition source byte limit exceeded.');
  const delimiters = [];
  let quote = '';
  let escaped = false;
  let unaryNotRun = 0;
  for (const char of source) {
    if (quote) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === quote) quote = '';
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === '!') {
      if (++unaryNotRun > bounds.maxDepth) throw new RangeError('Condition parser depth limit exceeded.');
    } else if (!/\s/.test(char) && char !== '=') {
      unaryNotRun = 0;
    }
    if (char === '(' || char === '[' || char === '{') {
      if (delimiters.push(char) > bounds.maxDepth) throw new RangeError('Condition parser depth limit exceeded.');
    } else if (char === ')' || char === ']' || char === '}') {
      delimiters.pop();
    }
  }
}

/** @param {CelExpr} expression @param {AstState} state @param {number} [depth] */
function inspectAst(expression, state, depth = 1) {
  if (!expression || ++state.nodes > state.maxAstNodes) throw new RangeError('Condition AST node limit exceeded.');
  if (depth > state.maxDepth) throw new RangeError('Condition AST depth limit exceeded.');
  state.depth = Math.max(state.depth, depth);
  const kind = expression.exprKind?.case;
  if (kind === 'constExpr') return;
  if (kind === 'identExpr') {
    if (expression.exprKind.value.name !== inputLimits.root) throw new TypeError('Condition identifier is not allowed.');
    return;
  }
  if (kind === 'selectExpr') {
    const { operand, field } = expression.exprKind.value;
    if (!operand || typeof field !== 'string') throw new TypeError('Condition property name is invalid.');
    const fieldBytes = encoder.encode(field).byteLength;
    if (deniedProperties.has(field) || fieldBytes > state.maxKeyBytes) throw new TypeError('Condition property is not allowed.');
    state.maxFieldBytes = Math.max(state.maxFieldBytes, fieldBytes);
    inspectAst(operand, state, depth + 1);
    return;
  }
  if (kind === 'callExpr') {
    const { function: fn, args, target } = expression.exprKind.value;
    if (typeof fn !== 'string' || !Array.isArray(args) || args.some((arg) => !arg) || target) throw new TypeError('Condition operator or function is not allowed.');
    if (fn === 'has') {
      if (args.length !== 1 || args[0].exprKind?.case !== 'selectExpr') throw new TypeError('Condition presence check must select a map property.');
      state.comparisons++;
      inspectAst(args[0], state, depth + 1);
      return;
    }
    if (fn === indexOperator) {
      if (args.length !== 2 || !['map', 'dyn'].includes(inferType(args[0]))) throw new TypeError('Condition map indexing requires a map expression and one constant string key.');
      const key = constantIndexKey(args[1]);
      if (key === undefined) throw new TypeError('Condition map index must be a constant string key.');
      const fieldBytes = encoder.encode(key).byteLength;
      if (deniedProperties.has(key) || fieldBytes > state.maxKeyBytes) throw new TypeError('Condition property is not allowed.');
      state.maxFieldBytes = Math.max(state.maxFieldBytes, fieldBytes);
      inspectAst(args[0], state, depth + 1);
      state.nodes++;
      if (state.nodes > state.maxAstNodes) throw new RangeError('Condition AST node limit exceeded.');
      if (depth + 1 > state.maxDepth) throw new RangeError('Condition AST depth limit exceeded.');
      state.depth = Math.max(state.depth, depth + 1);
      return;
    }
    if (!booleanOperators.has(fn) && !comparisonOperators.has(fn) && fn !== 'size') throw new TypeError('Condition operator or function is not allowed.');
    if (fn === 'size') state.sizeCalls++;
    if (comparisonOperators.has(fn)) state.comparisons++;
    for (const arg of args) inspectAst(arg, state, depth + 1);
    return;
  }
  throw new TypeError(`Condition expression kind is not allowed: ${kind}`);
}

/** @param {CelExpr} expression @returns {string | undefined} */
function resultAliasReference(expression) {
  /** @type {string[]} */
  const path = [];
  let cursor = expression;
  while (cursor) {
    const kind = cursor.exprKind?.case;
    if (kind === 'selectExpr') {
      const operand = cursor.exprKind.value.operand;
      if (!operand) return undefined;
      path.unshift(cursor.exprKind.value.field);
      cursor = operand;
      continue;
    }
    if (kind === 'callExpr') {
      const { function: fn, args } = cursor.exprKind.value;
      if (fn !== indexOperator || !Array.isArray(args) || args.length !== 2 || !args[0] || !args[1]) return undefined;
      const key = constantIndexKey(args[1]);
      if (key === undefined) return undefined;
      path.unshift(key);
      cursor = args[0];
      continue;
    }
    if (kind === 'identExpr' && cursor.exprKind.value.name === inputLimits.root && path[0] === 'results') return path[1];
    return undefined;
  }
  return undefined;
}

/** @param {CelExpr} expression @returns {readonly string[]} */
function resultReferences(expression) {
  const found = new Set();
  /** @param {CelExpr} node */
  function visit(node) {
    const name = resultAliasReference(node);
    if (name !== undefined) found.add(name);
    const kind = node.exprKind?.case;
    if (kind === 'selectExpr') {
      if (node.exprKind.value.operand) visit(node.exprKind.value.operand);
    } else if (kind === 'callExpr') {
      for (const argument of node.exprKind.value.args ?? []) if (argument) visit(argument);
    }
  }
  visit(expression);
  return Object.freeze([...found]);
}

/** @param {CelExpr} expression @returns {CelStaticType} */
function inferType(expression) {
  if (!expression) throw new TypeError('Condition AST expression is missing.');
  const kind = expression.exprKind?.case;
  if (kind === 'constExpr') {
    const constantKind = expression.exprKind.value.constantKind?.case;
    if (constantKind === 'stringValue') return 'string';
    if (constantKind === 'boolValue') return 'bool';
    if (typeof constantKind === 'string' && ['int64Value', 'uint64Value', 'doubleValue'].includes(constantKind)) return 'number';
    if (constantKind === 'nullValue') return 'null';
    if (constantKind === 'bytesValue') return 'bytes';
    throw new TypeError(`Condition literal type is not allowed: ${constantKind}`);
  }
  if (kind === 'identExpr') return 'map';
  if (kind === 'selectExpr') return expression.exprKind.value.testOnly ? 'bool' : 'dyn';
  if (kind !== 'callExpr') throw new TypeError(`Condition expression kind is not allowed: ${kind}`);
  const { function: fn, args } = expression.exprKind.value;
  if (typeof fn !== 'string' || !Array.isArray(args) || args.some((arg) => !arg)) throw new TypeError('Condition call expression is malformed.');
  const types = args.map((arg) => inferType(arg));
  if (fn === 'has') {
    if (types.length !== 1 || args[0].exprKind?.case !== 'selectExpr') throw new TypeError('Condition presence check must select a map property.');
    return 'bool';
  }
  if (fn === indexOperator) {
    if (types.length !== 2 || !['map', 'dyn'].includes(types[0])) throw new TypeError('Condition map index requires a map expression.');
    return 'dyn';
  }
  if (fn === '!_') {
    if (types.length !== 1 || (types[0] !== 'bool' && types[0] !== 'dyn')) throw new TypeError('Logical negation requires a boolean operand.');
    return 'bool';
  }
  if (fn === '_&&_' || fn === '_||_') {
    if (types.length < 2 || types.some((type) => type !== 'bool' && type !== 'dyn')) throw new TypeError('Boolean operators require boolean operands.');
    return 'bool';
  }
  if (comparisonOperators.has(fn)) {
    if (types.length !== 2) throw new TypeError('Comparisons require two operands.');
    if (fn !== '_==_' && fn !== '_!=_') {
      const [left, right] = types;
      const numeric = left === 'number' && right === 'number';
      if (left !== 'dyn' && right !== 'dyn' && !numeric && left !== right) throw new TypeError('Relational operands have incompatible static types.');
      if (left === 'null' || right === 'null' || left === 'bool' || right === 'bool' || left === 'map' || right === 'map' || left === 'bytes' || right === 'bytes') {
        throw new TypeError('Relational comparison is not defined for these static types.');
      }
    }
    return 'bool';
  }
  if (fn === 'size') {
    if (types.length !== 1 || !['string', 'map', 'list', 'bytes', 'dyn'].includes(types[0])) throw new TypeError('size() requires a string, map, list, bytes, or dynamic input.');
    return 'number';
  }
  throw new TypeError(`Condition function is not allowed: ${fn}`);
}

/** @param {string} source @param {EffectiveLimits} bounds @returns {CompiledExpression} */
function parsePlan(source, bounds) {
  const sourceBytes = encoder.encode(source).byteLength;
  if (sourceBytes === 0 || sourceBytes > bounds.maxSourceBytes) throw new RangeError('Condition source byte limit exceeded.');
  checkSourceBounds(source, bounds);
  const cached = cache.get(source);
  if (cached) {
    if (cached.nodes > bounds.maxAstNodes || cached.depth > bounds.maxDepth || cached.maxFieldBytes > bounds.maxKeyBytes) throw new RangeError('Condition AST limit exceeded.');
    cache.delete(source);
    cache.set(source, cached);
    return cached;
  }
  const parsed = parse(source);
  if (!parsed.expr) throw new TypeError('Condition parser returned no expression.');
  const metrics = { nodes: 0, depth: 0, maxFieldBytes: 0, maxAstNodes: bounds.maxAstNodes, maxDepth: bounds.maxDepth, maxKeyBytes: bounds.maxKeyBytes, sizeCalls: 0, comparisons: 0, sourceBytes };
  inspectAst(parsed.expr, metrics);
  const resultType = inferType(parsed.expr);
  if (resultType !== 'bool' && resultType !== 'dyn') throw new TypeError('Condition expression must statically return bool.');
  const compiled = { evaluate: plan(env, parsed), ...metrics, ast: parsed.expr };
  if (cache.size >= cacheCapacity) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(source, compiled);
  return compiled;
}

/** @param {unknown} value @returns {value is Record<string,unknown>} */
function plainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/** @param {unknown} value @param {EffectiveLimits} bounds @param {InputState} state @param {number} [depth] @returns {unknown} */
function copyInput(value, bounds, state, depth = 0) {
  if (++state.nodes > bounds.maxInputNodes || depth > bounds.maxInputDepth) throw runtimeLimitError('Condition input node/depth limit exceeded.');
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Condition input number must be finite.');
    return value;
  }
  if (typeof value === 'string') {
    const bytes = encoder.encode(value).byteLength;
    if (bytes > bounds.maxStringBytes) throw runtimeLimitError('Condition input string limit exceeded.');
    return value;
  }
  if (!plainObject(value)) throw new TypeError('Condition input must contain only JSON maps and scalars; lists are not allowed.');
  const ownKeys = Reflect.ownKeys(value);
  if (ownKeys.length > bounds.maxInputNodes) throw runtimeLimitError('Condition input property limit exceeded.');
  const copy = /** @type {Record<string,unknown>} */ ({});
  for (const key of ownKeys) {
    if (typeof key !== 'string') throw new TypeError('Condition input property names must be strings.');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Condition input must contain plain data properties.');
    if (deniedProperties.has(key) || encoder.encode(key).byteLength > bounds.maxKeyBytes) throw new TypeError('Condition input property is not allowed.');
    copy[key] = copyInput(descriptor.value, bounds, state, depth + 1);
  }
  return copy;
}

/** @param {unknown} readonlyBindings @param {EffectiveLimits} bounds @returns {{input:InputMap,nodes:number,bytes:number}} */
function normalizeBindings(readonlyBindings, bounds) {
  if (!plainObject(readonlyBindings)) throw new TypeError('Condition bindings must be a plain object.');
  const names = Reflect.ownKeys(readonlyBindings);
  if (names.length !== 1 || names[0] !== inputLimits.root) throw new TypeError('Condition bindings must contain only the input map.');
  const descriptor = Object.getOwnPropertyDescriptor(readonlyBindings, inputLimits.root);
  if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || !plainObject(descriptor.value)) throw new TypeError('Condition input must be a plain map.');
  const state = { nodes: 0 };
  const input = /** @type {InputMap} */ (copyInput(descriptor.value, bounds, state));
  const bytes = encoder.encode(JSON.stringify(input)).byteLength;
  if (bytes > bounds.maxInputBytes) throw runtimeLimitError('Condition input byte limit exceeded.');
  return { input, nodes: state.nodes, bytes };
}

/** @param {CelExpr} expression @param {InputMap} input @returns {unknown} */
function resolveValue(expression, input) {
  const kind = expression?.exprKind?.case;
  if (kind === 'identExpr' && expression.exprKind.value.name === inputLimits.root) return input;
  if (kind === 'constExpr') {
    const constant = expression.exprKind.value.constantKind;
    if (constant.case === 'stringValue' && typeof constant.value === 'string') return constant.value;
    if (constant.case === 'boolValue') return constant.value;
    if (constant.case === 'doubleValue') return constant.value;
    if (constant.case === 'int64Value') return constant.value;
    return undefined;
  }
  if (kind === 'selectExpr') {
    const { operand, field } = expression.exprKind.value;
    if (!operand || typeof field !== 'string') return undefined;
    const parent = /** @type {unknown} */ (resolveValue(operand, input));
    return plainObject(parent) && Object.hasOwn(parent, field) ? parent[field] : undefined;
  }
  if (kind === 'callExpr') {
    const { function: fn, args } = expression.exprKind.value;
    if (fn !== indexOperator || !Array.isArray(args) || args.length !== 2 || !args[0] || !args[1]) return undefined;
    const parent = resolveValue(args[0], input);
    const key = constantIndexKey(args[1]);
    return key !== undefined && plainObject(parent) && Object.hasOwn(parent, key) ? parent[key] : undefined;
  }
  return undefined;
}

/** @param {CompiledExpression} compiled @param {InputMap} input @param {number} inputNodes @param {number} inputBytes @returns {number} */
function estimatedCost(compiled, input, inputNodes, inputBytes) {
  let extra = 0;
  /** @param {CelExpr} expression */
  function visit(expression) {
    const { case: kind, value } = expression.exprKind;
    if (kind === 'callExpr') {
      if (typeof value.function !== 'string' || !Array.isArray(value.args) || value.args.some((arg) => !arg)) throw new TypeError('Condition cost AST call is malformed.');
      if (comparisonOperators.has(value.function)) {
        for (const arg of value.args) {
          const item = resolveValue(arg, input);
          if (typeof item === 'string') extra += encoder.encode(item).byteLength;
        }
      } else if (value.function === 'size') {
        const item = resolveValue(value.args[0], input);
        if (typeof item === 'string') extra += encoder.encode(item).byteLength;
        else if (plainObject(item)) extra += Object.keys(item).length;
      } else if (value.function === indexOperator) {
        const key = constantIndexKey(value.args[1]);
        if (key === undefined) throw new TypeError('Condition map index must be a constant string key.');
        extra += 1 + encoder.encode(key).byteLength;
      }
      for (const arg of value.args) visit(arg);
    } else if (kind === 'selectExpr') {
      if (!value.operand) throw new TypeError('Condition AST selector is malformed.');
      visit(value.operand);
    }
  }
  visit(compiled.ast);
  return compiled.sourceBytes + compiled.nodes * 3 + inputNodes + inputBytes + extra;
}

/**
 * Compile a read-only CEL condition. The optional runtime budget is supplied by the request dispatcher.
 * @param {string} source
 * @param {unknown} [limits]
 * @returns {PredicatePlan}
 */
export function compileCondition(source, limits = {}) {
  if (typeof source !== 'string') throw new TypeError('Condition source must be a string.');
  const bounds = effectiveLimits(limits);
  const compiled = parsePlan(source, bounds);
  return Object.freeze({
    resultReferences: resultReferences(compiled.ast),
    /** @param {PredicateBindings} readonlyBindings @param {PredicateRuntime} [runtime] */
    evaluate(readonlyBindings, runtime = {}) {
      if (runtime !== undefined && (!runtime || typeof runtime !== 'object' || (runtime.spendWork !== undefined && typeof runtime.spendWork !== 'function'))) {
        throw new TypeError('Condition runtime budget is invalid.');
      }
      let charged = 0;
      const spendWork = runtime?.spendWork;
      if (spendWork) {
        spendWork(1);
        charged = 1;
      }
      const { input, nodes, bytes } = normalizeBindings(readonlyBindings, bounds);
      const cost = estimatedCost(compiled, input, nodes, bytes);
      if (spendWork && cost > charged) spendWork(cost - charged);
      if (cost > bounds.maxCost) throw runtimeLimitError('Condition work cost limit exceeded.');
      const result = compiled.evaluate({ input });
      if (isCelError(result)) throw result;
      if (typeof result !== 'boolean') throw new TypeError('Condition result must be boolean.');
      return result;
    },
  });
}

/** Return cache occupancy without exposing expression keys or request data. */
export function conditionCacheStats() {
  return Object.freeze({ size: cache.size, capacity: cacheCapacity });
}
