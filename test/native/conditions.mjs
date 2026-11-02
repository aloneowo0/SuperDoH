import assert from 'node:assert/strict';
import test from 'node:test';
import {
  cacheCapacity, compileCondition, conditionCacheStats, inputLimits,
  maxAstNodes, maxCost, maxDepth, maxSourceBytes,
} from '../../src/native/conditions.js';

const nested = (depth) => depth === 0 ? 1 : { d: nested(depth - 1) };
const costInput = () => {
  const input = Object.fromEntries(Array.from({ length: 126 }, (_, n) => [`k${n}`, false]));
  input.enabled = true;
  input.k0 = '';
  input.k1 = '';
  const remain = inputLimits.maxInputBytes - new TextEncoder().encode(JSON.stringify(input)).length;
  const first = Math.min(inputLimits.maxStringBytes, Math.floor(remain / 2));
  const second = remain - first;
  input.k0 = 'a'.repeat(first);
  input.k1 = 'b'.repeat(second);
  return input;
};

test('exports fixed ceilings and accepts the read-only CEL subset', () => {
  assert.deepEqual([maxSourceBytes, maxAstNodes, maxDepth, maxCost, cacheCapacity], [1024, 128, 64, 8192, 16]);
  const evaluate = compileCondition("input.enabled == true && size(input.name) == 3").evaluate;
  const bindings = { input: { enabled: true, name: 'dns' } };
  assert.equal(evaluate(bindings), true);
  assert.deepEqual(bindings, { input: { enabled: true, name: 'dns' } }, 'evaluation does not mutate caller bindings');
  assert.equal(compileCondition('has(input.enabled)').evaluate({ input: { enabled: false } }), true);
  assert.equal(compileCondition('has(input.absent)').evaluate({ input: {} }), false);
  assert.equal(compileCondition('input.enabled').evaluate({ input: { enabled: false } }), false);
});

test('supports only constant string-key indexing into plain input maps', () => {
  const source = 'input.results.geo.addresses["192.0.2.9"].asn == 64512';
  const bindings = { input: { results: { geo: { addresses: { '192.0.2.9': { asn: 64512 } } } } } };
  const compiled = compileCondition(source);
  assert.deepEqual(compiled.resultReferences, ['geo']);
  const presence = compileCondition('has(input.results.geo)');
  assert.deepEqual(presence.resultReferences, ['geo']);
  assert.equal(presence.evaluate({ input: { results: { geo: true } } }), true);
  assert.equal(presence.evaluate({ input: { results: {} } }), false);
  assert.equal(compiled.evaluate(bindings), true);
  assert.deepEqual(bindings.input.results.geo.addresses['192.0.2.9'], { asn: 64512 });
  for (const expression of [
    'input.values[input.key] == true',
    'input.values[0] == true',
    'input.values["constructor"] == true',
    'input.values["x"][0] == true',
    'has(input.results["geo"])',
  ]) assert.throws(() => compileCondition(expression), /index|property|operator|function|expression/i, expression);
  assert.throws(() => compileCondition('input.values["missing"] == true').evaluate({ input: { values: {} } }), /field not found|no such key/i);
});
test('statically rejects non-boolean roots and obvious literal type errors before evaluation', () => {
  for (const source of ['1', "'text'", 'size(1) == 1', "'x' && true", "1 < 'x'"]) {
    assert.throws(() => compileCondition(source), /bool|size\(\)|static types|operands/i, source);
  }
  assert.throws(() => compileCondition('other.enabled == true'), /identifier/i);
  assert.throws(() => compileCondition('input.enabled + 1 == 2'), /operator|function/i);
  assert.throws(() => compileCondition('input.items.exists(x, x > 0)'), /expression kind/i);
  assert.throws(() => compileCondition("input.name.matches('.*')"), /operator|function/i);
});

test('dynamic input type errors and missing properties throw rather than becoming false', () => {
  const bool = compileCondition('input.enabled && true');
  assert.equal(bool.evaluate({ input: { enabled: true } }), true);
  assert.throws(() => bool.evaluate({ input: { enabled: 1 } }), /type mismatch|bool/i);
  assert.throws(() => compileCondition('input.missing == true').evaluate({ input: {} }), /field not found/i);
  assert.throws(() => compileCondition('input.value').evaluate({ input: { value: 'not-bool' } }), /boolean/i);
});

test('rejects method/prototype access, arrays, non-plain values, and extra bindings', () => {
  for (const property of ['constructor', '__proto__', 'prototype', 'toString', 'valueOf', 'hasOwnProperty']) {
    assert.throws(() => compileCondition(`input.${property}`), /property/i);
    assert.throws(() => compileCondition('has(input.safe)').evaluate({ input: { [property]: true, safe: true } }), /property/i);
  }
  assert.throws(() => compileCondition('input.flag == true').evaluate({ input: { flag: [true] } }), /lists/i);
  assert.throws(() => compileCondition('input.flag == true').evaluate({ input: new Date() }), /plain map/i);
  assert.throws(() => compileCondition('input.flag == true').evaluate({ input: {}, other: true }), /only the input map/i);
});

test('enforces source, parser nesting, AST size, and lowered caller limits', () => {
  assert.equal(compileCondition('true' + ' '.repeat(maxSourceBytes - 4)).evaluate({ input: {} }), true);
  assert.throws(() => compileCondition('true' + ' '.repeat(maxSourceBytes - 3)), /source byte limit/i);
  assert.equal(compileCondition('('.repeat(64) + 'true' + ')'.repeat(64)).evaluate({ input: {} }), true);
  assert.throws(() => compileCondition('('.repeat(65) + 'true' + ')'.repeat(65)), /parser depth/i);
  const ast128 = ['input.enabled == true', ...Array(62).fill('true')].join(' && ');
  const ast129 = ['input.enabled == true', ...Array(63).fill('true')].join(' && ');
  assert.equal(compileCondition(ast128).evaluate({ input: costInput() }), true);
  assert.throws(() => compileCondition(ast129), /AST node limit/i);
  assert.throws(() => compileCondition('input.enabled == true', { maxConditionNodes: 3 }), /AST (?:node )?limit/i);
  assert.throws(() => compileCondition('input.' + 'a'.repeat(40), { maxKeyBytes: 32 }), /property/i);
});

test('enforces input byte, node, depth, string, and key limits at accepted boundaries', () => {
  const totalBytesInput = { a: 'a'.repeat(2033), b: 'b'.repeat(2048) };
  assert.equal(new TextEncoder().encode(JSON.stringify(totalBytesInput)).length, 4096);
  assert.equal(compileCondition('size(input.a) == 2033').evaluate({ input: totalBytesInput }), true);
  assert.throws(() => compileCondition('size(input.a) == 2034').evaluate({ input: { a: 'a'.repeat(2034), b: 'b'.repeat(2048) } }), error => /input byte limit/i.test(error.message) && error.code === 'RESOURCE_LIMIT');
  assert.equal(compileCondition('size(input.value) == 2048').evaluate({ input: { value: 'x'.repeat(2048) } }), true);
  assert.throws(() => compileCondition('input.value == true').evaluate({ input: { value: 'x'.repeat(2049) } }), /string limit/i);
  const key64 = 'k'.repeat(64);
  const key65 = 'k'.repeat(65);
  assert.equal(compileCondition(`has(input.${key64})`).evaluate({ input: { [key64]: true } }), true);
  assert.throws(() => compileCondition(`has(input.${key65})`), /property/i);
  const values127 = Object.fromEntries(Array.from({ length: 127 }, (_, n) => [`k${n}`, n === 126 ? 1 : 0]));
  const values128 = Object.fromEntries(Array.from({ length: 128 }, (_, n) => [`k${n}`, n === 127 ? 1 : 0]));
  assert.equal(compileCondition('input.k126 == 1').evaluate({ input: values127 }), true);
  assert.throws(() => compileCondition('input.k127 == 1').evaluate({ input: values128 }), /node\/depth limit/i);
  assert.equal(compileCondition('input.d.d.d.d.d.d.d.d == 1').evaluate({ input: nested(8) }), true);
  assert.throws(() => compileCondition('input.d.d.d.d.d.d.d.d == 1').evaluate({ input: nested(9) }), /node\/depth limit/i);
});

test('debits abstract work through shared spendWork and propagates budget failures', () => {
  let spent = 0;
  const evaluate = compileCondition('size(input.name) == 3').evaluate;
  assert.equal(evaluate({ input: { name: 'dns' } }, { spendWork(amount) { spent += amount; } }), true);
  assert.ok(spent > 0 && spent <= maxCost);
  const overCost = compileCondition('true', { maxCost: 1 }).evaluate;
  let overCostSpent = 0;
  assert.throws(() => overCost({ input: {} }, { spendWork(amount) { overCostSpent += amount; } }), error => /work cost limit/i.test(error.message) && error.code === 'RESOURCE_LIMIT');
  assert.ok(overCostSpent > 1, 'failed condition work remains debited');
  const budgetFailure = new Error('shared budget exhausted');
  assert.throws(() => evaluate({ input: { name: 'dns' } }, { spendWork() { throw budgetFailure; } }), (error) => error === budgetFailure);
});

test('compiles plans into a 16-entry LRU without retaining request bindings', () => {
  const expression = 'input.ok == true';
  assert.equal(compileCondition(expression).evaluate({ input: { ok: true } }), true);
  assert.equal(compileCondition(expression).evaluate({ input: { ok: false } }), false);
  for (let n = 0; n < 20; n++) compileCondition(`input.value == ${n}`);
  assert.deepEqual(conditionCacheStats(), { size: 16, capacity: 16 });
});
