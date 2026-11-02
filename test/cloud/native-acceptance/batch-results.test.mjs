import assert from 'node:assert/strict';
import test from 'node:test';
import { expectedCases, manifest, validateBatchResults } from './batch-results.mjs';

function validBatch() {
  return expectedCases.map(expected => expected.kind === 'gate'
    ? {
      id: expected.id,
      status: expected.expectedStatus,
      passed: true,
      ...(expected.id === 'gate-unauthorized' ? { bodyMatched: true } : { errorCode: expected.expectedErrorCode }),
    }
    : {
      id: expected.id,
      status: expected.expectedStatus,
      passed: true,
      suite: 'native-cloud-acceptance-v1',
      responseId: expected.id,
      wireSha256: expected.expectedWireSha256,
      errorCode: expected.expectedErrorCode,
      portCalls: expected.expectedPortCalls,
      portCallsMatched: true,
      eventCodes: [...expected.expectedEventAssertions.mustIncludeCodes],
      eventCodesMatched: true,
    });
}

function replaceCase(batch, id, mutate) {
  const copy = structuredClone(batch);
  mutate(copy.find(result => result.id === id));
  return copy;
}

function assertCode(batch, code) {
  assert.throws(() => validateBatchResults(batch), error => error.code === code);
}

test('validates all 23 fixture vectors and both gate checks', () => {
  assert.equal(manifest.plannedRequests, 25);
  assert.equal(manifest.vectors, 23);
  assert.equal(manifest.gates, 2);
  assert.equal(expectedCases.length, 25);
  assert.ok(expectedCases.filter(item => item.kind === 'vector').every(item => item.expectedWireSha256 === null || /^[0-9a-f]{64}$/.test(item.expectedWireSha256)));
  assert.deepEqual(validateBatchResults({ results: validBatch() }), { passed: true, requests: 25, vectors: 23, gates: 2 });
});

test('rejects incomplete or duplicate batch result counts', () => {
  const batch = validBatch();
  assertCode(batch.slice(0, 24), 'BATCH_COUNT_MISMATCH');
  assertCode([...batch.slice(0, 24), batch[0]], 'BATCH_ID_INVALID');
});

test('rejects wire hash mismatch without exposing wire bytes', () => {
  assertCode(replaceCase(validBatch(), 'fixed-a-answer', result => { result.wireSha256 = '0'.repeat(64); }), 'WIRE_HASH_MISMATCH');
});

test('rejects status, suite, and response-id mismatches', () => {
  assertCode(replaceCase(validBatch(), 'fixed-a-answer', result => { result.status = 503; }), 'HTTP_STATUS_MISMATCH');
  assertCode(replaceCase(validBatch(), 'fixed-a-answer', result => { result.suite = 'wrong'; }), 'SUITE_MISMATCH');
  assertCode(replaceCase(validBatch(), 'fixed-a-answer', result => { result.responseId = 'wrong'; }), 'RESPONSE_ID_MISMATCH');
});

test('rejects expected error-code and gate-body mismatches', () => {
  assertCode(replaceCase(validBatch(), 'fixed-incoming-ecs-rejected', result => { result.errorCode = 'WRONG'; }), 'ERROR_CODE_MISMATCH');
  assertCode(replaceCase(validBatch(), 'gate-unknown-case', result => { result.errorCode = 'WRONG'; }), 'GATE_ERROR_MISMATCH');
  assertCode(replaceCase(validBatch(), 'gate-unauthorized', result => { result.bodyMatched = false; }), 'GATE_BODY_MISMATCH');
});

test('rejects port-call and event-code mismatches', () => {
  assertCode(replaceCase(validBatch(), 'fixed-cache-hit', result => { result.portCalls.cacheGet = 0; }), 'PORT_CALLS_MISMATCH');
  assertCode(replaceCase(validBatch(), 'fixed-optional-failure-last-action', result => { result.eventCodes = []; }), 'EVENT_CODE_MISSING');
});

test('rejects a result explicitly marked failed', () => {
  assertCode(replaceCase(validBatch(), 'fixed-a-answer', result => { result.passed = false; }), 'CASE_FAILED');
});
