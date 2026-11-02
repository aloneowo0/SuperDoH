import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import manifest from './expected-cases.json' with { type: 'json' };
import { cases } from './fixtures.mjs';

function sha256Utf8(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function projectFixture(testCase) {
  return {
    id: testCase.id,
    kind: 'vector',
    method: 'POST',
    path: `/run/${testCase.id}`,
    auth: 'bearer',
    expectedStatus: testCase.expectedErrorCode ? 422 : 200,
    expectedWireSha256: testCase.expectedWireHex === undefined ? null : sha256Utf8(testCase.expectedWireHex),
    expectedErrorCode: testCase.expectedErrorCode ?? null,
    expectedPortCalls: testCase.expectedPortCalls ?? {
      https: testCase.upstreamTransport === 'https' ? 1 : 0,
      tcp: testCase.upstreamTransport === 'tcp' ? 1 : 0,
      connect: 0,
    },
    expectedEventAssertions: {
      mustIncludeCodes: testCase.expectedEventCode ? [testCase.expectedEventCode] : [],
      mustNotIncludeCodes: [],
    },
  };
}

const vectorCases = cases.map(projectFixture);
const gateCases = [
  {
    id: 'gate-unauthorized', kind: 'gate', method: 'POST', path: `/run/${cases[0].id}`, auth: 'none',
    expectedStatus: 401, expectedWireSha256: null, expectedErrorCode: 'unauthorized', expectedBodyText: 'unauthorized',
    expectedPortCalls: null, expectedEventAssertions: { mustIncludeCodes: [], mustNotIncludeCodes: [] },
  },
  {
    id: 'gate-unknown-case', kind: 'gate', method: 'POST', path: '/run/__batch_unknown_case__', auth: 'bearer',
    expectedStatus: 400, expectedWireSha256: null, expectedErrorCode: 'unknown-case', expectedBodyText: null,
    expectedPortCalls: null, expectedEventAssertions: { mustIncludeCodes: [], mustNotIncludeCodes: [] },
  },
];
export const expectedCases = Object.freeze([...vectorCases, ...gateCases]);

if (cases.length !== 23 || manifest.schema !== 'native-cloud-acceptance-batch-v1' || manifest.plannedRequests !== 25 || manifest.vectors !== 23 || manifest.gates !== 2) {
  throw new Error('Expected-case manifest contract mismatch.');
}
assert.deepEqual(manifest.expectedCases, expectedCases, 'tracked expected-case manifest is stale versus fixtures');

function fail(code, id, field) {
  const error = new Error(code);
  error.code = code;
  if (id) error.id = id;
  if (field) error.field = field;
  throw error;
}

function samePortCalls(actual, expected) {
  if (!actual || typeof actual !== 'object' || Array.isArray(actual)) return false;
  try { assert.deepEqual(actual, expected); return true; }
  catch { return false; }
}

export function validateBatchResults(input) {
  const results = Array.isArray(input) ? input : input?.results;
  if (!Array.isArray(results) || results.length !== expectedCases.length) fail('BATCH_COUNT_MISMATCH', undefined, 'results');
  const byId = new Map();
  for (const result of results) {
    if (!result || typeof result.id !== 'string' || byId.has(result.id)) fail('BATCH_ID_INVALID', result?.id, 'id');
    byId.set(result.id, result);
  }
  for (const expected of expectedCases) {
    const actual = byId.get(expected.id);
    if (!actual) fail('BATCH_ID_MISSING', expected.id, 'id');
    if (actual.passed !== true) fail('CASE_FAILED', expected.id, 'passed');
    if (actual.status !== expected.expectedStatus) fail('HTTP_STATUS_MISMATCH', expected.id, 'status');
    if (expected.kind === 'gate') {
      if (expected.expectedBodyText !== null && actual.bodyMatched !== true) fail('GATE_BODY_MISMATCH', expected.id, 'bodyMatched');
      if (expected.id === 'gate-unknown-case' && actual.errorCode !== expected.expectedErrorCode) fail('GATE_ERROR_MISMATCH', expected.id, 'errorCode');
      continue;
    }
    if (actual.suite !== 'native-cloud-acceptance-v1') fail('SUITE_MISMATCH', expected.id, 'suite');
    if (actual.responseId !== expected.id) fail('RESPONSE_ID_MISMATCH', expected.id, 'responseId');
    if (expected.expectedWireSha256 && actual.wireSha256 !== expected.expectedWireSha256) fail('WIRE_HASH_MISMATCH', expected.id, 'wireSha256');
    if (expected.expectedErrorCode && actual.errorCode !== expected.expectedErrorCode) fail('ERROR_CODE_MISMATCH', expected.id, 'errorCode');
    if (expected.expectedPortCalls && (actual.portCallsMatched !== true || !samePortCalls(actual.portCalls, expected.expectedPortCalls))) fail('PORT_CALLS_MISMATCH', expected.id, 'portCalls');
    if (actual.eventCodesMatched !== true) fail('EVENT_ASSERTIONS_MISMATCH', expected.id, 'eventCodesMatched');
    const eventCodes = new Set(Array.isArray(actual.eventCodes) ? actual.eventCodes.filter(code => typeof code === 'string') : []);
    for (const code of expected.expectedEventAssertions.mustIncludeCodes) {
      if (!eventCodes.has(code)) fail('EVENT_CODE_MISSING', expected.id, 'eventCodes');
    }
    for (const code of expected.expectedEventAssertions.mustNotIncludeCodes) {
      if (eventCodes.has(code)) fail('EVENT_CODE_UNEXPECTED', expected.id, 'eventCodes');
    }
  }
  return Object.freeze({ passed: true, requests: expectedCases.length, vectors: vectorCases.length, gates: gateCases.length });
}

export { manifest };
