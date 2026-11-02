import assert from 'node:assert/strict';
import { cases } from './fixtures.mjs';
import { acquireRequestLedger } from '../request-ledger.mjs';
import { safeTransportCauseCode } from './transport-diagnostics.mjs';

const base = process.env.NATIVE_CLOUD_ACCEPTANCE_URL;
const token = process.env.NATIVE_CLOUD_ACCEPTANCE_TOKEN;
if (!base || !token) throw new Error('Set NATIVE_CLOUD_ACCEPTANCE_URL and NATIVE_CLOUD_ACCEPTANCE_TOKEN for the isolated Worker.');
const target = new URL(base);
if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash) throw new Error('The isolated Worker URL must be HTTPS without credentials, query, or fragment.');
const expires = Number(process.env.NATIVE_CLOUD_ACCEPTANCE_EXPIRES_AT);
if (!Number.isFinite(expires) || expires < Date.now() || expires > Date.now() + 2 * 60 * 60 * 1000) throw new Error('Gate expiry must be a future time within two hours.');
const ledger = await acquireRequestLedger({ filePath: process.env.NATIVE_CLOUD_LEDGER || '.acceptance/native-cloud-ledger.jsonl', requestLimit: 200, requiredAttempts: cases.length });

async function request(testCase) {
  const ordinal = await ledger.recordAttempt({ purpose: `native-fixed-${testCase.id}`, worker: target.origin });
  let status = null;
  try {
    const response = await fetch(new URL(`/run/${testCase.id}`, target), {
      method: 'POST',
      headers: { authorization: `Bearer ${token}` },
      redirect: 'error',
      signal: AbortSignal.timeout(15000),
    });
    status = response.status;
    const body = await response.text();
    await ledger.recordResult(ordinal, { outcome: 'response', status });
    return { status, body };
  } catch (error) {
    const causeCode = safeTransportCauseCode(error?.cause?.code);
    await ledger.recordResult(ordinal, { outcome: 'transport-error', status, error: error instanceof Error ? error.name : 'Error', ...(causeCode ? { causeCode } : {}) });
    throw error;
  }
}

const results = [];
try {
  for (const testCase of cases) {
    const response = await request(testCase);
    const expectedStatus = testCase.expectedErrorCode ? 422 : 200;
    assert.equal(response.status, expectedStatus, `${testCase.id} expected HTTP ${expectedStatus}`);
    const result = JSON.parse(response.body);
    assert.equal(result.suite, 'native-cloud-acceptance-v1');
    assert.equal(result.id, testCase.id);
    const expectedCalls = testCase.expectedPortCalls ?? {
      https: testCase.upstreamTransport === 'https' ? 1 : 0,
      tcp: testCase.upstreamTransport === 'tcp' ? 1 : 0,
      connect: 0,
    };
    assert.deepEqual(result.portCalls, expectedCalls, `${testCase.id} controlled port call mismatch`);
    if (testCase.expectedErrorCode) {
      assert.equal(result.error?.code, testCase.expectedErrorCode, `${testCase.id} failure code mismatch`);
      results.push({ id: result.id, mode: testCase.mode, status: response.status, expectedFailure: result.error.code, controlledPortsMatched: true });
    } else {
      assert.equal(result.responseHex, testCase.expectedWireHex, `${testCase.id} fixed response wire mismatch`);
      results.push({ id: result.id, mode: result.mode, status: response.status, matchedFixedWire: true, controlledPortsMatched: true });
    }
  }
  console.log(JSON.stringify({ suite: 'native-cloud-acceptance-v1', requestsUsed: cases.length, cumulativeAttempts: ledger.attempts, maxRequests: ledger.requestLimit, ledger: ledger.filePath, worker: target.origin, results, cpuTelemetry: 'not measured; no Cloudflare CPU export queried' }));
} finally {
  await ledger.close();
}
