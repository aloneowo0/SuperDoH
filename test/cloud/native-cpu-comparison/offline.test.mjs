import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { Miniflare } from 'miniflare';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import './build.mjs';
import { cases } from './fixtures.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const baselinePath = path.join(root, '.acceptance/native-cpu-comparison/baseline/worker.js');
const candidatePath = path.join(root, '.acceptance/native-cpu-comparison/candidate/worker.js');
const token = 'offline-cpu-test-token-not-for-cloud';
const expiresAt = String(Date.now() + 60_000);
const baseBindings = { CPU_BENCH_TOKEN: token, CPU_BENCH_EXPIRES_AT: expiresAt, DNS_LIMITS: JSON.stringify({ maxExecutionTimeMs: 3000, maxWork: 65536, maxQueryBytes: 4096, maxResponseBytes: 16384 }) };
const baseline = new Miniflare({
  modules: true, modulesRoot: root, scriptPath: baselinePath,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  bindings: baseBindings, outboundService: () => { throw new Error('CPU comparison fixture must not access the network.'); },
});
const candidate = new Miniflare({
  modules: true, modulesRoot: root, scriptPath: candidatePath,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  bindings: baseBindings, outboundService: () => { throw new Error('CPU comparison fixture must not access the network.'); },
});
after(async () => { await Promise.all([baseline.dispose(), candidate.dispose()]); });

async function invoke(mf, testCase, sample = 1, bodyToken = token) {
  return mf.dispatchFetch(`https://cpu-bench.test/run/${testCase.id}/${String(sample).padStart(2, '0')}`, {
    method: 'POST', headers: { origin: 'null', 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify({ token: bodyToken, caseId: testCase.id, sample }),
  });
}

for (const testCase of cases) {
  test(`${testCase.id}: legacy snapshot and Native core return the exact same fixed wire`, async () => {
    const baselineResponse = await invoke(baseline, testCase);
    const candidateResponse = await invoke(candidate, testCase);
    assert.equal(baselineResponse.status, 200, await baselineResponse.clone().text());
    assert.equal(candidateResponse.status, 200, await candidateResponse.clone().text());
    assert.equal(baselineResponse.headers.get('access-control-allow-origin'), '*');
    assert.equal(candidateResponse.headers.get('access-control-allow-origin'), '*');
    const baselineBody = await baselineResponse.json();
    const candidateBody = await candidateResponse.json();
    const expectedHash = createHash('sha256').update(Buffer.from(testCase.expectedWireHex, 'hex')).digest('hex');
    assert.equal(testCase.expectedWireSha256, expectedHash);
    assert.deepEqual(baselineBody, {
      suite: 'native-cpu-comparison-v1', variant: 'baseline', caseId: testCase.id, sample: 1,
      wireSha256: expectedHash,
    });
    assert.deepEqual(candidateBody, {
      suite: 'native-cpu-comparison-v1', variant: 'candidate', caseId: testCase.id, sample: 1,
      wireSha256: expectedHash,
    });
  });
}

test('the benchmark wrapper exposes only fixed route shapes and no preflight route', async () => {
  const testCase = cases[0];
  assert.equal((await invoke(candidate, testCase, 0)).status, 404);
  assert.equal((await invoke(candidate, testCase, 11)).status, 404);
  const options = await candidate.dispatchFetch(`https://cpu-bench.test/run/${testCase.id}/01`, { method: 'OPTIONS', headers: { origin: 'null' } });
  assert.equal(options.status, 404);
  const wrongOrigin = await candidate.dispatchFetch(`https://cpu-bench.test/run/${testCase.id}/01`, {
    method: 'POST', headers: { origin: 'https://attacker.invalid', 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify({ token, caseId: testCase.id, sample: 1 }),
  });
  assert.equal(wrongOrigin.status, 403);
});

test('the benchmark gate accepts the token only in a bounded simple-request body', async () => {
  const testCase = cases[0];
  const wrong = await invoke(candidate, testCase, 1, 'wrong-token');
  assert.equal(wrong.status, 401);
  const noAuth = await candidate.dispatchFetch(`https://cpu-bench.test/run/${testCase.id}/01`, {
    method: 'POST', headers: { origin: 'null', 'content-type': 'text/plain;charset=UTF-8', authorization: `Bearer ${token}` },
    body: JSON.stringify({ token: 'wrong-token', caseId: testCase.id, sample: 1 }),
  });
  assert.equal(noAuth.status, 400);
  assert.equal(noAuth.headers.get('access-control-allow-origin'), '*');
});
