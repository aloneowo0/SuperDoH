import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { Miniflare } from 'miniflare';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import './build.mjs';
import { cases } from './fixtures.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const bundlePath = path.join(root, '.acceptance/native-cloud-acceptance/worker.js');
const mf = new Miniflare({
  modules: true,
  modulesRoot: root,
  scriptPath: bundlePath,
  compatibilityDate: '2026-10-19',
  compatibilityFlags: ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [
    { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
    { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
  ],
  bindings: { ACCEPTANCE_TOKEN: 'offline-test-token', ACCEPTANCE_EXPIRES_AT: String(Date.now() + 60 * 60 * 1000) },
  outboundService: () => { throw new Error('Offline Native acceptance must not access the network.'); },
});
after(() => mf.dispose());

async function execute(id, token = 'offline-test-token') {
  return mf.dispatchFetch(`https://native-acceptance.test/run/${id}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}` },
  });
}

for (const vector of cases) {
  test(`${vector.id} completes through executeDnsPlan`, async () => {
    const response = await execute(vector.id);
    const body = await response.json();
    assert.equal(body.suite, 'native-cloud-acceptance-v1');
    assert.equal(body.id, vector.id);
    assert.deepEqual(body.portCalls, vector.expectedPortCalls ?? {
      https: vector.upstreamTransport === 'https' ? 1 : 0,
      tcp: vector.upstreamTransport === 'tcp' ? 1 : 0,
      connect: 0,
    });
    if (vector.expectedErrorCode) {
      assert.equal(response.status, 422, JSON.stringify(body));
      assert.equal(body.error?.code, vector.expectedErrorCode);
      if (vector.expectedEventCode) assert.ok(body.events?.some(event => event.code === vector.expectedEventCode));
      return;
    }
    assert.equal(response.status, 200, JSON.stringify(body));
    assert.equal(body.mode, vector.mode);
    assert.equal(body.responseHex, vector.expectedWireHex);
    if (vector.expectedEventCode) {
      assert.ok(body.events?.some(event => event.code === vector.expectedEventCode));
      assert.deepEqual(body.events.find(event => event.code === vector.expectedEventCode).location.steps, vector.expectedEventPath);
    }
  });
}

test('fixed suite rejects unauthenticated access and unknown vectors', async () => {
  assert.equal((await execute(cases[0].id, 'wrong-token')).status, 401);
  assert.equal((await execute('not-a-fixed-case')).status, 400);
});
