import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Miniflare } from 'miniflare';
import './build.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../../..');
const script = path.join(root, '.acceptance/ecs-20261028/dist/scope-check.js');
const worker = new Miniflare({ modules: true, modulesRoot: root, scriptPath: script,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('Native ECS scope suite must not access the network.'); },
});
after(() => worker.dispose());

test('ECS scope, identity restoration, and cache boundaries run in the bundled Native Worker offline', async () => {
  const response = await worker.dispatchFetch('https://ecs-scope-offline.test/');
  const result = await response.json();
  assert.equal(response.status, 200, JSON.stringify(result));
  assert.equal(result.pass, true, JSON.stringify(result.failures));
  assert.ok(Object.keys(result.checks).length >= 10);
});
