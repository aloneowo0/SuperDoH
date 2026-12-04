import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(testDir, '..');
const repoRoot = path.resolve(pkgRoot, '../..');
const fixturesDir = path.join(testDir, 'fixtures');

const require = createRequire(path.join(repoRoot, 'package.json'));
const { Miniflare } = require('miniflare');

const meta = JSON.parse(await fs.readFile(path.join(fixturesDir, 'meta.json'), 'utf8'));
const certificates = JSON.parse(await fs.readFile(path.join(fixturesDir, 'certificates.json'), 'utf8'));

describe('Cloudflare workerd verification (@superdoh/ech-probe, no_nodejs_compat)', () => {
  it('passes all 60 offline tests and entrypoint checks inside workerd 1.20261019.1 with zero Node compat', async () => {
    const mf = new Miniflare({
      modules: true,
      scriptPath: path.join(pkgRoot, 'test/workerd-worker.js'),
      modulesRoot: pkgRoot,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }],
    });

    try {
      const res = await mf.dispatchFetch('https://ech-probe.test/', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ meta, certificates }),
      });
      const body = await res.json();
      assert.equal(res.status, 200, JSON.stringify(body));
      assert.equal(body.failed, 0);
      assert.equal(body.passed, 60);
      assert.equal(body.preCancelledOk, true);
      assert.equal(body.guardOk, true);
      assert.ok(body.defaultRoots >= 100);
    } finally {
      await mf.dispose();
    }
  });
});
