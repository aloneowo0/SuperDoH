import assert from 'node:assert/strict';
import { access, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runAcceptanceRunner } from './runner-process.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const runnerPath = path.join(root, 'test', 'cloud', 'native-acceptance', 'runner.mjs');
const fakeToken = 'fixture-only-bearer-not-a-secret';
const secretStyle = 'sk_test_fixture_secret_not_real';
const privateUrl = 'https://private.fixture.invalid/path?token=not-real';

for (const variant of [
  { name: 'allowlisted cause', code: 'ECONNREFUSED', message: 'local transport failed', expectedCauseCode: 'ECONNREFUSED' },
  { name: 'URL-shaped cause', code: privateUrl, message: `transport failure at ${privateUrl}`, forbidden: [privateUrl] },
  { name: 'secret-shaped cause', code: secretStyle, message: `Bearer ${secretStyle}`, forbidden: [secretStyle, 'Bearer'] },
  { name: 'missing cause', code: undefined, message: 'local transport failed' },
]) {
  test(`actual acceptance runner records only safe transport diagnostics: ${variant.name}`, async () => {
    const temp = await mkdtemp(path.join(os.tmpdir(), 'native-acceptance-child-test-'));
    const ledgerPath = path.join(temp, 'ledger.jsonl');
    const markerPath = path.join(temp, 'fetch-calls.jsonl');
    const preloadPath = path.join(temp, 'fetch-fault.mjs');
    try {
      await writeFile(preloadPath, [
        "import { appendFile } from 'node:fs/promises';",
        'globalThis.fetch = async (input, init = {}) => {',
        `  await appendFile(process.env.TEST_FETCH_MARKER, JSON.stringify({ url: String(input), method: init.method ?? 'GET' }) + ${JSON.stringify('\n')});`,
        `  const cause = new Error(process.env.TEST_CAUSE_MESSAGE);`,
        '  if (process.env.TEST_CAUSE_CODE) cause.code = process.env.TEST_CAUSE_CODE;',
        '  throw process.env.TEST_MISSING_CAUSE === "1" ? new TypeError("fetch failed") : new TypeError("fetch failed", { cause });',
        '};',
        '',
      ].join('\n'));

      const workerOrigin = 'https://fixture.invalid';
      const childEnv = {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TEST_FETCH_MARKER: markerPath,
        TEST_CAUSE_CODE: variant.code ?? '',
        TEST_CAUSE_MESSAGE: variant.message,
        TEST_MISSING_CAUSE: variant.code === undefined ? '1' : '0',
        NATIVE_CLOUD_ACCEPTANCE_URL: workerOrigin,
        NATIVE_CLOUD_ACCEPTANCE_TOKEN: fakeToken,
        NATIVE_CLOUD_ACCEPTANCE_EXPIRES_AT: String(Date.now() + 60_000),
        NATIVE_CLOUD_LEDGER: ledgerPath,
      };
      const child = await runAcceptanceRunner({
        runnerPath,
        cwd: root,
        env: childEnv,
        baselineAttempts: 0,
        workerOrigin,
        timeout: 10_000,
        nodeArgs: ['--import', pathToFileURL(preloadPath).href],
      });
      assert.equal(child.ok, false);
      assert.equal(child.diagnostic.exitCode, 1);
      assert.equal(child.diagnostic.requestsUsed, 1);
      assert.equal(child.diagnostic.attempts.length, 1);
      assert.deepEqual(child.diagnostic.attempts[0], {
        ordinal: 1,
        purpose: 'native-fixed-fixed-a-answer',
        outcome: 'transport-error',
        status: null,
        error: 'TypeError',
        ...(variant.expectedCauseCode ? { causeCode: variant.expectedCauseCode } : {}),
      });

      const calls = (await readFile(markerPath, 'utf8')).trimEnd().split('\n').map(JSON.parse);
      assert.deepEqual(calls, [{ url: `${workerOrigin}/run/fixed-a-answer`, method: 'POST' }]);
      const ledgerText = await readFile(ledgerPath, 'utf8');
      const ledgerRows = ledgerText.trimEnd().split('\n').map(JSON.parse);
      assert.equal(ledgerRows.length, 2, 'the first transport failure stops the runner without retry');
      assert.deepEqual(ledgerRows.map(({ type, ordinal }) => [type, ordinal]), [['attempt', 1], ['result', 1]]);
      for (const value of [fakeToken, ...(variant.forbidden ?? [])]) {
        assert.equal(JSON.stringify(child).includes(value), false, 'sanitized child summary must not contain sensitive text');
        assert.equal(ledgerText.includes(value), false, 'temporary ledger must not contain sensitive text');
      }
      await assert.rejects(access(`${ledgerPath}.lock`), { code: 'ENOENT' });
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
}
