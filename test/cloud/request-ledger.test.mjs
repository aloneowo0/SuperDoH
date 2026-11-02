import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile, access } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { acquireRequestLedger } from './request-ledger.mjs';

async function withLedger(run) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'superdoh-request-ledger-'));
  try { await run(path.join(dir, 'ledger.jsonl')); }
  finally { await rm(dir, { recursive: true, force: true }); }
}
const attempt = (ordinal, purpose = `case-${ordinal}`) => ({ type: 'attempt', ordinal, at: new Date(0).toISOString(), purpose, worker: 'https://fixture.invalid' });
const serialized = (...rows) => `${rows.map(row => JSON.stringify(row)).join('\n')}\n`;

await test('inherits three validated attempts and appends the next ordinal without resetting prior rows', async () => {
  await withLedger(async filePath => {
    const original = serialized(attempt(1), { type: 'result', ordinal: 1, outcome: 'response', status: 200 }, attempt(2), attempt(3));
    await writeFile(filePath, original);
    const ledger = await acquireRequestLedger({ filePath, requestLimit: 200, requiredAttempts: 1 });
    assert.equal(ledger.attempts, 3);
    const ordinal = await ledger.recordAttempt({ purpose: 'next-suite', worker: 'https://fixture.invalid' });
    assert.equal(ordinal, 4);
    await ledger.recordResult(ordinal, { outcome: 'response', status: 200 });
    await ledger.close();
    const result = await readFile(filePath, 'utf8');
    assert.ok(result.startsWith(original));
    const rows = result.trimEnd().split('\n').map(JSON.parse);
    assert.deepEqual(rows.filter(row => row.type === 'attempt').map(row => row.ordinal), [1, 2, 3, 4]);
  });
});

test('exclusive lock rejects a concurrent acquisition and releases cleanly', async () => {
  await withLedger(async filePath => {
    const first = await acquireRequestLedger({ filePath, requiredAttempts: 1 });
    await assert.rejects(acquireRequestLedger({ filePath, requiredAttempts: 1 }), /Ledger is locked/);
    await first.close();
    await assert.doesNotReject(acquireRequestLedger({ filePath, requiredAttempts: 0 }).then(ledger => ledger.close()));
  });
});

test('capacity rejection sends no request and leaves an existing ledger byte-for-byte unchanged', async () => {
  await withLedger(async filePath => {
    const original = serialized(attempt(1), attempt(2), attempt(3));
    await writeFile(filePath, original);
    await assert.rejects(acquireRequestLedger({ filePath, requestLimit: 4, requiredAttempts: 2 }), /Need 2 remaining/);
    assert.equal(await readFile(filePath, 'utf8'), original);
    await assert.rejects(access(`${filePath}.lock`), { code: 'ENOENT' });
  });
});

test('recordAttempt enforces the per-call limit and rejects overlapping ordinal reservations', async () => {
  await withLedger(async filePath => {
    const ledger = await acquireRequestLedger({ filePath, requestLimit: 1, requiredAttempts: 0 });
    const firstAttempt = ledger.recordAttempt({ purpose: 'first', worker: 'https://fixture.invalid' });
    await assert.rejects(ledger.recordAttempt({ purpose: 'overlap', worker: 'https://fixture.invalid' }), /already being recorded/);
    assert.equal(await firstAttempt, 1);
    await assert.rejects(ledger.recordAttempt({ purpose: 'over-limit', worker: 'https://fixture.invalid' }), /limit 1 is exhausted/);
    await ledger.close();
    const rows = (await readFile(filePath, 'utf8')).trim().split('\n').map(JSON.parse);
    assert.deepEqual(rows.map(row => row.ordinal), [1]);
  });
});

test('a failed attempt remains charged and is not refunded', async () => {
  await withLedger(async filePath => {
    const ledger = await acquireRequestLedger({ filePath, requestLimit: 1, requiredAttempts: 1 });
    const ordinal = await ledger.recordAttempt({ purpose: 'failing-suite', worker: 'https://fixture.invalid' });
    await ledger.recordResult(ordinal, { outcome: 'transport-error', status: null, error: 'TimeoutError' });
    await ledger.close();
    const charged = await readFile(filePath, 'utf8');
    await assert.rejects(acquireRequestLedger({ filePath, requestLimit: 1, requiredAttempts: 1 }), /Need 1 remaining/);
    assert.equal(await readFile(filePath, 'utf8'), charged);
  });
});

test('corrupt or nonconsecutive attempt ordinals are rejected without rewriting the ledger', async () => {
  await withLedger(async filePath => {
    for (const original of [
      '{not-json}\n',
      serialized(attempt(2)),
      serialized(attempt(1)) + '\n',
      JSON.stringify({ type: 'other', ordinal: 1 }) + '\n',
      JSON.stringify({ type: 'attempt', purpose: 'missing ordinal', worker: 'https://fixture.invalid' }) + '\n',
      JSON.stringify({ type: 'result', outcome: 'response' }) + '\n',
      JSON.stringify(attempt(1)),
    ]) {
      await writeFile(filePath, original);
      await assert.rejects(acquireRequestLedger({ filePath, requestLimit: 200, requiredAttempts: 1 }));
      assert.equal(await readFile(filePath, 'utf8'), original);
      await assert.rejects(access(`${filePath}.lock`), { code: 'ENOENT' });
    }
  });
});
