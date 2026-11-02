import { open, readFile, mkdir, unlink } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

/** Acquire the shared append-only request ledger lock and validate its ordinal sequence. */
export async function acquireRequestLedger({ filePath, requestLimit = 200, requiredAttempts = 1 }) {
  if (typeof filePath !== 'string' || !filePath || !Number.isSafeInteger(requestLimit) || requestLimit < 1 ||
      !Number.isSafeInteger(requiredAttempts) || requiredAttempts < 0) {
    throw new TypeError('Invalid shared request ledger options.');
  }
  const ledgerPath = resolve(filePath);
  const lockPath = `${ledgerPath}.lock`;
  await mkdir(dirname(ledgerPath), { recursive: true });
  let lock;
  try { lock = await open(lockPath, 'wx', 0o600); }
  catch (error) {
    if (error?.code === 'EEXIST') throw new Error(`Ledger is locked (${lockPath}); refusing to issue requests.`);
    throw error;
  }

  let closed = false;
  let attemptPending = false;
  let attempts = 0;
  const close = async () => {
    if (closed) return;
    closed = true;
    await lock.close();
    await unlink(lockPath).catch(error => { if (error?.code !== 'ENOENT') throw error; });
  };
  try {
    const raw = await readFile(ledgerPath, 'utf8').catch(error => error?.code === 'ENOENT' ? '' : Promise.reject(error));
    if (raw !== '' && !raw.endsWith('\n')) throw new Error('Cloud request ledger has an unterminated final line; refusing to append.');
    const lines = raw === '' ? [] : raw.split('\n');
    if (lines.at(-1) === '') lines.pop();
    for (const line of lines) {
      if (!line) throw new Error('Cloud request ledger contains a blank/corrupt line; refusing to run.');
      const record = JSON.parse(line);
      if (!record || typeof record !== 'object' || Array.isArray(record) || (record.type !== 'attempt' && record.type !== 'result')) {
        throw new Error('Cloud request ledger contains an unknown record type; refusing to run.');
      }
      if (record.type === 'attempt') {
        if (!Number.isSafeInteger(record.ordinal) || record.ordinal !== attempts + 1 || typeof record.purpose !== 'string' || !record.purpose || typeof record.worker !== 'string' || !record.worker) {
          throw new Error('Cloud request ledger attempt sequence is corrupt; refusing to run.');
        }
        attempts++;
      } else if (!Number.isSafeInteger(record.ordinal) || record.ordinal < 1 || record.ordinal > attempts || typeof record.outcome !== 'string') {
        throw new Error('Cloud request ledger result record is corrupt; refusing to run.');
      }
    }
    if (requestLimit - attempts < requiredAttempts) {
      throw new Error(`Need ${requiredAttempts} remaining epic requests; ledger has ${requestLimit - attempts}/${requestLimit}. No request sent.`);
    }
  } catch (error) {
    await close();
    throw error;
  }

  async function append(record) {
    if (closed) throw new Error('Shared request ledger is closed.');
    const file = await open(ledgerPath, 'a', 0o600);
    try { await file.write(`${JSON.stringify(record)}\n`); await file.sync(); }
    finally { await file.close(); }
  }

  return Object.freeze({
    filePath: ledgerPath,
    requestLimit,
    get attempts() { return attempts; },
    async recordAttempt({ purpose, worker }) {
      if (typeof purpose !== 'string' || !purpose || typeof worker !== 'string' || !worker) throw new TypeError('Ledger attempt requires a purpose and worker.');
      if (attemptPending) throw new Error('A shared ledger attempt is already being recorded.');
      if (attempts >= requestLimit) throw new Error(`Shared request ledger limit ${requestLimit} is exhausted.`);
      attemptPending = true;
      const ordinal = attempts + 1;
      try {
        await append({ type: 'attempt', ordinal, at: new Date().toISOString(), purpose, worker });
        attempts = ordinal;
        return ordinal;
      } finally {
        attemptPending = false;
      }
    },
    async recordResult(ordinal, result) {
      if (!Number.isSafeInteger(ordinal) || ordinal < 1 || ordinal > attempts || !result || typeof result !== 'object' || Array.isArray(result)) {
        throw new TypeError('Invalid shared request ledger result.');
      }
      await append({ ...result, type: 'result', ordinal, at: new Date().toISOString() });
    },
    close,
  });
}
