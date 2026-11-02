import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { safeTransportCauseCode } from './transport-diagnostics.mjs';

async function runChild(args, { cwd, env, timeout }) {
  return await new Promise(resolve => {
    let spawnError;
    let timedOut = false;
    const child = spawn(process.execPath, args, {
      cwd,
      env: { ...env, CI: '1' },
      stdio: 'ignore',
      windowsHide: true,
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, timeout);
    timer.unref?.();
    child.once('error', error => { spawnError = error; });
    child.once('close', (status, signal) => {
      clearTimeout(timer);
      resolve({ status, signal, errorName: spawnError?.name, timedOut });
    });
  });
}

async function readLedgerSnapshot(filePath, baselineAttempts, workerOrigin) {
  const raw = await readFile(filePath, 'utf8').catch(error => error?.code === 'ENOENT' ? '' : Promise.reject(error));
  if (raw !== '' && !raw.endsWith('\n')) throw new Error('LEDGER_UNTERMINATED');
  const records = raw === '' ? [] : raw.slice(0, -1).split('\n').map(line => JSON.parse(line));
  const attempts = [];
  const results = new Map();
  let totalAttempts = 0;
  for (const record of records) {
    if (record.type === 'attempt') {
      totalAttempts++;
      if (record.ordinal !== totalAttempts) throw new Error('LEDGER_ORDINAL_INVALID');
      attempts.push(record);
    } else if (record.type === 'result' && Number.isSafeInteger(record.ordinal) && record.ordinal >= 1 && record.ordinal <= totalAttempts) {
      results.set(record.ordinal, record);
    } else {
      throw new Error('LEDGER_RECORD_INVALID');
    }
  }
  const selected = attempts.filter(record => record.ordinal > baselineAttempts && record.worker === workerOrigin && typeof record.purpose === 'string' && record.purpose.startsWith('native-fixed-'));
  return {
    totalAttempts,
    requestsUsed: selected.length,
    attempts: selected.map(attempt => {
      const result = results.get(attempt.ordinal);
      const purpose = /^native-fixed-[a-z0-9-]{1,80}$/.test(attempt.purpose) ? attempt.purpose : 'native-fixed-unknown';
      const error = ['Error', 'TypeError', 'TimeoutError', 'AbortError', 'RangeError', 'SyntaxError'].includes(result?.error) ? result.error : undefined;
      const causeCode = safeTransportCauseCode(result?.causeCode);
      const outcome = result?.outcome === 'response' || result?.outcome === 'transport-error' ? result.outcome : 'no-result';
      const status = Number.isSafeInteger(result?.status) && result.status >= 100 && result.status <= 599 ? result.status : null;
      return {
        ordinal: attempt.ordinal,
        purpose,
        outcome,
        status,
        ...(error ? { error } : {}),
        ...(causeCode ? { causeCode } : {}),
      };
    }),
  };
}

/** Run the actual fixed-vector runner, returning only a structured ledger summary. */
export async function runAcceptanceRunner({ runnerPath, cwd, env, baselineAttempts, workerOrigin, timeout = 300_000, nodeArgs = [] }) {
  if (typeof runnerPath !== 'string' || typeof cwd !== 'string' || !env || !Number.isSafeInteger(baselineAttempts) || baselineAttempts < 0 || typeof workerOrigin !== 'string') {
    throw new TypeError('Invalid acceptance runner child options.');
  }
  const ledgerPath = env.NATIVE_CLOUD_LEDGER;
  if (typeof ledgerPath !== 'string' || !ledgerPath) throw new Error('NATIVE_CLOUD_LEDGER must identify the runner ledger for safe diagnostics.');
  const child = await runChild([...nodeArgs, runnerPath], { cwd, env, timeout });
  const ledger = await readLedgerSnapshot(ledgerPath, baselineAttempts, workerOrigin);
  if (child.error || child.status !== 0) {
    return Object.freeze({
      ok: false,
      diagnostic: Object.freeze({
        state: 'failed',
        exitCode: Number.isInteger(child.status) ? child.status : null,
        errorName: child.timedOut ? 'TimeoutError' : child.errorName ?? (child.signal ? 'Signaled' : 'ChildProcessError'),
        requestsUsed: ledger.requestsUsed,
        cumulativeAttempts: ledger.totalAttempts,
        attempts: ledger.attempts,
      }),
    });
  }
  return Object.freeze({
    ok: true,
    summary: Object.freeze({
      requestsUsed: ledger.requestsUsed,
      cumulativeAttempts: ledger.totalAttempts,
      resultsCount: ledger.attempts.filter(attempt => attempt.outcome === 'response').length,
    }),
  });
}
