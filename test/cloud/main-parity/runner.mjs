import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout } from 'node:timers/promises';
import { setGlobalProxyFromEnv } from 'node:http';
import { acquireRequestLedger } from '../request-ledger.mjs';
import { mainParityRequestUrl } from './request-url.mjs';

setGlobalProxyFromEnv();
const suites = ['core', ...Array.from({ length: 6 }, (_, i) => `map${i}`), 'ipv6', 'https0', 'https1', 'https2', 'https3', 'fallback', 'addresses', 'controls'];
const counts = { core: 9, map0: 5, map1: 5, map2: 5, map3: 5, map4: 5, map5: 4, ipv6: 5, https0: 3, https1: 3, https2: 3, https3: 3, fallback: 6, addresses: 6, controls: 5 };
const dir = fileURLToPath(new URL('../../../.acceptance/main-parity-20261028/', import.meta.url));
const access = JSON.parse(await fs.readFile(path.join(dir, 'access.json'), 'utf8'));
const selected = process.env.PARITY_SUITES ? JSON.parse(process.env.PARITY_SUITES) : suites;
if (!Array.isArray(selected) || !selected.length || new Set(selected).size !== selected.length || selected.some(suite => !suites.includes(suite))) throw Error('Unapproved suite selection');
const endpoint = new URL('https://superdoh-main-parity-check-20261028.aloneowo0.workers.dev');
const ledger = await acquireRequestLedger({
  filePath: process.env.NATIVE_CLOUD_LEDGER || '.acceptance/native-cloud-ledger.jsonl',
  requestLimit: 200,
  requiredAttempts: selected.length,
});
const failed = [];
let priorStarted = 0;
try {
  for (const suite of selected) {
    if (priorStarted) await setTimeout(Math.max(0, 1050 - (Date.now() - priorStarted)));
    const ordinal = await ledger.recordAttempt({ purpose: `main-parity-${suite}`, worker: endpoint.origin });
    priorStarted = Date.now();
    const row = { ordinal, suite, status: 'attempted' };
    try {
      const response = await fetch(mainParityRequestUrl(endpoint.origin, access.check, suite), {
        method: 'POST',
        headers: { authorization: `Bearer ${access.check}` },
        redirect: 'error',
        signal: AbortSignal.timeout(20000),
      });
      row.http = response.status;
      row.body = await response.json();
      row.status = response.status === 200 && row.body.passed === true && row.body.results?.length === counts[suite] && row.body.results.every(result => result.passed === true) ? 'passed' : 'failed';
      await ledger.recordResult(ordinal, { outcome: 'response', status: response.status, suite, passed: row.status === 'passed' });
    } catch (error) {
      row.status = 'failed';
      row.error = error.name ?? 'REQUEST_FAILED';
      await ledger.recordResult(ordinal, { outcome: 'transport-error', status: row.http ?? null, suite, error: row.error });
    }
    if (row.status !== 'passed') failed.push(suite);
    console.log(JSON.stringify(row));
  }
  if (failed.length) throw Error(`Failed cloud suites: ${failed.join(', ')}`);
  console.log(JSON.stringify({ passed: true, used: selected.length, cumulativeAttempts: ledger.attempts, requests: selected.length, maxRequests: ledger.requestLimit, ledger: ledger.filePath, cpuTelemetry: 'not measured; no Cloudflare CPU export queried' }));
} finally {
  await ledger.close();
}
