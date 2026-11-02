import { readFile, writeFile } from 'node:fs/promises';
import { setTimeout } from 'node:timers/promises';
import { setGlobalProxyFromEnv } from 'node:http';
import { fileURLToPath } from 'node:url';
import { acquireRequestLedger } from '../request-ledger.mjs';
setGlobalProxyFromEnv();
const counts = { 'ecs-scope': 15, eligibility: 18, hits: 8, isolation: 7, sources: 1, bypass: 10, pipeline: 5, ecs: 3, 'parity/core': 9,
  ...Object.fromEntries(Array.from({ length: 6 }, (_, i) => ['parity/map' + i, i === 5 ? 4 : 5])),
  'parity/ipv6': 5, 'parity/https0': 3, 'parity/https1': 3, 'parity/https2': 3, 'parity/https3': 3, 'parity/fallback': 6, 'parity/addresses': 6, 'parity/controls': 5 };
const selected = process.argv.slice(2);
if (!selected.length || new Set(selected).size !== selected.length || selected.some(s => !(s in counts))) throw Error('Pass explicit nonduplicate approved suite names.');
const dir = new URL('../../../.acceptance/padding-cache-20261028/', import.meta.url);
const access = JSON.parse(await readFile(new URL('access.json', dir), 'utf8'));
const expiry = Number(access.expires);
if (!access.endpoint || !access.key || !Number.isFinite(expiry) || expiry <= Date.now() || expiry > Date.now() + 3600000) throw Error('Suite access is invalid or expired.');
const ledger = await acquireRequestLedger({ filePath: fileURLToPath(new URL('../../../.acceptance/native-cloud-ledger.jsonl', import.meta.url)), requestLimit: 200, requiredAttempts: selected.length });
const failed = [];
let lastStartedAt = 0;
try {
  for (const suite of selected) {
    const wait = Math.max(0, 1050 - (Date.now() - lastStartedAt));
    if (wait) await setTimeout(wait);
    const ordinal = await ledger.recordAttempt({ purpose: `padding-cache/${suite}`, worker: 'padding-cache' });
    lastStartedAt = Date.now();
    const row = { ordinal, suite, status: 'attempted' };
    try {
      const response = await fetch(`${access.endpoint}/${access.key}/${suite}`, { method: 'POST', headers: { authorization: `Bearer ${access.key}` }, redirect: 'error', signal: AbortSignal.timeout(60000) });
      row.http = response.status;
      const chunks = []; let size = 0;
      for await (const chunk of response.body) { size += chunk.length; if (size > 65536) throw Error('response-too-large'); chunks.push(chunk); }
      const text = Buffer.concat(chunks).toString('utf8');
      await writeFile(new URL(`response-${ordinal}.json`, dir), text, { flag: 'wx' });
      const body = JSON.parse(text);
      row.body = body;
      row.status = response.ok && body.passed === true && body.results?.length === counts[suite] && body.results.every(r => r.passed === true) ? 'passed' : 'failed';
    } catch (error) {
      row.status = 'failed'; row.error = String(error.name ?? 'REQUEST_FAILED');
      row.cause = String(error.cause?.code ?? 'UNKNOWN');
    }
    await ledger.recordResult(ordinal, { purpose: `padding-cache/${suite}`, worker: 'padding-cache', outcome: row.status, ...(row.http === undefined ? {} : { status: row.http }), ...(row.error ? { error: row.error, cause: row.cause } : {}), resultCount: row.body?.results?.length, failed: row.body?.results?.filter(r => !r.passed).map(r => r.name) });
    if (row.status !== 'passed') failed.push(suite);
    console.log(JSON.stringify({ ordinal, suite, status: row.status, http: row.http, count: row.body?.results?.length, failed: row.body?.results?.filter(r => !r.passed), error: row.error }));
  }
  console.log(JSON.stringify({ attempts: ledger.attempts, requestLimit: ledger.requestLimit, failed }));
  if (failed.length) process.exitCode = 1;
} finally { await ledger.close(); }
