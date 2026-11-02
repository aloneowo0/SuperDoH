import * as http from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { acquireRequestLedger } from '../request-ledger.mjs';

const endpoint = process.env.DNS_ECS_CHECK_URL;
const token = process.env.DNS_ECS_CHECK_KEY;
if (!endpoint || !token) throw new Error('Set DNS_ECS_CHECK_URL and DNS_ECS_CHECK_KEY before running the approved cloud suite.');
const target = new URL(endpoint);
if (target.protocol !== 'https:' || target.username || target.password || target.search || target.hash) throw new Error('The fixed suite endpoint must be HTTPS without credentials, query, or fragment.');
if (typeof http.setGlobalProxyFromEnv !== 'function') throw new Error('This runner requires a Node.js version exposing node:http setGlobalProxyFromEnv.');
http.setGlobalProxyFromEnv();

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../..');
const ledgerPath = path.join(repoRoot, '.acceptance', 'native-cloud-ledger.jsonl');
const ledger = await acquireRequestLedger({ filePath: ledgerPath, requestLimit: 200, requiredAttempts: 1 });
const resultsName = process.env.DNS_ECS_CHECK_RESULTS ?? `results-${Date.now()}.json`;
const localPath = (name, prefix) => {
  if (name !== path.basename(name) || !new RegExp(`^${prefix}[A-Za-z0-9._-]*\\.json$`).test(name)) throw new Error('Results name must be a JSON basename inside the harness directory.');
  const resolved = path.resolve(here, name);
  if (path.dirname(resolved) !== path.resolve(here)) throw new Error('Results file must remain inside the harness directory.');
  return resolved;
};
const resultsPath = localPath(resultsName, 'results-');
try { await readFile(resultsPath); throw new Error(`Refusing to overwrite existing ${path.basename(resultsPath)}.`); }
catch (error) { if (error.code !== 'ENOENT') { await ledger.close(); throw error; } }

const requiredChecks = [
  'disabledDefaults', 'fullUpstreamPreflight', 'clientPrefixesAndOptPreservation', 'ipv6Truncation', 'nonBytePrefix', 'fixedNormalization',
  'incomingZeroAndPrefixCaps', 'invalidIncomingEcsRejected', 'badResponsesRejected', 'nonBytePaddingRejected', 'responseIdentityRestore', 'untrustedRequestHeadersIgnored',
  'cloudClientIpv4', 'cloudClientIpv6', 'cloudFixedSubnet', 'cloudMissingTrustedIp', 'cloudConfiguredPrefixZero', 'cloudInboundZero',
  'responseSanitized', 'notSelectedUpstreamUnaffected', 'cloudDefaultDisabled', 'doAdOtherOptAndExtendedRcode', 'extendedRcodeWithoutClientOptRejected', 'optionalRollback',
  'queryEchIsolated', 'cancelledBeforeNetwork', 'responseIdentityMismatchRejected', 'cacheResultsSuccessful', 'cacheStatsSameColo',
  'cacheStatsSameIsolate', 'cacheSameSubnetHitAndCrossSubnetMiss', 'fixedResolverBoundary',
];
let ordinal;
let resultSaved = false;
let ledgerResultSaved = false;
let parsedBody;
const state = { result: 'pending', resultsFile: resultsName };
try {
  ordinal = await ledger.recordAttempt({ purpose: 'Native ECS fixed acceptance suite', worker: 'ecs-check' });
  state.result = 'in-flight';
  const response = await fetch(target, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(20000),
  });
  const text = await response.text();
  await writeFile(resultsPath, text, { flag: 'wx' });
  resultSaved = true;
  let body;
  try { body = JSON.parse(text); } catch { throw new Error(`Suite returned non-JSON HTTP ${response.status}.`); }
  parsedBody = body;
  state.checks = body.checks ?? null;
  state.httpStatus = response.status;
  if (!response.ok) throw new Error(`Suite returned HTTP ${response.status}.`);
  if (body.suite !== 'ecs-fixed-fixtures-v2' || !body.checks || typeof body.checks !== 'object' || Array.isArray(body.checks)) {
    throw new Error('Suite response identity or checks object is invalid.');
  }
  const missing = requiredChecks.filter(name => body.checks[name] !== true);
  const unexpected = Object.keys(body.checks).filter(name => !requiredChecks.includes(name));
  const failed = [...missing, ...unexpected.map(name => `unexpected:${name}`)];
  if (failed.length || body.missing?.length) {
    state.result = 'failed';
    state.failedChecks = failed.length ? failed : body.missing;
    state.cacheStats = body.cacheStats ?? null;
    state.googleResolverError = body.googleResolverError ?? null;
    state.error = 'CHECKS_FAILED';
    await ledger.recordResult(ordinal, { outcome: 'failed', worker: 'ecs-check', status: response.status, failedChecks: state.failedChecks });
    ledgerResultSaved = true;
    throw new Error(`Cloud ECS suite failed checks: ${state.failedChecks.join(', ')}.`);
  }
  state.result = 'completed';
  state.checks = body.checks;
  state.cacheStats = body.cacheStats ?? null;
  state.googleResolverError = body.googleResolverError ?? null;
  state.limitation = body.limitation ?? null;
  await ledger.recordResult(ordinal, { outcome: 'success', worker: 'ecs-check', status: response.status, checks: requiredChecks.length });
  ledgerResultSaved = true;
  console.log(JSON.stringify({ suite: body.suite, checks: body.checks, cacheStats: body.cacheStats, googleResolverError: body.googleResolverError, limitation: body.limitation, requestCount: ledger.attempts, ledger: ledger.filePath, results: resultsName }, null, 2));
} catch (error) {
  if (!resultSaved) {
    try {
      await writeFile(resultsPath, JSON.stringify({ result: 'no-response-body', error: { name: error?.name ?? 'Error', code: error?.code ?? 'REQUEST_FAILED', message: String(error?.message ?? 'Request failed').replace(/https?:\/\/[^\s)]+/gi, '[redacted-url]').slice(0, 200) } }, null, 2), { flag: 'wx' });
      resultSaved = true;
    } catch (writeError) {
      state.resultsWriteError = String(writeError?.code ?? 'WRITE_FAILED');
    }
  }
  if (parsedBody) {
    state.checks = parsedBody.checks ?? null;
    state.cacheStats = parsedBody.cacheStats ?? null;
    state.googleResolverError = parsedBody.googleResolverError ?? null;
  }
  if (state.result !== 'failed') {
    state.result = 'failed';
    state.error = error?.name === 'TimeoutError' ? 'TIMEOUT' : String(error?.code ?? 'REQUEST_FAILED');
  }
  if (ordinal && !ledgerResultSaved) {
    try { await ledger.recordResult(ordinal, { outcome: 'failed', worker: 'ecs-check', status: state.httpStatus ?? null, error: state.error ?? 'REQUEST_FAILED' }); ledgerResultSaved = true; }
    catch (ledgerError) { state.ledgerResultError = String(ledgerError?.code ?? 'LEDGER_WRITE_FAILED'); }
  }
  throw error;
} finally {
  await ledger.close();
}
