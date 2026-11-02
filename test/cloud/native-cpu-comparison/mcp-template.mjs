import { cases } from './fixtures.mjs';
import { makePageScript as makeBoundedPageScript } from './page-driver.mjs';

const suite = 'native-cpu-comparison-v1';
const variants = ['baseline', 'candidate'];
const maxRequests = 40;
const bodyLimit = 64 * 1024;
const totalDeadlineMs = 60_000;
const perRequestTimeoutMs = 8_000;
const hashPattern = /^[a-f0-9]{64}$/;
const tokenPattern = /^[A-Za-z0-9_-]{32,256}$/;
const allowedFailures = new Set(['fetch-failed', 'http-status', 'invalid-response', 'result-mismatch', 'deadline-exceeded', 'driver-failed', 'request-cap']);

export function expectedRequestSchedule() {
  const schedule = [];
  for (const testCase of cases) {
    for (let sample = 1; sample <= testCase.sampleCount; sample++) {
      const order = sample % 2 === 1 ? ['baseline', 'candidate'] : ['candidate', 'baseline'];
      for (const variant of order) schedule.push({ variant, caseId: testCase.id, sample });
    }
  }
  return Object.freeze(schedule);
}

function validateWorker(worker, expectedVariant, now = Date.now()) {
  if (!worker || worker.variant !== expectedVariant || typeof worker.name !== 'string' || !tokenPattern.test(worker.token ?? '')) {
    throw new TypeError(`Invalid ${expectedVariant} CPU Worker descriptor.`);
  }
  const match = worker.name.match(/^superdoh-cpu-(baseline|candidate)-([a-z0-9]{4,12})$/);
  if (!match || match[1] !== expectedVariant) throw new TypeError(`Invalid isolated ${expectedVariant} Worker name.`);
  const url = new URL(worker.url);
  const hostPattern = new RegExp('^' + worker.name + '\\.([a-z0-9-]+)\\.workers\\.dev$');
  const hostMatch = url.hostname.match(hostPattern);
  if (url.protocol !== 'https:' || url.port || url.username || url.password || url.pathname !== '/' || url.search || url.hash || !hostMatch) {
    throw new TypeError(`Invalid isolated ${expectedVariant} Worker origin.`);
  }
  if (worker.serviceName !== undefined && worker.serviceName !== worker.name) throw new TypeError(`Worker service name does not match ${expectedVariant} target.`);
  const expiresAt = Number(worker.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + 30 * 60 * 1000) throw new TypeError(`Invalid ${expectedVariant} Worker expiry.`);
  return { variant: expectedVariant, name: worker.name, origin: url.origin, accountSubdomain: hostMatch[1], token: worker.token, expiresAt };
}

function regexEscape(value) { return value.replace(/[./]/g, '\\$&'); }

function makePageScript(workers) {
  return makeBoundedPageScript({
    workers,
    schedule: expectedRequestSchedule(),
    suite,
    maxRequests,
    bodyLimit,
    totalDeadlineMs,
    perRequestTimeoutMs,
    expectedHashes: Object.fromEntries(cases.map(testCase => [testCase.id, testCase.expectedWireSha256])),
  });
}

export function buildBrowserContentRequest({ baseline, candidate }) {
  const now = Date.now();
  const validated = { baseline: validateWorker(baseline, 'baseline', now), candidate: validateWorker(candidate, 'candidate', now) };
  if (validated.baseline.accountSubdomain !== validated.candidate.accountSubdomain) {
    throw new TypeError('Baseline and candidate must be isolated Workers from the same workers.dev account.');
  }
  const baselineSuffix = validated.baseline.name.match(/-([a-z0-9]{4,12})$/)?.[1];
  const candidateSuffix = validated.candidate.name.match(/-([a-z0-9]{4,12})$/)?.[1];
  if (!baselineSuffix || baselineSuffix !== candidateSuffix || validated.baseline.expiresAt !== validated.candidate.expiresAt) {
    throw new TypeError('Baseline and candidate Worker suffixes and expiries must match.');
  }
  const workers = {
    baseline: { variant: 'baseline', origin: validated.baseline.origin, token: validated.baseline.token },
    candidate: { variant: 'candidate', origin: validated.candidate.origin, token: validated.candidate.token },
  };
  const patterns = variants.map(variant => {
    const origin = regexEscape(workers[variant].origin);
    return `/^${origin}\\/run\\/(fixed-a-answer|fixed-aaaa-answer)\\/(0[1-9]|10)$/`;
  });
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>CPU comparison</title></head><body><pre id="cpu-report">pending</pre><script>${makePageScript(workers)}</script></body></html>`;
  return Object.freeze({
    html,
    allowRequestPattern: patterns,
    allowResourceTypes: ['fetch'],
    waitForSelector: { selector: 'html[data-cpu-ready="true"]', timeout: totalDeadlineMs + 10_000 },
  });
}

function escapeHtml(value) {
  return value.replace(/&quot;/g, '"').replace(/&#39;|&#x27;/gi, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

export function parseSafeBrowserReport(renderedHtml) {
  if (typeof renderedHtml !== 'string' || renderedHtml.length > 1_000_000) throw new TypeError('Invalid Browser Rendering result.');
  const match = renderedHtml.match(/<pre\b[^>]*\bid=["']cpu-report["'][^>]*>([\s\S]*?)<\/pre>/i);
  if (!match) throw new TypeError('Missing safe CPU comparison report.');
  let parsed;
  try { parsed = JSON.parse(escapeHtml(match[1])); }
  catch { throw new TypeError('Malformed safe CPU comparison report.'); }
  const expectedKeys = ['attemptedRequests', 'attempts', 'failure', 'plannedRequests', 'suite'];
  if (!parsed || Object.keys(parsed).sort().join(',') !== expectedKeys.join(',') || parsed.suite !== suite || parsed.plannedRequests !== maxRequests ||
      !Number.isSafeInteger(parsed.attemptedRequests) || parsed.attemptedRequests < 0 || parsed.attemptedRequests > maxRequests ||
      !Array.isArray(parsed.attempts) || parsed.attempts.length !== parsed.attemptedRequests ||
      (parsed.failure !== null && !allowedFailures.has(parsed.failure))) throw new TypeError('Invalid safe CPU comparison report.');
  const schedule = expectedRequestSchedule();
  const attempts = parsed.attempts.map((row, index) => {
    const expected = schedule[index];
    if (!row || !expected || row.variant !== expected.variant || row.caseId !== expected.caseId || row.sample !== expected.sample) {
      throw new TypeError('CPU report does not match the fixed schedule prefix.');
    }
    if (row.outcome === 'transport-unknown') {
      if (index !== parsed.attempts.length - 1 || Object.keys(row).sort().join(',') !== 'caseId,outcome,sample,variant') throw new TypeError('Invalid unknown transport row.');
      return { ...expected, outcome: 'transport-unknown' };
    }
    if (row.outcome !== 'response' || !Number.isSafeInteger(row.status) || row.status < 100 || row.status > 599) throw new TypeError('Invalid response row.');
    if (row.status === 200) {
      const keys = Object.keys(row).sort().join(',');
      if (keys !== 'caseId,outcome,sample,status,variant,wireSha256' || !hashPattern.test(row.wireSha256)) throw new TypeError('Invalid response hash row.');
      const expectedHash = cases.find(testCase => testCase.id === expected.caseId).expectedWireSha256;
      if (row.wireSha256 !== expectedHash) throw new TypeError('Unexpected fixed answer wire hash.');
      return { ...expected, outcome: 'response', status: 200, wireSha256: row.wireSha256 };
    }
    if (Object.keys(row).sort().join(',') !== 'caseId,outcome,sample,status,variant') throw new TypeError('Unexpected fields in non-200 response row.');
    if (index !== parsed.attempts.length - 1) throw new TypeError('A failed response must terminate the schedule.');
    return { ...expected, outcome: 'response', status: row.status };
  });
  if (parsed.failure === null && (attempts.length !== maxRequests || attempts.some(row => row.outcome !== 'response' || row.status !== 200))) {
    throw new TypeError('A successful report must contain the complete fixed schedule.');
  }
  if (parsed.failure === 'http-status' && attempts.at(-1)?.status === 200) throw new TypeError('HTTP failure report has a successful final response.');
  if (parsed.failure === 'fetch-failed' && attempts.at(-1)?.outcome !== 'transport-unknown') throw new TypeError('Fetch failure report has no unknown request.');
  return Object.freeze({ suite, usageKnown: true, plannedRequests: maxRequests, attemptedRequests: parsed.attemptedRequests, attempts, failure: parsed.failure });
}

export function cpuTelemetryQueryPlan(workers) {
  const now = Date.now();
  const baseline = validateWorker(workers?.baseline, 'baseline', now);
  const candidate = validateWorker(workers?.candidate, 'candidate', now);
  if (baseline.accountSubdomain !== candidate.accountSubdomain) throw new TypeError('Workers must belong to the same workers.dev account.');
  return Object.freeze(variants.map(variant => Object.freeze({
    variant,
    service: workers[variant].serviceName ?? workers[variant].name,
    origin: variant === 'baseline' ? baseline.origin : candidate.origin,
    triggers: Object.freeze(expectedRequestSchedule().filter(item => item.variant === variant).map(item => `/run/${item.caseId}/${String(item.sample).padStart(2, '0')}`)),
    requiredFields: Object.freeze(['$metadata.service', '$metadata.trigger', 'verified invocation CPU-time field and units', 'wall-time field']),
    sampling: '100%; invocation logs only; traces disabled',
    report: 'sample count, per-case CPU p50/p99/max, wall-time p50/p99, errors, collection window',
  })));
}

export function sanitizeTelemetry(value) {
  if (!value || typeof value !== 'object' || (value.status !== 'complete' && value.status !== 'partial') || value.unit !== 'ms' || !Array.isArray(value.groups)) {
    return Object.freeze({ status: 'unavailable', groups: [] });
  }
  const expectedPairs = new Set(variants.flatMap(variant => cases.map(testCase => `${variant}:${testCase.id}`)));
  const seen = new Set();
  const groups = value.groups.map(group => {
    const key = `${group?.variant}:${group?.caseId}`;
    if (!expectedPairs.has(key) || seen.has(key) || !Number.isSafeInteger(group.sampleCount) || group.sampleCount < 1 || group.sampleCount > 10 ||
        !Number.isSafeInteger(group.errorCount) || group.errorCount < 0 || group.errorCount > group.sampleCount ||
        ['cpuP50', 'cpuP99', 'cpuMax', 'wallP50', 'wallP99'].some(field => !Number.isFinite(group[field]) || group[field] < 0) ||
        group.cpuP50 > group.cpuP99 || group.cpuP99 > group.cpuMax || group.wallP50 > group.wallP99) {
      throw new TypeError('Invalid CPU telemetry group.');
    }
    seen.add(key);
    if (value.status === 'complete' && group.sampleCount !== 10) throw new TypeError('Complete telemetry requires ten samples in every group.');
    return {
      variant: group.variant, caseId: group.caseId, sampleCount: group.sampleCount, errorCount: group.errorCount,
      cpuP50Ms: group.cpuP50, cpuP99Ms: group.cpuP99, cpuMaxMs: group.cpuMax,
      wallP50Ms: group.wallP50, wallP99Ms: group.wallP99,
    };
  });
  if (groups.length === 0) {
    if (value.status === 'complete') throw new TypeError('Complete telemetry requires all four variant/case groups.');
    return Object.freeze({ status: 'unavailable', groups: [] });
  }
  if (value.status === 'complete' && (groups.length !== 4 || seen.size !== 4)) {
    throw new TypeError('Complete telemetry requires all four variant/case groups.');
  }
  return Object.freeze({ status: value.status, groups });
}

function plannedCases() {
  return expectedRequestSchedule().map(item => `${item.variant}:${item.caseId}:${String(item.sample).padStart(2, '0')}`);
}

function diagnostics(error) {
  const message = typeof error?.message === 'string' ? error.message : '';
  const statusMatch = /\bHTTP\s*(\d{3})\b/i.exec(message) ?? /\bstatus\s*[:=]?\s*(\d{3})\b/i.exec(message);
  const codeMatch = /"?\bcode"?\s*[:=]?\s*"?(\d{1,8})\b/i.exec(message);
  const status = Number.isSafeInteger(error?.status) && error.status >= 100 && error.status <= 599
    ? error.status
    : statusMatch ? Number(statusMatch[1]) : null;
  const code = Number.isSafeInteger(error?.code) && error.code >= 0 ? error.code : codeMatch ? Number(codeMatch[1]) : null;
  return { ...(status === null ? {} : { status }), ...(code === null ? {} : { code }) };
}

function inventoryNames(value) {
  if (!Array.isArray(value)) return null;
  const names = [];
  for (const entry of value) {
    const name = entry && typeof entry === 'object' ? entry.id ?? entry.name ?? entry.scriptName : null;
    if (typeof name !== 'string' || !name || /[\x00-\x1f\x7f]/.test(name)) return null;
    names.push(name);
  }
  return names;
}

export async function executeCpuComparison({ workers, precharge, setSecret, renderContent, deleteWorker, listWorkers }) {
  const now = Date.now();
  const validated = {
    baseline: validateWorker(workers?.baseline, 'baseline', now),
    candidate: validateWorker(workers?.candidate, 'candidate', now),
  };
  if (validated.baseline.accountSubdomain !== validated.candidate.accountSubdomain) throw new TypeError('Workers must belong to the same workers.dev account.');
  const baselineSuffix = validated.baseline.name.match(/-([a-z0-9]{4,12})$/)?.[1];
  const candidateSuffix = validated.candidate.name.match(/-([a-z0-9]{4,12})$/)?.[1];
  if (!baselineSuffix || baselineSuffix !== candidateSuffix || validated.baseline.expiresAt !== validated.candidate.expiresAt) {
    throw new TypeError('Baseline and candidate Worker suffixes and expiries must match.');
  }
  if ([precharge, setSecret, renderContent, deleteWorker, listWorkers].some(fn => typeof fn !== 'function')) {
    throw new TypeError('CPU comparison requires precharge, secret, Browser Rendering, delete, and inventory callbacks.');
  }
  const names = [validated.baseline.name, validated.candidate.name];
  const schedule = expectedRequestSchedule();
  const safe = {
    suite, usageKnown: true, plannedRequests: maxRequests, attemptedRequests: 0, attempts: [],
    unknownCases: [], notSent: plannedCases(), failure: null, cleanup: [],
  };
  let prechargeConfirmed = false;
  let secretsSet = false;
  let renderStarted = false;

  try {
    const reservation = await precharge(maxRequests);
    if (!reservation || reservation.confirmed !== true || !Number.isSafeInteger(reservation.firstOrdinal) || reservation.firstOrdinal < 1 ||
        !Number.isSafeInteger(reservation.lastOrdinal) || reservation.lastOrdinal !== reservation.firstOrdinal + maxRequests - 1 || reservation.reserved !== maxRequests) {
      safe.failure = 'precharge-failed';
      return safe;
    }
    prechargeConfirmed = true;
    await setSecret(validated.baseline.name, 'CPU_BENCH_TOKEN', validated.baseline.token);
    await setSecret(validated.candidate.name, 'CPU_BENCH_TOKEN', validated.candidate.token);
    secretsSet = true;
    const request = buildBrowserContentRequest(workers);
    safe.usageKnown = false;
    safe.attemptedRequests = null;
    safe.attempts = [];
    safe.unknownCases = plannedCases();
    safe.notSent = [];
    renderStarted = true;
    let rendered;
    try { rendered = await renderContent(request); }
    catch (error) {
      safe.failure = 'browser-render-failed';
      safe.diagnostics = diagnostics(error);
      return safe;
    }
    const pageHtml = typeof rendered === 'string' ? rendered : rendered?.result;
    if (rendered?.success === false || typeof pageHtml !== 'string' || [validated.baseline.token, validated.candidate.token].some(token => pageHtml.includes(token))) {
      safe.failure = 'invalid-or-secret-bearing-result';
      return safe;
    }
    let report;
    try { report = parseSafeBrowserReport(pageHtml); }
    catch {
      safe.failure = 'invalid-or-missing-report';
      return safe;
    }
    safe.usageKnown = true;
    safe.attemptedRequests = report.attemptedRequests;
    safe.attempts = report.attempts;
    safe.unknownCases = report.attempts.filter(item => item.outcome === 'transport-unknown').map(item => `${item.variant}:${item.caseId}:${String(item.sample).padStart(2, '0')}`);
    safe.notSent = schedule.slice(report.attemptedRequests).map(item => `${item.variant}:${item.caseId}:${String(item.sample).padStart(2, '0')}`);
    safe.failure = report.failure;
    if (safe.failure === null && (report.attemptedRequests !== maxRequests || report.attempts.length !== maxRequests)) safe.failure = 'invalid-or-missing-report';
  } catch {
    if (!prechargeConfirmed) safe.failure = 'precharge-failed';
    else if (!secretsSet) safe.failure = 'secret-put-failed';
    else if (renderStarted) {
      safe.usageKnown = false;
      safe.attemptedRequests = null;
      safe.attempts = [];
      safe.unknownCases = plannedCases();
      safe.notSent = [];
      safe.failure = 'browser-render-failed';
    } else {
      safe.failure = 'template-failed';
    }
  } finally {
    const deleted = await Promise.allSettled(names.map(name => deleteWorker(name)));
    safe.cleanup = deleted.map((result, index) => ({ worker: index === 0 ? 'baseline' : 'candidate', deleted: result.status === 'fulfilled' }));
    try {
      const inventory = inventoryNames(await listWorkers());
      if (inventory === null) safe.cleanup = safe.cleanup.map(item => ({ ...item, stillListed: null, inventoryConfirmed: false }));
      else {
        const listed = new Set(inventory);
        safe.cleanup = safe.cleanup.map((item, index) => ({ ...item, stillListed: listed.has(names[index]), inventoryConfirmed: true }));
      }
    } catch {
      safe.cleanup = safe.cleanup.map(item => ({ ...item, stillListed: null, inventoryConfirmed: false }));
    }
    const cleanupOkay = safe.cleanup.length === 2 && safe.cleanup.every(item => item.deleted === true && item.inventoryConfirmed === true && item.stillListed === false);
    const functionalPass = safe.failure === null && safe.usageKnown === true && safe.attemptedRequests === maxRequests && safe.attempts.length === maxRequests && safe.attempts.every(item => item.outcome === 'response' && item.status === 200);
    safe.cleanupFailure = !cleanupOkay;
    safe.cleanupFailureCode = cleanupOkay ? null : safe.cleanup.some(item => item.deleted !== true) ? 'delete-failed' : safe.cleanup.some(item => item.inventoryConfirmed !== true) ? 'inventory-unconfirmed' : 'target-still-listed';
    safe.passed = functionalPass && cleanupOkay;
    if (!cleanupOkay && safe.failure === null) safe.failure = 'cleanup-failed';
  }
  return safe;
}
