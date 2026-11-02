import assert from 'node:assert/strict';
import { test } from 'node:test';
import vm from 'node:vm';
import {
  buildBrowserContentRequest,
  cpuTelemetryQueryPlan,
  executeCpuComparison,
  expectedRequestSchedule,
  parseSafeBrowserReport,
  sanitizeTelemetry,
} from './mcp-template.mjs';
import { cases } from './fixtures.mjs';
import { buildMcpArrowSource } from './build-mcp-arrow.mjs';

const expiresAt = Date.now() + 15 * 60 * 1000;
const workers = {
  baseline: { variant: 'baseline', name: 'superdoh-cpu-baseline-unit1', serviceName: 'superdoh-cpu-baseline-unit1', url: 'https://superdoh-cpu-baseline-unit1.account.workers.dev/', token: 'b'.repeat(40), expiresAt },
  candidate: { variant: 'candidate', name: 'superdoh-cpu-candidate-unit1', serviceName: 'superdoh-cpu-candidate-unit1', url: 'https://superdoh-cpu-candidate-unit1.account.workers.dev/', token: 'c'.repeat(40), expiresAt },
};
const receipt = { confirmed: true, firstOrdinal: 149, lastOrdinal: 188, reserved: 40 };

async function runInlinePage(html, fetchImpl, { failGlobal = false, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
  const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  assert.ok(script, 'HTML contains one inline driver script');
  const reportElement = { textContent: '' };
  const scriptNodes = [
    { removed: false, remove() { this.removed = true; } },
    { removed: false, remove() { this.removed = true; } },
  ];
  const document = {
    currentScript: scriptNodes[0],
    getElementById: id => id === 'cpu-report' ? reportElement : null,
    querySelectorAll: selector => selector === 'script' ? scriptNodes : [],
    documentElement: { dataset: {} },
  };
  const dataset = failGlobal ? new Proxy({}, { set() { throw new Error('global page failure'); } }) : document.documentElement.dataset;
  document.documentElement.dataset = dataset;
  vm.runInNewContext(script, { document, fetch: fetchImpl, JSON, String, Promise, Date, AbortController, setTimeout: setTimer, clearTimeout: clearTimer, TextDecoder, Uint8Array });
  const waitUntil = Date.now() + 500;
  while (!reportElement.textContent && Date.now() < waitUntil) await new Promise(resolve => setTimeout(resolve, 1));
  return { report: reportElement.textContent, scriptsRemoved: scriptNodes.every(node => node.removed), ready: document.documentElement.dataset.cpuReady };
}

function pageHtml(report) { return `<html><pre id="cpu-report">${JSON.stringify(report)}</pre></html>`; }
function completeReport() {
  const attempts = expectedRequestSchedule().map(item => ({
    variant: item.variant, caseId: item.caseId, sample: item.sample,
    outcome: 'response', status: 200, wireSha256: cases.find(testCase => testCase.id === item.caseId).expectedWireSha256,
  }));
  return { suite: 'native-cpu-comparison-v1', plannedRequests: 40, attemptedRequests: 40, attempts, failure: null };
}
function lifecycle(overrides = {}) {
  const calls = [];
  return {
    calls,
    precharge: async count => { calls.push(`precharge:${count}`); return receipt; },
    setSecret: async (name, binding, token) => { calls.push(`secret:${name}:${binding}`); assert.match(token, /^[A-Za-z0-9_-]{32,256}$/); },
    renderContent: async request => { calls.push(`render:${request.allowRequestPattern.length}`); return { result: pageHtml(completeReport()) }; },
    deleteWorker: async name => { calls.push(`delete:${name}`); },
    listWorkers: async () => [],
    ...overrides,
  };
}

test('Browser Rendering request is html-only and strictly allowlists the exact two Worker origins and paths', () => {
  const request = buildBrowserContentRequest(workers);
  assert.equal(typeof request.html, 'string');
  assert.equal('url' in request, false);
  assert.deepEqual(request.allowResourceTypes, ['fetch']);
  assert.equal(request.allowRequestPattern.length, 2);
  assert.ok(request.allowRequestPattern[0].includes('superdoh-cpu-baseline-unit1\\.account\\.workers\\.dev'));
  assert.ok(request.allowRequestPattern[1].includes('superdoh-cpu-candidate-unit1\\.account\\.workers\\.dev'));
  assert.match(request.allowRequestPattern[0], /fixed-a-answer\|fixed-aaaa-answer/);
  assert.match(request.html, /document\.currentScript/);
  assert.match(request.html, /querySelectorAll\('script'\)/);
  assert.match(request.html, /credentials:'omit'/);
  assert.match(request.html, /text\/plain;charset=UTF-8/);
  assert.match(request.html, /redirect:'error'/);
  assert.match(request.html, /65536/);
  assert.match(request.html, /60000/);
  assert.doesNotMatch(request.html, /Authorization|authorization|Bearer|https?:\/\/[^"']+\?.*token/);
});

test('page removes all token-bearing scripts and sends exactly 40 interleaved simple POSTs', async () => {
  const request = buildBrowserContentRequest(workers);
  const sent = [];
  const page = await runInlinePage(request.html, async (url, init) => {
    sent.push({ url, init });
    const parsed = new URL(url);
    const [, caseId, sampleText] = parsed.pathname.match(/^\/run\/([^/]+)\/(\d{2})$/) ?? [];
    const sample = Number(sampleText);
    const variant = parsed.hostname.startsWith('superdoh-cpu-baseline-') ? 'baseline' : 'candidate';
    const testCase = cases.find(item => item.id === caseId);
    assert.ok(testCase);
    assert.equal(init.method, 'POST');
    assert.equal(init.mode, 'cors');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.redirect, 'error');
    assert.ok(init.signal instanceof AbortSignal);
    assert.deepEqual(Object.keys(init.headers), ['Content-Type']);
    assert.equal(init.headers['Content-Type'], 'text/plain;charset=UTF-8');
    const body = JSON.parse(init.body);
    assert.equal(body.token, workers[variant].token);
    assert.equal(body.caseId, caseId);
    assert.equal(body.sample, sample);
    return new Response(JSON.stringify({ suite: 'native-cpu-comparison-v1', variant, caseId, sample, wireSha256: testCase.expectedWireSha256 }), {
      status: 200, headers: { 'access-control-allow-origin': '*', 'content-type': 'application/json' },
    });
  });
  assert.equal(sent.length, 40);
  assert.equal(page.scriptsRemoved, true);
  assert.equal(page.ready, 'true');
  const report = JSON.parse(page.report);
  assert.equal(report.attemptedRequests, 40);
  assert.equal(report.failure, null);
  assert.equal(report.attempts.length, 40);
  assert.doesNotMatch(page.report, /b{40}|c{40}/);
  assert.deepEqual(report.attempts.map(item => item.variant), expectedRequestSchedule().map(item => item.variant));
});

test('fetch failure keeps the real attempted count and classifies uncertainty without retry', async () => {
  const request = buildBrowserContentRequest(workers);
  let calls = 0;
  const page = await runInlinePage(request.html, async () => { calls++; throw new Error('secret raw exception'); });
  const report = JSON.parse(page.report);
  assert.equal(calls, 1);
  assert.equal(report.attemptedRequests, 1);
  assert.equal(report.attempts.length, 1);
  assert.equal(report.attempts[0].outcome, 'transport-unknown');
  assert.equal(report.failure, 'fetch-failed');
  assert.equal(page.scriptsRemoved, true);
  assert.doesNotMatch(page.report, /secret raw exception|b{40}|c{40}/);
});

test('bounded response reader stops after 64 KiB and does not retry', async () => {
  const request = buildBrowserContentRequest(workers);
  let calls = 0;
  const page = await runInlinePage(request.html, async () => {
    calls++;
    return new Response('x'.repeat(65_537), { status: 200 });
  });
  const report = JSON.parse(page.report);
  assert.equal(calls, 1);
  assert.equal(report.attemptedRequests, 1);
  assert.equal(report.failure, 'invalid-response');
  assert.equal(report.attempts[0].outcome, 'response');
  assert.equal(report.attempts[0].status, 200);
});

test('per-fetch deadline remains armed through response-body streaming', async () => {
  const request = buildBrowserContentRequest(workers);
  let abortObserved = false;
  const page = await Promise.race([
    runInlinePage(request.html, async (_url, init) => ({
      status: 200,
      body: { getReader: () => ({
        read: () => new Promise((resolve, reject) => {
          if (init.signal.aborted) { abortObserved = true; reject(new Error('aborted')); return; }
          init.signal.addEventListener('abort', () => { abortObserved = true; reject(new Error('aborted')); }, { once: true });
        }),
        releaseLock() {},
      }) },
    }), { setTimer: (callback) => setTimeout(callback, 1) }),
    new Promise((_, reject) => setTimeout(() => reject(new Error('body timer was cleared after headers')), 250)),
  ]);
  const report = JSON.parse(page.report);
  assert.equal(abortObserved, true);
  assert.equal(report.attemptedRequests, 1);
  assert.equal(report.failure, 'invalid-response');
  assert.equal(report.attempts[0].status, 200);
});

test('global driver failures retain attempted request as transport-unknown', async () => {
  const request = buildBrowserContentRequest(workers);
  const page = await runInlinePage(request.html, async () => ({ get status() { throw new Error('raw global error'); } }));
  const report = JSON.parse(page.report);
  assert.equal(report.attemptedRequests, 1);
  assert.equal(report.failure, 'driver-failed');
  assert.equal(report.attempts.length, 1);
  assert.equal(report.attempts[0].outcome, 'transport-unknown');
  assert.equal(parseSafeBrowserReport(pageHtml(report)).attemptedRequests, 1);
  assert.match(request.html, /attemptedRequests:attempted,attempts/);
  assert.match(request.html, /fail\('driver-failed'\)/);
  assert.equal(page.scriptsRemoved, true);
});

test('safe report parser enforces exact schedule prefix, identifiers, hash, and attempt count', () => {
  const parsed = parseSafeBrowserReport(pageHtml(completeReport()));
  assert.equal(parsed.usageKnown, true);
  assert.equal(parsed.attemptedRequests, 40);
  assert.equal(parsed.attempts.length, 40);
  const wrongHash = completeReport();
  wrongHash.attempts[0].wireSha256 = '0'.repeat(64);
  assert.throws(() => parseSafeBrowserReport(pageHtml(wrongHash)));
  const duplicate = completeReport();
  duplicate.attempts[1] = { ...duplicate.attempts[0] };
  assert.throws(() => parseSafeBrowserReport(pageHtml(duplicate)));
  const reordered = completeReport();
  [reordered.attempts[0], reordered.attempts[1]] = [reordered.attempts[1], reordered.attempts[0]];
  assert.throws(() => parseSafeBrowserReport(pageHtml(reordered)));
  const missing = completeReport();
  missing.attempts.pop();
  missing.attemptedRequests--;
  assert.throws(() => parseSafeBrowserReport(pageHtml(missing)));
  const validPrefix = {
    suite: 'native-cpu-comparison-v1', plannedRequests: 40, attemptedRequests: 2,
    attempts: [
      { ...completeReport().attempts[0] },
      { ...expectedRequestSchedule()[1], outcome: 'transport-unknown' },
    ], failure: 'fetch-failed',
  };
  assert.equal(parseSafeBrowserReport(pageHtml(validPrefix)).attemptedRequests, 2);
});

test('render throw, missing report, and token-bearing page produce unknown usage conservatively', async () => {
  for (const renderContent of [
    async () => { throw new Error('raw API exception'); },
    async () => ({ success: false, result: pageHtml(completeReport()) }),
    async () => ({ result: '<html>missing report</html>' }),
    async () => ({ result: `<html><script>const leaked='${workers.baseline.token}'</script>${pageHtml(completeReport())}</html>` }),
  ]) {
    const state = lifecycle({ renderContent });
    const result = await executeCpuComparison({ workers, ...state });
    assert.equal(result.usageKnown, false);
    assert.equal(result.attemptedRequests, null);
    assert.equal(result.unknownCases.length, 40);
    assert.deepEqual(result.notSent, []);
    assert.equal(JSON.stringify(result).includes(workers.baseline.token), false);
    assert.deepEqual(JSON.parse(JSON.stringify(result.cleanup.map(item => item.deleted))), [true, true]);
  }
});

test('MCP runner precharges exact ordinals, sets tokens in MCP, then renders and cleans up', async () => {
  const state = lifecycle();
  const result = await executeCpuComparison({ workers, ...state });
  assert.deepEqual(state.calls.slice(0, 4), [
    'precharge:40', `secret:${workers.baseline.name}:CPU_BENCH_TOKEN`, `secret:${workers.candidate.name}:CPU_BENCH_TOKEN`, 'render:2',
  ]);
  assert.equal(result.usageKnown, true);
  assert.equal(result.attemptedRequests, 40);
  assert.equal(result.passed, true);
  assert.equal(result.cleanupFailure, false);
  assert.equal(result.unknownCases.length, 0);
  assert.equal(result.notSent.length, 0);
  assert.equal(JSON.stringify(result).includes(workers.baseline.token), false);
  assert.equal(result.cleanup.every(item => item.stillListed === false), true);
});

test('precharge failure is not mislabeled as a secret error and cleans up both scripts', async () => {
  const state = lifecycle({ precharge: async () => { throw new Error('raw ledger failure'); } });
  const result = await executeCpuComparison({ workers, ...state });
  assert.equal(result.failure, 'precharge-failed');
  assert.equal(result.usageKnown, true);
  assert.equal(result.attemptedRequests, 0);
  assert.equal(state.calls.some(call => call.startsWith('secret:') || call.startsWith('render:')), false);
  assert.deepEqual(JSON.parse(JSON.stringify(result.cleanup.map(item => item.deleted))), [true, true]);
  assert.equal(JSON.stringify(result).includes('raw ledger failure'), false);
});

test('secret PUT failure still deletes both validated Workers', async () => {
  const state = lifecycle({ setSecret: async name => { if (name === workers.baseline.name) throw new Error('raw secret PUT failure'); } });
  const result = await executeCpuComparison({ workers, ...state });
  assert.equal(result.failure, 'secret-put-failed');
  assert.deepEqual(JSON.parse(JSON.stringify(result.cleanup)).map(item => item.deleted), [true, true]);
  assert.equal(JSON.stringify(result).includes('raw secret PUT failure'), false);
  assert.equal(state.calls.some(call => call.startsWith('render:')), false);
});

test('adapter pass verdict requires complete usage and independently confirmed cleanup', async () => {
  const situations = [
    { name: 'delete failure', overrides: { deleteWorker: async name => { if (name === workers.baseline.name) throw new Error('delete failed'); }, listWorkers: async () => [] }, code: 'delete-failed' },
    { name: 'still listed', overrides: { listWorkers: async () => [{ id: workers.candidate.name }] }, code: 'target-still-listed' },
    { name: 'malformed inventory', overrides: { listWorkers: async () => ({ result: [] }) }, code: 'inventory-unconfirmed' },
  ];
  for (const situation of situations) {
    const result = await executeCpuComparison({ workers, ...lifecycle(situation.overrides) });
    assert.equal(result.usageKnown, true, situation.name);
    assert.equal(result.attemptedRequests, 40, situation.name);
    assert.equal(result.passed, false, situation.name);
    assert.equal(result.cleanupFailure, true, situation.name);
    assert.equal(result.cleanupFailureCode, situation.code, situation.name);
    assert.equal(result.failure, 'cleanup-failed', situation.name);
  }
  const original = await executeCpuComparison({ workers, ...lifecycle({ renderContent: async () => { throw new Error('render failed'); }, deleteWorker: async () => { throw new Error('delete failed'); }, listWorkers: async () => [] }) });
  assert.equal(original.passed, false);
  assert.equal(original.cleanupFailure, true);
  assert.equal(original.failure, 'browser-render-failed');
});

test('JSON-quoted Cloudflare API error codes remain numeric diagnostics', async () => {
  const state = lifecycle({ renderContent: async () => { throw new Error('HTTP 400: {"errors":[{"code":7001,"message":"invalid options"}]}'); } });
  const result = await executeCpuComparison({ workers, ...state });
  assert.deepEqual(result.diagnostics, { status: 400, code: 7001 });
  assert.equal(result.failure, 'browser-render-failed');
});

test('invalid names, unrelated origins, mismatched suffixes, and stale expiry are rejected before cleanup', async () => {
  for (const badWorkers of [
    { ...workers, baseline: { ...workers.baseline, name: 'superdoh' } },
    { ...workers, candidate: { ...workers.candidate, url: 'https://other.account.workers.dev/' } },
    { ...workers, candidate: { ...workers.candidate, name: 'superdoh-cpu-candidate-other1', url: 'https://superdoh-cpu-candidate-other1.account.workers.dev/' } },
    { ...workers, baseline: { ...workers.baseline, expiresAt: Date.now() - 1 } },
  ]) {
    const state = lifecycle();
    await assert.rejects(() => executeCpuComparison({ workers: badWorkers, ...state }));
    assert.equal(state.calls.some(call => call.startsWith('delete:')), false);
  }
});

test('malformed inventory fails closed instead of claiming both scripts absent', async () => {
  const state = lifecycle({ listWorkers: async () => ({ result: [] }) });
  const result = await executeCpuComparison({ workers, ...state });
  assert.equal(result.cleanup.every(item => item.inventoryConfirmed === false && item.stillListed === null), true);
});

test('ordinary inventory names containing x, zero, or suffix digits remain valid', async () => {
  const state = lifecycle({ listWorkers: async () => [{ id: 'unrelated-worker-x0' }, { name: 'other-2026' }] });
  const result = await executeCpuComparison({ workers, ...state });
  assert.equal(result.cleanup.every(item => item.inventoryConfirmed === true && item.stillListed === false), true);
});

test('telemetry plan contains only exact script trigger paths and identifies required fields', () => {
  const plan = cpuTelemetryQueryPlan(workers);
  assert.equal(plan.length, 2);
  for (const worker of plan) {
    assert.equal(worker.triggers.length, 20);
    assert.ok(worker.triggers.includes('/run/fixed-a-answer/01'));
    assert.ok(worker.triggers.includes('/run/fixed-aaaa-answer/10'));
    assert.equal(worker.sampling, '100%; invocation logs only; traces disabled');
  }
});

test('telemetry sanitizer requires complete unique groups and monotonic quantiles', () => {
  const groups = ['baseline', 'candidate'].flatMap(variant => cases.map(testCase => ({
    variant, caseId: testCase.id, sampleCount: 10, errorCount: 0,
    cpuP50: 1, cpuP99: 2, cpuMax: 3, wallP50: 4, wallP99: 5,
  })));
  assert.equal(sanitizeTelemetry({ status: 'complete', unit: 'ms', groups }).status, 'complete');
  assert.equal(sanitizeTelemetry({ status: 'partial', unit: 'ms', groups: [{ ...groups[0], sampleCount: 3 }] }).status, 'partial');
  assert.equal(sanitizeTelemetry({ status: 'partial', unit: 'ms', groups: [] }).status, 'unavailable');
  assert.throws(() => sanitizeTelemetry({ status: 'complete', unit: 'ms', groups: [] }));
  assert.throws(() => sanitizeTelemetry({ status: 'complete', unit: 'ms', groups: [...groups, groups[0]] }));
  assert.throws(() => sanitizeTelemetry({ status: 'complete', unit: 'ms', groups: groups.map((group, index) => index === 0 ? { ...group, sampleCount: 0 } : group) }));
  assert.throws(() => sanitizeTelemetry({ status: 'complete', unit: 'ms', groups: groups.map((group, index) => index === 0 ? { ...group, errorCount: 11 } : group) }));
  assert.throws(() => sanitizeTelemetry({ status: 'complete', unit: 'ms', groups: groups.map((group, index) => index === 0 ? { ...group, cpuP99: 0.5 } : group) }));
});

test('generated standalone MCP async-arrow has ledger, secret, cache, timeout, cleanup, and snapshot guards', async () => {
  const source = await buildMcpArrowSource();
  assert.match(source, /async\s*\(\)\s*=>/);
  assert.match(source, /__BASELINE_NAME__/);
  assert.match(source, /__CANDIDATE_NAME__/);
  assert.match(source, /__ACCOUNT_SUBDOMAIN__/);
  assert.match(source, /__BASELINE_ORIGIN__/);
  assert.match(source, /__CANDIDATE_ORIGIN__/);
  assert.match(source, /__EXPIRY_EPOCH_MS__/);
  assert.match(source, /__PRECHARGE_RECEIPT_JSON__/);
  assert.match(source, /Number\.isSafeInteger\(precharge\.firstOrdinal\)/);
  assert.match(source, /precharge\.lastOrdinal !== precharge\.firstOrdinal \+ 39/);
  assert.doesNotMatch(source, /firstOrdinal !== 108|lastOrdinal !== 147/);
  assert.match(source, /crypto\.getRandomValues/);
  assert.match(source, /workers\/scripts\/.*\/secrets/);
  assert.match(source, /cacheTTL:\s*0/);
  assert.match(source, /actionTimeout:\s*90000/);
  assert.match(source, /finally/);
  assert.match(source, /scrub/);
  assert.match(source, /2162c4a317d895e9eeba8cf2804775d8ef81d17fd45597b013e5c80a3b153fee/);
});


function fillArrowPlaceholders(source) {
  const expiry = Date.now() + 10 * 60 * 1000;
  return source
    .replaceAll('__BASELINE_NAME__', 'superdoh-cpu-baseline-unit1')
    .replaceAll('__CANDIDATE_NAME__', 'superdoh-cpu-candidate-unit1')
    .replaceAll('__ACCOUNT_SUBDOMAIN__', 'account')
    .replaceAll('__BASELINE_ORIGIN__', 'https://superdoh-cpu-baseline-unit1.account.workers.dev/')
    .replaceAll('__CANDIDATE_ORIGIN__', 'https://superdoh-cpu-candidate-unit1.account.workers.dev/')
    .replaceAll('__EXPIRY_EPOCH_MS__', String(expiry))
    .replaceAll('__PRECHARGE_RECEIPT_JSON__', JSON.stringify(JSON.stringify(receipt)).slice(1, -1));
}

async function runGeneratedArrow(source, scenario = {}) {
  const calls = [];
  let baselineToken = null;
  const cloudflare = { request: async ({ method, path, body, query }) => {
    calls.push({ method, path, body, query });
    if (method === 'PUT') {
      if (path.includes('candidate') && scenario.failSecondSecret) throw new Error('HTTP 400 code 7001');
      if (path.includes('baseline')) baselineToken = body.text;
      return { success: true, result: {} };
    }
    if (method === 'POST') {
      if (scenario.failRender) throw new Error('HTTP 400: {"errors":[{"code":7001,"message":"invalid options"}]}');
      const report = pageHtml(completeReport());
      return { success: true, result: scenario.tokenInResult ? report + baselineToken : report };
    }
    if (method === 'GET') return { success: true, result: scenario.malformedInventory ? { result: [] } : scenario.stillListed ? [{ id: 'superdoh-cpu-baseline-unit1' }] : [] };
    if (method === 'DELETE' && scenario.failDelete) throw new Error('delete failed');
    return { success: true, result: {} };
  } };
  const crypto = { getRandomValues(bytes) { for (let i=0;i<bytes.length;i++) bytes[i]=(i*17+11)&255; return bytes; } };
  const fn = vm.runInNewContext(fillArrowPlaceholders(source), { cloudflare, accountId: 'test-account', crypto, URL, Uint8Array, Date, Promise, JSON, String, btoa: value => Buffer.from(value, 'binary').toString('base64') });
  const result = await fn();
  return { result, calls, baselineToken };
}

test('generated standalone async-arrow runs the browser flow and deletes both targets without Worker navigation', async () => {
  const source = await buildMcpArrowSource();
  const { result, calls, baselineToken } = await runGeneratedArrow(source);
  assert.equal(result.usageKnown, true);
  assert.equal(result.attemptedRequests, 40);
  assert.equal(result.passed, true);
  assert.equal(result.cleanupFailure, false);
  assert.equal(result.cleanup.length === 2 && result.cleanup.every(item => item.deleted), true);
  assert.equal(JSON.stringify(result).includes(baselineToken), false);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.map(call => call.method))), ['PUT', 'PUT', 'POST', 'DELETE', 'DELETE', 'GET']);
  assert.equal(calls.some(call => /workers\.dev/.test(call.path)), false);
  assert.equal(calls[2].query.cacheTTL, 0);
});

test('generated async-arrow cleans both Workers after the second secret PUT fails and keeps numeric diagnostics', async () => {
  const source = await buildMcpArrowSource();
  const { result, calls } = await runGeneratedArrow(source, { failSecondSecret: true });
  assert.equal(result.failure, 'secret-put-failed');
  assert.deepEqual(JSON.parse(JSON.stringify(result.diagnostics)), [{ status: 400, code: 7001 }]);
  assert.equal(result.cleanup.length === 2 && result.cleanup.every(item => item.deleted), true);
  assert.deepEqual(calls.filter(call => call.method === 'DELETE').length, 2);
  assert.equal(calls.some(call => call.method === 'POST'), false);
});

test('generated async-arrow rejects token-bearing HTML with unknown usage and malformed inventory fails closed', async () => {
  const source = await buildMcpArrowSource();
  const leaked = await runGeneratedArrow(source, { tokenInResult: true, malformedInventory: true });
  assert.equal(leaked.result.usageKnown, false);
  assert.equal(leaked.result.attemptedRequests, null);
  assert.deepEqual(JSON.parse(JSON.stringify(leaked.result.notSent)), []);
  assert.equal(leaked.result.cleanup.every(item => item.inventoryConfirmed === false && item.stillListed === null), true);
  assert.equal(JSON.stringify(leaked.result).includes(leaked.baselineToken), false);
});

test('generated pass verdict requires both successful deletes and clean confirmed inventory', async () => {
  const source = await buildMcpArrowSource();
  for (const situation of [
    { scenario: { failDelete: true }, code: 'delete-failed' },
    { scenario: { stillListed: true }, code: 'target-still-listed' },
    { scenario: { malformedInventory: true }, code: 'inventory-unconfirmed' },
  ]) {
    const { result } = await runGeneratedArrow(source, situation.scenario);
    assert.equal(result.usageKnown, true);
    assert.equal(result.attemptedRequests, 40);
    assert.equal(result.passed, false);
    assert.equal(result.cleanupFailure, true);
    assert.equal(result.cleanupFailureCode, situation.code);
    assert.equal(result.failure, 'cleanup-failed');
  }
  const original = await runGeneratedArrow(source, { failRender: true, failDelete: true });
  assert.equal(original.result.passed, false);
  assert.equal(original.result.cleanupFailure, true);
  assert.equal(original.result.failure, 'browser-render-failed');
});

test('generated async-arrow returns only numeric HTTP and API error codes', async () => {
  const source = await buildMcpArrowSource();
  const { result } = await runGeneratedArrow(source, { failRender: true });
  assert.equal(result.failure, 'browser-render-failed');
  assert.deepEqual(JSON.parse(JSON.stringify(result.diagnostics)), [{ status: 400, code: 7001 }]);
});
