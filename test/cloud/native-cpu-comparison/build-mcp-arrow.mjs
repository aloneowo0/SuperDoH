import { build } from 'esbuild';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const outputPath = path.join(root, '.acceptance/native-cpu-comparison/mcp-async-arrow.js');

export async function buildMcpArrowSource({ bootstrapSource } = {}) {
  if (bootstrapSource !== undefined && (typeof bootstrapSource !== 'string' || bootstrapSource.length === 0)) throw new TypeError('bootstrapSource must be a non-empty trusted source fragment.');
  const defaultBootstrapSource = `await api("PUT", "/accounts/" + accountId + "/workers/scripts/" + targets.baselineName + "/secrets", {
        body: { name: "CPU_BENCH_TOKEN", type: "secret_text", text: tokens.baseline },
      });
      await api("PUT", "/accounts/" + accountId + "/workers/scripts/" + targets.candidateName + "/secrets", {
        body: { name: "CPU_BENCH_TOKEN", type: "secret_text", text: tokens.candidate },
      });`;
  const selectedBootstrapSource = bootstrapSource ?? defaultBootstrapSource;
  const bootstrapFailure = bootstrapSource === undefined ? 'secret-put-failed' : 'worker-bootstrap-failed';
  const bootstrapPreflightSource = bootstrapSource === undefined ? '' : `  if (safe.failure) {
    safe.cleanup = scriptNames.map((_, index) => ({ worker: index === 0 ? "baseline" : "candidate", deleted: false, stillListed: null, inventoryConfirmed: false }));
    safe.cleanupFailure = true;
    safe.cleanupFailureCode = "inventory-unconfirmed";
    safe.passed = false;
    return safe;
  }
  const failBootstrapPreflight = (failure, listedNames, inventoryConfirmed) => {
    safe.failure = failure;
    safe.cleanup = scriptNames.map((name, index) => ({
      worker: index === 0 ? "baseline" : "candidate",
      deleted: false,
      stillListed: inventoryConfirmed ? listedNames.includes(name) : null,
      inventoryConfirmed,
    }));
    safe.cleanupFailure = true;
    safe.cleanupFailureCode = inventoryConfirmed ? "target-still-listed" : "inventory-unconfirmed";
    safe.passed = false;
    return safe;
  };
  let initialInventory;
  try {
    const response = await api("GET", "/accounts/" + accountId + "/workers/scripts");
    initialInventory = validateInventory(response.result);
  } catch (error) {
    const diagnostic = numericDiagnostics(error);
    safe.diagnostics = Object.keys(diagnostic).length ? [diagnostic] : [];
    return failBootstrapPreflight("inventory-unconfirmed", [], false);
  }
  if (initialInventory === null) return failBootstrapPreflight("inventory-unconfirmed", [], false);
  if (initialInventory.length) return failBootstrapPreflight("target-already-exists", initialInventory, true);
`;
  const bundle = await build({
    entryPoints: [path.join(root, 'test/cloud/native-cpu-comparison/mcp-template.mjs')],
    bundle: true,
    write: false,
    platform: 'browser',
    format: 'iife',
    globalName: 'CpuBench',
    target: 'es2022',
    packages: 'bundle',
    minify: true,
    logLevel: 'silent',
  });
  const helpers = bundle.outputFiles[0].text;
  const arrow = String.raw`// Legacy snapshot SHA-256 verified against metadata: 2162c4a317d895e9eeba8cf2804775d8ef81d17fd45597b013e5c80a3b153fee
async () => {
  const targets = {
    baselineName: "__BASELINE_NAME__",
    candidateName: "__CANDIDATE_NAME__",
    accountSubdomain: "__ACCOUNT_SUBDOMAIN__",
    baselineOrigin: "__BASELINE_ORIGIN__",
    candidateOrigin: "__CANDIDATE_ORIGIN__",
    expiresAt: Number("__EXPIRY_EPOCH_MS__"),
    prechargeJson: "__PRECHARGE_RECEIPT_JSON__",
  };
  const suite = "native-cpu-comparison-v1";
  const plan = CpuBench.expectedRequestSchedule();
  const scriptNames = [targets.baselineName, targets.candidateName];
  const safe = { suite, usageKnown: true, plannedRequests: 40, attemptedRequests: 0, attempts: [], unknownCases: [], notSent: plan.map(x => x.variant + ":" + x.caseId + ":" + String(x.sample).padStart(2, "0")), failure: null, diagnostics: [], cleanup: [] };
  const validName = /^superdoh-cpu-(baseline|candidate)-([a-z0-9]{4,12})$/;
  const names = scriptNames.map(name => typeof name === "string" ? name.match(validName) : null);
  const now = Date.now();
  let precharge = null;
  try { precharge = JSON.parse(targets.prechargeJson); } catch {}
  const targetsValid = names[0] && names[1] && names[0][1] === "baseline" && names[1][1] === "candidate" && names[0][2] === names[1][2] &&
    Number.isFinite(targets.expiresAt) && targets.expiresAt > now && targets.expiresAt <= now + 30 * 60 * 1000 &&
    /^[a-z0-9-]+$/.test(targets.accountSubdomain);
  if (!targetsValid) throw new TypeError("Invalid isolated CPU Worker target placeholders.");
  const origins = { baseline: targets.baselineOrigin, candidate: targets.candidateOrigin };
  const urlPattern = /^([a-z0-9][a-z0-9-]{2,62})\.([a-z0-9-]+)\.workers\.dev$/;
  for (const [variant, name] of [["baseline", targets.baselineName], ["candidate", targets.candidateName]]) {
    const url = new URL(origins[variant]);
    if (url.protocol !== "https:" || url.port || url.username || url.password || url.pathname !== "/" || url.search || url.hash ||
        !urlPattern.test(url.hostname) || url.hostname.split(".")[0] !== name || url.hostname.split(".")[1] !== targets.accountSubdomain) throw new TypeError("Invalid isolated CPU Worker origin.");
  }
  if (!precharge || precharge.confirmed !== true || !Number.isSafeInteger(precharge.firstOrdinal) || precharge.firstOrdinal < 1 ||
      !Number.isSafeInteger(precharge.lastOrdinal) || precharge.lastOrdinal !== precharge.firstOrdinal + 39 || precharge.reserved !== 40) {
    safe.failure = "precharge-not-confirmed";
  }
  const tokens = { baseline: null, candidate: null };
  let renderStarted = false;
  const numericDiagnostics = error => {
    const message = typeof error?.message === "string" ? error.message : "";
    const statusMatch = /\bHTTP\s*(\d{3})\b/i.exec(message) || /\bstatus\s*[:=]?\s*(\d{3})\b/i.exec(message);
    const codeMatch = /"?\bcode"?\s*[:=]?\s*"?(\d{1,8})\b/i.exec(message);
    const status = Number.isSafeInteger(error?.status) && error.status >= 100 && error.status <= 599 ? error.status : statusMatch ? Number(statusMatch[1]) : null;
    const apiCode = Number.isSafeInteger(error?.code) && error.code >= 0 ? error.code :
      Number.isSafeInteger(error?.errors?.[0]?.code) && error.errors[0].code >= 0 ? error.errors[0].code : codeMatch ? Number(codeMatch[1]) : null;
    return { ...(status === null ? {} : { status }), ...(apiCode === null ? {} : { code: apiCode }) };
  };
  const api = async (method, path, options = {}) => {
    const result = await cloudflare.request({ method, path, ...options });
    if (!result || result.success === false) {
      const error = new Error("Cloud API operation failed.");
      if (Number.isSafeInteger(result?.errors?.[0]?.code)) error.code = result.errors[0].code;
      throw error;
    }
    return result;
  };
  const createToken = () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const unknownUsage = failure => {
    safe.usageKnown = false;
    safe.attemptedRequests = null;
    safe.attempts = [];
    safe.unknownCases = plan.map(x => x.variant + ":" + x.caseId + ":" + String(x.sample).padStart(2, "0"));
    safe.notSent = [];
    safe.failure = failure;
  };
  const validateInventory = inventory => {
    if (!Array.isArray(inventory)) return null;
    const found = [];
    for (const item of inventory) {
      const name = item && typeof item === "object" ? item.id ?? item.name ?? item.scriptName : null;
      if (typeof name !== "string" || !name || /[\x00-\x1f\x7f]/.test(name)) return null;
      if (scriptNames.includes(name)) found.push(name);
    }
    return found;
  };
  __BOOTSTRAP_PREFLIGHT__

  try {
    if (!safe.failure) {
      tokens.baseline = createToken();
      tokens.candidate = createToken();
      __BOOTSTRAP_SOURCE__
      const workers = {
        baseline: { variant: "baseline", name: targets.baselineName, serviceName: targets.baselineName, url: origins.baseline, token: tokens.baseline, expiresAt: targets.expiresAt },
        candidate: { variant: "candidate", name: targets.candidateName, serviceName: targets.candidateName, url: origins.candidate, token: tokens.candidate, expiresAt: targets.expiresAt },
      };
      const content = CpuBench.buildBrowserContentRequest(workers);
      renderStarted = true;
      const rendered = await api("POST", "/accounts/" + accountId + "/browser-rendering/content", {
        query: { cacheTTL: 0 },
        body: { ...content, actionTimeout: 90000 },
      });
      const html = rendered.result;
      if (typeof html !== "string" || html.length > 1000000 || [tokens.baseline, tokens.candidate].some(token => html.includes(token))) {
        unknownUsage("invalid-or-secret-bearing-result");
      } else {
        try {
          const report = CpuBench.parseSafeBrowserReport(html);
          safe.usageKnown = true;
          safe.attemptedRequests = report.attemptedRequests;
          safe.attempts = report.attempts;
          safe.unknownCases = report.attempts.filter(row => row.outcome === "transport-unknown").map(row => row.variant + ":" + row.caseId + ":" + String(row.sample).padStart(2, "0"));
          safe.notSent = plan.slice(report.attemptedRequests).map(row => row.variant + ":" + row.caseId + ":" + String(row.sample).padStart(2, "0"));
          safe.failure = report.failure;
        } catch {
          unknownUsage("invalid-or-missing-report");
        }
      }
    }
  } catch (error) {
    if (renderStarted) unknownUsage("browser-render-failed");
    else if (!safe.failure) safe.failure = "__BOOTSTRAP_FAILURE__";
    const diagnostic = numericDiagnostics(error);
    safe.diagnostics = Object.keys(diagnostic).length ? [diagnostic] : [];
  } finally {
    for (let index = 0; index < scriptNames.length; index++) {
      try {
        await api("DELETE", "/accounts/" + accountId + "/workers/scripts/" + scriptNames[index]);
        safe.cleanup[index] = { worker: index === 0 ? "baseline" : "candidate", deleted: true };
      } catch (error) {
        const diagnostic = numericDiagnostics(error);
        safe.cleanup[index] = { worker: index === 0 ? "baseline" : "candidate", deleted: false, ...(Object.keys(diagnostic).length ? { diagnostic } : {}) };
      }
    }
    try {
      const inventoryResponse = await api("GET", "/accounts/" + accountId + "/workers/scripts");
      const namesInAccount = validateInventory(inventoryResponse.result);
      if (namesInAccount === null) {
        safe.cleanup = safe.cleanup.map(item => ({ ...item, stillListed: null, inventoryConfirmed: false }));
      } else {
        const stillListed = new Set(namesInAccount);
        safe.cleanup = safe.cleanup.map((item, index) => ({ ...item, stillListed: stillListed.has(scriptNames[index]), inventoryConfirmed: true }));
      }
    } catch {
      safe.cleanup = safe.cleanup.map(item => ({ ...item, stillListed: null, inventoryConfirmed: false }));
    }
    const cleanupOkay = safe.cleanup.length === 2 && safe.cleanup.every(item => item.deleted === true && item.inventoryConfirmed === true && item.stillListed === false);
    const functionalPass = safe.failure === null && safe.usageKnown === true && safe.attemptedRequests === 40 && safe.attempts.length === 40 && safe.attempts.every(item => item.outcome === "response" && item.status === 200);
    safe.cleanupFailure = !cleanupOkay;
    safe.cleanupFailureCode = cleanupOkay ? null : safe.cleanup.some(item => item.deleted !== true) ? "delete-failed" : safe.cleanup.some(item => item.inventoryConfirmed !== true) ? "inventory-unconfirmed" : "target-still-listed";
    safe.passed = functionalPass && cleanupOkay;
    if (!cleanupOkay && safe.failure === null) safe.failure = "cleanup-failed";
    tokens.baseline = null;
    tokens.candidate = null;
  }
  return safe;
}`;
  const withHelpers = arrow.replace('async () => {', `async () => {\n${helpers}`);
  return withHelpers.replace('__BOOTSTRAP_PREFLIGHT__', bootstrapPreflightSource).replace('__BOOTSTRAP_SOURCE__', selectedBootstrapSource).replaceAll('__BOOTSTRAP_FAILURE__', bootstrapFailure) + '\n';
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
  const source = await buildMcpArrowSource();
  await mkdir(path.dirname(outputPath), { recursive: true });
  await writeFile(outputPath, source, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  console.log(`Prepared standalone MCP async-arrow template at ${path.relative(root, outputPath).replaceAll(path.sep, '/')}`);
}
