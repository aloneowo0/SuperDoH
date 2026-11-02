import assert from "node:assert/strict";
import { acquireRequestLedger } from "../request-ledger.mjs";

const REQUIRED_ATTEMPTS = 2;
const base = process.env.NATIVE_CEL_GATE_URL;
const secret = process.env.NATIVE_CEL_GATE_SECRET;
if (!base || !secret) throw new Error("Set NATIVE_CEL_GATE_URL and NATIVE_CEL_GATE_SECRET from isolated test Worker deployment.");
const expires = Number(process.env.NATIVE_CEL_GATE_EXPIRES_AT);
if (!Number.isFinite(expires) || expires < Date.now() || expires > Date.now() + 2 * 60 * 60 * 1000) throw new Error("Gate expiry must be a future time within two hours.");
const url = `${base.replace(/\/$/, "")}/health`;
const ledger = await acquireRequestLedger({
  filePath: process.env.NATIVE_CLOUD_LEDGER || ".acceptance/native-cloud-ledger.jsonl",
  requestLimit: 200,
  requiredAttempts: REQUIRED_ATTEMPTS,
});

async function ledgerRequest(purpose, headers, body) {
  const ordinal = await ledger.recordAttempt({ purpose, worker: new URL(base).origin });
  let status = null;
  try {
    const response = await fetch(url, { method: "POST", headers: { ...headers, "x-gate-request-number": String(ordinal) }, body, signal: AbortSignal.timeout(15000) });
    status = response.status;
    const responseBody = await response.text();
    await ledger.recordResult(ordinal, { outcome: "response", status });
    return { status, body: responseBody };
  } catch (error) {
    await ledger.recordResult(ordinal, { outcome: "transport-error", status, error: error instanceof Error ? error.name : "Error" });
    throw error;
  }
}

try {
  const authenticated = await ledgerRequest("cel-gate-authenticated-fixed-suite", {
    authorization: `Bearer ${secret}`,
    "content-type": "application/json",
  }, "{}");
  assert.equal(authenticated.status, 200);
  const result = JSON.parse(authenticated.body);
  assert.equal(result.results.length, 51, "fixed Worker suite must return all 51 expected cases");
  assert.deepEqual(result.results.slice(0, 7).map((item) => item.value), [true, true, true, false, true, false, true]);
  assert.ok(result.results.slice(7, 16).every((item) => item.error), "forbidden syntax, type failures, and invalid inputs must be errors, not false");
  assert.equal(result.results[16].value, true, "2048 UTF-8 string bytes are accepted");
  assert.equal(result.results[17].value, true, "64-byte property keys are accepted");
  assert.match(result.results[18].error, /key limit/);
  assert.equal(result.results[19].value, true, "128 input nodes are accepted");
  assert.match(result.results[20].error, /input limit/);
  assert.equal(result.results[21].value, true, "4096 serialized input bytes are accepted");
  assert.match(result.results[22].error, /input byte limit/);
  assert.equal(result.results[23].value, true, "input depth 8 is accepted");
  assert.match(result.results[24].error, /input limit/);
  assert.equal(result.results[25].value, true, "128-node CEL AST with 128 input nodes and 4096 input bytes is accepted");
  assert.match(result.results[26].error, /AST node limit/);
  assert.equal(result.results[27].value, true, "1024-character CEL source is accepted");
  assert.match(result.results[28].error, /expression size limit/);
  assert.equal(result.results[29].value, true, "parenthesis nesting 64 is accepted");
  assert.match(result.results[30].error, /parser nesting limit/);
  assert.ok(result.results.slice(31).every((item) => typeof item.value === "boolean"), "fixed repeated expressions produce boolean results");
  assert.ok(result.cacheKeys.includes("input.n == 19"));
  assert.equal(result.cacheSize, 16, "compiled-plan cache must cap at 16 entries");
  const unauthenticated = await ledgerRequest("cel-gate-unauthenticated-negative-check", {}, "{}");
  assert.equal(unauthenticated.status, 401);
  console.log(JSON.stringify({ requestsUsed: REQUIRED_ATTEMPTS, cumulativeAttempts: ledger.attempts, maxRequests: ledger.requestLimit, ledger: ledger.filePath, worker: base, status: "passed" }));
} finally {
  await ledger.close();
}
