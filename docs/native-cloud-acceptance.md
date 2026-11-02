# Native cloud acceptance harness

This is an offline-first, bounded acceptance harness for the complete `executeDnsPlan(queryWire, configuration, options)` entrypoint. Each scenario goes through the bundled Worker and controlled platform ports; there are no public DNS calls or substitutes that invoke helpers instead of the Native dispatcher. Fixed input and expected response bytes are literal DNS wire values, independent of the DNS encoder used at runtime.

## Offline fixed-wire checks

From the repository root, run:

```sh
node --test test/cloud/native-acceptance/offline.test.mjs
```

The test builds a Worker bundle into ignored `.acceptance/native-cloud-acceptance/`, then runs it under Miniflare with outbound service access denied. Current fixed-wire vectors cover:

- A and AAAA direct answers, including original query ID/question identity and CD handling.
- HTTPS and TCP DNS upstreams. Their ports return fixed wire responses; the HTTPS mock also checks the target, method, headers, and exact query bytes, while the TCP mock checks the target and exact query bytes.
- All six registry-exposed DNS record operations: `addRecords`, `removeRecords`, `replaceRecords`, `setTtl`, `setRecordName`, and `rewriteQuery`. Record edits are tested after a fixed upstream response with AD set; expected output asserts the AD bit is cleared while the original query identity is retained.
- `rewriteQuery` followed by a fixed upstream request, proving the controlled upstream sees the rewritten query while the final DNS response keeps the caller's original ID and question.
- Whole-tree preflight, with an invalid later step after an upstream step and an assertion that no network port was called.
- Work-budget exhaustion, single-count network-budget exhaustion, and cancellation while a controlled HTTPS request is pending.
- The Worker gate's invalid-token and unknown-vector rejection.

Every platform port is local and fail-closed. Network mocks do not charge budgets themselves: the execution-scoped Native port wrapper owns the single network charge. Fixed cache vectors cover cache hit and miss/write behavior through the bounded, signal-aware cache ports. The fixtures do not make `connect` calls.

Not covered and not represented as passing: the broader #33 rules/control-flow reference matrix, full inbound ECS behavior, public cloud deployment and invocation, and unlisted production configurations. Cache behavior, ECH, Native data/list operations, DNS JSON HTTP behavior, and record operations do have bounded local vectors, but those vectors do not establish Cloudflare-hosted behavior or complete feature acceptance.

## Cloud execution (not run here)

Build without a deployment or network request:

```sh
node test/cloud/native-acceptance/build.mjs
```

The isolated Worker configuration is `test/cloud/native-acceptance/wrangler.jsonc`; its compatibility date and flags match the root Worker config, and invocation logging is enabled only for this separate acceptance Worker. Set runtime bindings `ACCEPTANCE_TOKEN` (as a secret) and `ACCEPTANCE_EXPIRES_AT` (Unix milliseconds) when separately authorized to deploy it. The Worker rejects expired gates. The cloud runner additionally requires an isolated Worker URL, the gate token, and a runner expiry no more than two hours in the future:

- `NATIVE_CLOUD_ACCEPTANCE_URL`
- `NATIVE_CLOUD_ACCEPTANCE_TOKEN`
- `NATIVE_CLOUD_ACCEPTANCE_EXPIRES_AT` (Unix milliseconds, runner-side gate)
- `ACCEPTANCE_EXPIRES_AT` (Worker runtime variable, Unix milliseconds, must match the temporary deployment window)
- optionally `NATIVE_CLOUD_LEDGER` (defaults to the epic-wide `.acceptance/native-cloud-ledger.jsonl`)

`node test/cloud/native-acceptance/runner.mjs` makes exactly one request per fixed vector (23 requests at this version). It uses the shared append-only ledger and exclusive lock, writes and fsyncs each attempt record before fetch, performs no retries, never resets the budget, and refuses to run if fewer than 23 slots remain under 200. The runner validates exact wire output for successful vectors and expected status/error codes for controlled negative vectors. Do not run until the isolated test Worker has been separately authorized and deployed. No secret or deployed resource is created by this harness.

## CPU comparison and telemetry

The local suite verifies functional output only. It is not CPU evidence. Do not treat JavaScript elapsed time, `Date.now()`, number of WASM calls, port calls, startup duration, or total wall time as CPU measurements.

For an authorized comparison, use separately deployed isolated baseline and candidate Workers with the same runtime/compatibility date, CPU limits, workload, fixed query/configuration vectors, and equivalent traffic conditions. Use a distinct script name for each code version. The cloud route includes a stable case ID (`/run/{case-id}`), so invocations can be filtered by script and scenario instead of aggregating dissimilar cases. Collect sample counts, per-invocation CPU and wall time where available, CPU quantiles (at least p50 and p99 where available), error counts, and the exact measurement window. Pair or balance run order to reduce time and isolate skew.

A first request is not evidence of a runtime cold start. Two routes in the same Worker share bundle initialization, and a fixture label cannot establish isolate startup. If isolate starts cannot be independently observed, report first-run/repeated-run or logical cache-cold/cache-warm measurements only; do not claim runtime-cold comparisons.

Minimum temporary observability configuration for only the isolated test Worker is:

```jsonc
{
  "observability": {
    "enabled": true,
    "logs": {
      "invocation_logs": true,
      "head_sampling_rate": 1
    }
  }
}
```

Cloudflare documents per-invocation CPU and wall time in Workers invocation logs and CPU quantiles in Workers Observability/GraphQL. Filter by the isolated worker name, scenario trigger/path, and time window; confirm available dataset keys and fields before querying. Keep wall time separate from CPU. Production observability/configuration remains unchanged. For function-level attribution, use Cloudflare's production CPU profiler on an isolated deployment, not in-worker timers. References: [Workers metrics and analytics](https://developers.cloudflare.com/workers/observability/metrics-and-analytics/), [Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/), [profiling in production](https://developers.cloudflare.com/workers/observability/profiling-in-production/), and [CPU profiling guidance](https://developers.cloudflare.com/workers/observability/dev-tools/cpu-usage/).

## Legacy CPU reference snapshot

`.acceptance/native-baseline/legacy-entry.js` is an ignored, pre-retirement bundle of the old `src/index.js` entrypoint. It and its metadata/WASM dependency are local comparison inputs only and must not be copied into production or version control. The build was captured with an empty-IP-list shim because `src/generated/ip-lists.js` was absent at capture time; Cloudflare sockets and DNS WASM stay external runtime imports (the WASM binary is included next to the bundle). The fixed answer vectors do not depend on IP lists. Do not interpret this bundle as complete feature parity for list-dependent scenarios.

## Current status

- Offline bundled Worker build and fixed Native acceptance vectors: current local result 24/24 passed, 0 failed, 0 skipped, 0 todo. The rewrite-query vector now asserts AD is cleared after the query rewrite, as required for modified DNS answers.
- Controlled network transport: HTTPS and TCP covered with exact fixed query/response wire inputs; public egress remains blocked.
- DNS record edits: all six generated-registry operations covered through the Native entrypoint; AD invalidation and original DNS identity are asserted.
- Cache, ECH, Native data/list, DNS JSON HTTP behavior, whole-tree preflight, work/network budgets, and request cancellation each have bounded offline vectors.
- Whole-tree preflight invalidates the full plan before a prior query can make network calls; the expected code is `INVALID_CONFIG`.
- Historical isolated cloud run: `superdoh-native-final-c3eb6de33555cdd4` was deployed and deleted after one `TypeError` transport failure; its exact cause was not established. This earlier attempt remains a separate historical result.
- Latest isolated cloud run: `superdoh-native-final-6afd00f9e35a4214` deployed with `workers_dev: true`, preview URLs/custom routes/invocation logs/traces disabled, and a 30-minute expiry. The temporary secret file was owner-only under NTFS ACL and is absent locally. Wrangler exact-name deletion exited 1; the coordinator then confirmed the Worker existed, deleted it via MCP, and verified `stillListed: false`.
- Latest runner result: incomplete and not a passing parity claim. Of 23 planned vectors, only `fixed-a-answer` was attempted; it failed before HTTP status with `TypeError` and safe cause code `UND_ERR_CONNECT_TIMEOUT`. No retry occurred; the remaining 22 requests were not sent. Do not attribute this to the prior run's failure or to a proxy/Cloudflare runtime without evidence.
- Local child-runner controls: real HTTPS transport to a local fixture passed 23/23 with the test CA trusted only in the child. Setting `HTTPS_PROXY` alone left direct transport unchanged; adding Node's `--use-env-proxy` routed it through the local proxy. Removing the child-only test CA produced a first-request `TypeError` with `DEPTH_ZERO_SELF_SIGNED_CERT`. These controlled outcomes validate the diagnostic harness only; they do not establish either cloud failure's cause.
- CPU evidence: no CPU was measured for the latest isolated run; invocation logs and traces were disabled. Separate MCP queries read historical CPU from production instances (`superdoh` and `super-doh`) with heterogeneous legacy traffic and sparse sampling; they are not a Native candidate/baseline comparison and support no parity or performance conclusion.
- Shared epic request ledger: the latest run appended one non-refundable attempt, ordinal 5, as `transport-error`; cumulative count is 5/200 (prior 4 inherited). No ledger reset or retry occurred.
