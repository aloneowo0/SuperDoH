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

Not covered by the offline suite and not represented as passing: the broader #33 rules/control-flow reference matrix, full inbound ECS behavior, unlisted production configurations, and production deployment behavior. The successful isolated hosted subset recorded below covers its fixed 25-case fixture only; it does not establish complete cloud feature acceptance. Cache behavior, ECH, Native data/list operations, DNS JSON HTTP behavior, and record operations also have bounded local vectors, but those vectors do not establish Cloudflare-hosted behavior or complete feature acceptance.

## Cloud execution scope

Build without a deployment or network request:

```sh
node test/cloud/native-acceptance/build.mjs
```

The isolated Worker configuration is `test/cloud/native-acceptance/wrangler.jsonc`; its compatibility date and flags match the root Worker config, and invocation logging is enabled only for this separate acceptance Worker. Set runtime bindings `ACCEPTANCE_TOKEN` (as a secret) and `ACCEPTANCE_EXPIRES_AT` (Unix milliseconds) when separately authorized to deploy it. The historical direct runner described here is a distinct path from the completed Browser Rendering batch below. The Worker rejects expired gates. The cloud runner additionally requires an isolated Worker URL, the gate token, and a runner expiry no more than two hours in the future:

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

## CPU comparison feasibility

The ignored legacy bundle exports `executeQuery(queryWire, env, options = {})`; the current Native core exports `executeDnsPlan(queryWire, configuration, options = {})`. Source inspection confirms the legacy rule schema allows an ordered `DNS_RULE_*` group with `rules`, each rule having an optional `when` plus nonempty `actions`; `answer` accepts a `records` array and optional `rcode`. A dedicated offline harness now builds isolated legacy/candidate Worker bundles from the ignored snapshot and current core, then runs fixed A/AAAA answer requests through matching wrappers. Its offline check proved both variants return the exact literal fixture wires (the Worker response exposes only their SHA-256 hashes); this is functional equivalence evidence for these two cases only, not a cloud CPU result.

The deploy helper writes matching temporary Wrangler configs for two distinct script names, the root compatibility date/flags, a 50 ms CPU ceiling, identical DNS execution limits, preview URLs disabled, 100% invocation logs, and disabled traces. Config writes are exclusive and fail rather than overwrite. It never deploys and never writes a token. The baseline input SHA-256 is checked against the ignored snapshot metadata (`2162c4a317d895e9eeba8cf2804775d8ef81d17fd45597b013e5c80a3b153fee`); build/preparation evidence records both Worker JavaScript and WASM bundle hashes plus config hashes.

The standalone MCP async-arrow template requires confirmation of the 40-attempt precharge at ledger ordinals 108–147. Only inside that MCP execution does it generate random tokens and PUT them as Worker secrets; the generated template has placeholders for both names, origins, expiry, and the precharge receipt. Its outer `finally` attempts deletion of both strictly validated script names even if either secret PUT fails, then independently inventories scripts; malformed inventory fails closed. Browser Rendering uses HTML-only `/content`, `cacheTTL: 0`, an explicit 90-second `actionTimeout`, exact origin/path allowlists, and `fetch` as the sole resource type. The inline page removes its current script and all script elements immediately after reading configuration. The outer MCP code rejects any rendered HTML containing either token before parsing or returning a report.

The page issues at most 40 sequential POSTs, with no retry/navigation, alternating baseline/candidate order for each A/AAAA sample pair. Each request is simple `text/plain;charset=UTF-8`, `mode: "cors"`, and `credentials: "omit"`; redirects fail, each fetch has an abort signal and timeout under a 60-second total deadline, and response bodies are read as a bounded stream capped at 64 KiB. Tokens are carried only in request bodies, never URLs or headers. The dedicated Workers require `Origin: null`, validate the body token and fixed case/sample route, return `Access-Control-Allow-Origin: *`, and expose only a SHA-256 of the decoded DNS wire bytes plus fixed identifiers/status (not a hash of hexadecimal text). They contain no custom logging; per-invocation CPU telemetry comes from the isolated scripts' invocation logs only.

A render exception, missing/invalid report, or token-bearing result is reported as `usageKnown: false`, `attemptedRequests: null`, and all 40 paths unknown. A valid page report is checked against the exact ordered schedule prefix, with duplicate, missing, reordered, mismatched-ID/sample, and wrong-hash rows rejected. The telemetry query plan filters each Worker service by its 20 fixed trigger paths; after cleanup, confirm actual CPU field and units through Observability keys, then report per-case sample count, CPU p50/p99/max, wall p50/p99, errors, and collection window. A top-level `passed` verdict requires a trusted complete 40-response report plus both Workers deleted, inventory confirmed, and neither target still listed; cleanup failures retain the original functional failure and do not change `usageKnown`. Complete telemetry requires all four variant/case groups with 10 samples each, unique groups, nonzero counts, bounded errors, and monotonic quantiles; partial samples remain explicitly partial/unavailable. With 10 samples per case, p99 is coarse and effectively near the maximum; it cannot establish broad performance parity. This measures the fixed-answer Worker path and common wrapper, not full production ingress. Do not label first/repeated requests as isolate-cold/warm without independently observed isolate starts.

The focused local suite currently passes all 31 dedicated tests (including standalone async-arrow VM lifecycle/failure coverage); `npm run typecheck` also passes. The harness files are `test/cloud/native-cpu-comparison/fixtures.mjs`, `worker-common.js`, `worker-baseline.js`, `worker-candidate.js`, `build.mjs`, `offline.test.mjs`, `page-driver.mjs`, `mcp-template.mjs`, `mcp-template.test.mjs`, `build-mcp-arrow.mjs`, `prepare-deploy.mjs`, and `prepare.test.mjs`; the standalone generated MCP arrow is ignored at `.acceptance/native-cpu-comparison/mcp-async-arrow.js`. No CPU comparison deployment, ledger reservation, business batch, or CPU telemetry collection has been made for this harness. A separate HTML-only Browser Rendering preflight is recorded in `.acceptance/native-cpu-comparison/browser-html-preflight.json`; it passed with `workerRequests: 0` and `externalHttpRequests: 0`. A deploy attempt for fresh suffix `c7a91e2b` (expiry `1793609053733`) was blocked before upload: Wrangler exited 1 because the auth token had expired and the refresh server was unreachable; the candidate command was not reached. No browser login or retry was attempted. MCP full inventory independently confirmed both exact targets absent. The ledger remains 107/200; no 40-request reservation, business batch, or CPU telemetry collection occurred. If separately authorized and pre-debited, its 40-request cap would leave 53 slots. The prior navigation-based 26-slot acceptance run remains a plan baseline, not a guaranteed upper bound because the Browser Rendering content API exposes no navigation-retry control.

## Legacy CPU reference snapshot

`.acceptance/native-baseline/legacy-entry.js` is an ignored, pre-retirement bundle of the old `src/index.js` entrypoint. It and its metadata/WASM dependency are local comparison inputs only and must not be copied into production or version control. The build was captured with an empty-IP-list shim because `src/generated/ip-lists.js` was absent at capture time; Cloudflare sockets and DNS WASM stay external runtime imports (the WASM binary is included next to the bundle). The fixed answer vectors do not depend on IP lists. Do not interpret this bundle as complete feature parity for list-dependent scenarios.

## Current status

- Offline bundled Worker build and fixed Native acceptance vectors: current local result 24/24 passed, 0 failed, 0 skipped, 0 todo. The rewrite-query vector now asserts AD is cleared after the query rewrite, as required for modified DNS answers.
- Controlled network transport: HTTPS and TCP covered with exact fixed query/response wire inputs in the offline harness; public egress is blocked in that offline harness. This does not describe the separately authorized isolated cloud acceptance below.
- DNS record edits: all six generated-registry operations covered through the Native entrypoint; AD invalidation and original DNS identity are asserted.
- Cache, ECH, Native data/list, DNS JSON HTTP behavior, whole-tree preflight, work/network budgets, and request cancellation each have bounded offline vectors.
- Whole-tree preflight invalidates the full plan before a prior query can make network calls; the expected code is `INVALID_CONFIG`.
- Historical isolated cloud run: `superdoh-native-final-c3eb6de33555cdd4` was deployed and deleted after one `TypeError` transport failure; its exact cause was not established. This earlier attempt remains a separate historical result.
- Earlier isolated Worker deployment: `superdoh-native-final-6afd00f9e35a4214` used `workers_dev: true`, preview URLs/custom routes/invocation logs/traces disabled, and a 30-minute expiry. The temporary secret file was owner-only under NTFS ACL and is absent locally. Wrangler exact-name deletion exited 1; the coordinator then confirmed the Worker existed, deleted it via MCP, and verified `stillListed: false`.
- Earlier isolated Node runner result: incomplete and not a passing parity claim. Of 23 planned vectors, only `fixed-a-answer` was attempted; it failed before HTTP status with `TypeError` and safe cause code `UND_ERR_CONNECT_TIMEOUT`. No retry occurred; the remaining 22 requests were not sent. This is separate from the subsequent MCP direct-fetch result below.
- MCP redirect-option diagnostic (no Worker/public HTTP emitted): on a `data:` URL, the MCP execution runtime threw `TypeError` for `redirect: "error"` with `UNSUPPORTED_REDIRECT_MODE`; the ledger recorded one logical attempt as `sent:false`. Repeating with `redirect: "manual"` yielded GET 200 and POST 200 for the local `data:` probes; its POST response body was empty and was not treated as an acceptance-body assertion. This isolates an MCP option failure and does not explain the separate Worker 403.
- Latest MCP direct-fetch batch: temporary Worker `superdoh-native-final-3827211a407bb388` returned HTTP 403 with a non-JSON body for the first vector (`fixed-a-answer`). The batch stopped immediately without retry; 24 planned cases were not sent. The exact Worker was deleted in `finally` and an independent full inventory confirmed it absent. This is an access/transport rejection, not a Native vector result or a parity pass. No cause or origin for the 403 has been established.
- A zero-network Browser Rendering preflight confirmed inline `addScriptTag`, `waitForSelector`, `rejectRequestPattern`, and `cacheTTL: 0` are accepted; the script executed and `AbortSignal.timeout` was available. In the opaque `about:blank` context, `crypto.subtle` was unavailable. No Worker navigation or acceptance request was made. The prepared same-origin plan requires `crypto.subtle` for wire hashing and fails closed before the first vector if unavailable; it never emits raw wire bytes as a fallback.
- Earlier Browser Rendering batch (failed, historical): staging Worker `superdoh-native-final-45acd096e9e4c10c` was deployed with a bounded expiry and later deleted; independent inventory confirmed it absent. The `/content` call to the same-origin `/__mcp_driver__` route threw before producing a safe page report or navigation metadata. Its 25 case outcomes remain `usageKnown: false`, `workerFetchesSent: null`, all 25 `unknownCases`, and `notSent: []`; those reserved attempts were not refunded. The zero-Worker-HTTP diagnostic afterward found that specifying both `allowResourceTypes` and `rejectResourceTypes` causes HTTP 400/code 7001, while removing only `rejectResourceTypes` succeeds. That diagnosis does not retroactively establish the suppressed API error for the failed batch.
- Latest isolated Browser Rendering acceptance (successful): temporary Worker `superdoh-native-final-74a67be58b290b05` served the `/__mcp_driver__` navigation, which returned 404 at the expected final URL with no redirect. The safe report has `usageKnown: true`, 25 Worker POSTs, all 23 fixed vectors plus both gates passed (25/25), `unknownCases: []`, and `notSent: []`. The 404 was the expected driver bootstrap response, not a vector failure. The `finally` deletion succeeded, and an independent full inventory confirmed `stillListed: false` with no temporary Workers. This is bounded isolated acceptance evidence only; it does not establish production deployment behavior or CPU parity.
- Browser Rendering navigation accounting: the successful batch used 26 planned Worker requests (one navigation plus 25 POSTs). The content API does not expose navigation retry control, so 26 is a planned baseline, not a guaranteed upper bound. The corrected request retained the strict request-pattern/resource allowlist and removed only the conflicting `rejectResourceTypes` option.
- Local child-runner controls: real HTTPS transport to a local fixture passed 23/23 with the test CA trusted only in the child. Setting `HTTPS_PROXY` alone left direct transport unchanged; adding Node's `--use-env-proxy` routed it through the local proxy. Removing the child-only test CA produced a first-request `TypeError` with `DEPTH_ZERO_SELF_SIGNED_CERT`. These controlled outcomes validate the diagnostic harness only; they do not establish any Cloudflare run's cause.
- CPU evidence: no CPU was measured for the successful isolated run; invocation logs and traces were disabled. Separate MCP queries read historical CPU from production instances (`superdoh` and `super-doh`) with heterogeneous legacy traffic and sparse sampling; they are not a Native candidate/baseline comparison and support no parity or performance conclusion.
- Shared epic request ledger: cumulative count is 107/200; no reset or refund occurred. The unsupported MCP `redirect: "error"` option consumed one logical attempt (ordinal 6) but emitted no HTTP (`sent:false`). The subsequent direct-fetch batch conservatively consumed ordinals 31–55: one Worker POST received HTTP 403 and the other 24 were not sent. The earlier failed Browser Rendering batch consumed ordinals 56–81 as a 26-slot planned baseline; its 25 vector outcomes remain unknown because the API returned no safe report. The successful Browser Rendering batch consumed ordinals 82–107: one planned navigation plus 25 POSTs, with all 25 POST results confirmed; no additional navigation retry was observed in the returned report. Do not infer a guaranteed 26-request upper bound from this result.
