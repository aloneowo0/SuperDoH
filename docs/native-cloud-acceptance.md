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

For an authorized comparison, use separately deployed isolated baseline and candidate Workers with the same runtime/compatibility date, CPU limits, workload, fixed query/configuration vectors, and equivalent traffic conditions. Use a distinct script name for each code version. The cloud route includes a stable case ID (`/run/{case-id}/{sample}`), so invocations can be filtered by script and scenario instead of aggregating dissimilar cases. Collect sample counts, per-invocation CPU and wall time where available, CPU quantiles (at least p50 and p99 where available), error counts, and the exact measurement window. Pair or balance run order to reduce time and isolate skew.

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

The deploy helper writes matching temporary Wrangler configs for two distinct script names, the root compatibility date/flags, identical DNS execution limits, preview URLs disabled, 100% invocation logs, and disabled traces. Its backward-compatible default `cpuLimitMode: 'custom-50ms'` adds `limits.cpu_ms: 50`; the account used for the recent attempt is on a Free plan, where that setting was rejected with API error 100328. Explicit `cpuLimitMode: 'account-default'` omits `limits` entirely, allowing the account's documented [10 ms Workers Free CPU limit](https://developers.cloudflare.com/workers/platform/limits/#cpu-time) (not unlimited); this is stricter than the intended 50 ms ceiling. The MCP staging helper now also omits explicit CPU limits for both variants. `DNS_LIMITS` is unchanged. Config writes are exclusive and fail rather than overwrite. It never deploys and never writes a token. The baseline input SHA-256 is checked against the ignored snapshot metadata (`2162c4a317d895e9eeba8cf2804775d8ef81d17fd45597b013e5c80a3b153fee`); build/preparation evidence records both Worker JavaScript and WASM bundle hashes plus config hashes.

The standalone MCP async-arrow template requires a confirmed, contiguous 40-attempt precharge receipt; each execution must use fresh ledger ordinals, never reuse a consumed receipt. Only inside that MCP execution does it generate random tokens. The default historical bootstrap PUTs them as Worker secrets; the corrected custom bootstrap below uses initial-upload bindings instead. The generated template has placeholders for both names, origins, expiry, and the precharge receipt. Its outer `finally` attempts deletion of both strictly validated script names even if either secret PUT fails, then independently inventories scripts; malformed inventory fails closed. Browser Rendering uses HTML-only `/content`, `cacheTTL: 0`, an explicit 90-second `actionTimeout`, exact origin/path allowlists, and `fetch` as the sole resource type. The inline page removes its current script and all script elements immediately after reading configuration. The outer MCP code rejects any rendered HTML containing either token before parsing or returning a report.

The page issues at most 40 sequential POSTs, with no retry/navigation, alternating baseline/candidate order for each A/AAAA sample pair. Each request is simple `text/plain;charset=UTF-8`, `mode: "cors"`, and `credentials: "omit"`; redirects fail, each fetch has an abort signal and timeout under a 60-second total deadline, and response bodies are read as a bounded stream capped at 64 KiB. Tokens are carried only in request bodies, never URLs or headers. The dedicated Workers require `Origin: null`, validate the body token and fixed case/sample route, return `Access-Control-Allow-Origin: *`, and expose only a SHA-256 of the decoded DNS wire bytes plus fixed identifiers/status (not a hash of hexadecimal text). They contain no custom logging; per-invocation CPU telemetry comes from the isolated scripts' invocation logs only.

A render exception, missing/invalid report, or token-bearing result is reported as `usageKnown: false`, `attemptedRequests: null`, and all 40 paths unknown. A valid page report is checked against the exact ordered schedule prefix, with duplicate, missing, reordered, mismatched-ID/sample, and wrong-hash rows rejected. The telemetry query plan filters each Worker service by its 20 fixed trigger paths; after cleanup, confirm actual CPU field and units through Observability keys, then report per-case sample count, CPU p50/p99/max, wall p50/p99, errors, and collection window. A top-level `passed` verdict requires a trusted complete 40-response report plus both Workers deleted, inventory confirmed, and neither target still listed; cleanup failures retain the original functional failure and do not change `usageKnown`. Complete telemetry requires all four variant/case groups with 10 samples each, unique groups, nonzero counts, bounded errors, and monotonic quantiles; partial samples remain explicitly partial/unavailable. With 10 samples per case, p99 is coarse and effectively near the maximum; it cannot establish broad performance parity. This measures the fixed-answer Worker path and common wrapper, not full production ingress. Do not label first/repeated requests as isolate-cold/warm without independently observed isolate starts.

The focused local suite currently passes all 32 dedicated tracked tests (including standalone async-arrow VM lifecycle/failure coverage); `npm run typecheck` also passes.

The ignored local MCP helper at `.acceptance/native-cpu-comparison/mcp-local.mjs` selects only the exact `cloudflare` OAuth record from Claude Code storage, rejects ambiguous/expired entries, never refreshes or writes credentials, and pins the target endpoint with redirect errors. Its read-only `probe` performs `tools/list`, `whoami`, and a harmless `execute` parser check; the server listed `docs`, `search`, `execute`, and `whoami`, with `execute` requiring `code` and optionally accepting `account_id`/`truncate`. The historical separate `stage` command used explicit confirmation, fixed CPU Worker names, bounded expiry, pinned local JS/WASM hashes, and an absent-target inventory check before multipart upload. It is now disabled in favor of the atomic bundled execution. It uses `PUT /accounts/{account_id}/workers/scripts/{script_name}` with required `metadata` and named module parts `worker.js` and `dns_bindgen_bg.wasm`, then `POST /accounts/{account_id}/workers/scripts/{script_name}/subdomain` with `enabled: true` and `previews_enabled: false`; metadata enables invocation logs, disables traces, and leaves CPU limits unspecified. A baseline staging attempt for suffix `314add38` reached the API but its PUT was rejected with HTTP 400/code 100328 because the request specified `cpu_ms: 50` on the Free plan. Cleanup returned absent-code 10007 and independently confirmed the exact target was not listed. The helper now omits explicit CPU limits for both variants; the account-default 10 ms ceiling applies, and no plan upgrade was authorized. The read-only payload probe separately passed both its small control and 2,723,960-byte stage-sized inert `execute` input; neither probe code made a Cloudflare API request. The helper tests are in the ignored `.acceptance/native-cpu-comparison/mcp-local.test.mjs`.

The harness files are `test/cloud/native-cpu-comparison/fixtures.mjs`, `worker-common.js`, `worker-baseline.js`, `worker-candidate.js`, `build.mjs`, `offline.test.mjs`, `page-driver.mjs`, `mcp-template.mjs`, `mcp-template.test.mjs`, `build-mcp-arrow.mjs`, `prepare-deploy.mjs`, and `prepare.test.mjs`; the standalone generated MCP arrow is ignored at `.acceptance/native-cpu-comparison/mcp-async-arrow.js`. The initial MCP CPU comparison was subsequently deployed and executed; its partial results are recorded below.

A separate HTML-only Browser Rendering preflight is recorded in `.acceptance/native-cpu-comparison/browser-html-preflight.json`; it passed with `workerRequests: 0` and `externalHttpRequests: 0`. A deploy attempt for fresh suffix `c7a91e2b` (expiry `1793609053733`) was blocked before upload: Wrangler exited 1 because the auth token had expired and the refresh server was unreachable; the candidate command was not reached. No browser login or retry was attempted. MCP full inventory independently confirmed both exact targets absent. That historical Wrangler failure did not block the authenticated MCP connection. The prior navigation-based 26-slot acceptance run remains a plan baseline, not a guaranteed transport maximum.

### Initial hosted CPU batch: incomplete

MCP successfully deployed `superdoh-cpu-baseline-314add38` and `superdoh-cpu-candidate-314add38`. Independent settings reads confirmed identical compatibility date/flags, DNS limits, expiry, account-default CPU budget, and invocation logging, with preview URLs disabled. The 40-request batch was conservatively precharged at ordinals **108–147** and executed once, stopping without retry at the first failure:

- Seven fixed-A POSTs returned HTTP 200 and the expected decoded-wire SHA-256. Baseline samples 1–3 succeeded; candidate samples 1–4 succeeded.
- Baseline sample 4 returned HTTP **401**. The remaining 32 planned POSTs were **not sent but remain charged**. No AAAA sample ran.
- Actual invocation telemetry showed successful baseline requests on version `212d2201-6eab-4e2a-b64e-e86ae0df4278`, but the failed baseline request on version `9ab8811e-8fd4-4e59-b51c-8b832a09db86`. A stale secretless deployment is a hypothesis consistent with this evidence, not a proven propagation mechanism. The failure had outcome `ok`, not a CPU-limit exception.
- Telemetry additionally revealed an unscheduled baseline `GET /` returning 403 before the batch. Its provenance is unknown; it is not present in the HTML-only driver's POST schedule. It was conservatively charged separately at ordinal **148**, rather than silently absorbed into or refunded against the 32 unsent slots.
- Both Workers were deleted by `finally`; an independent full inventory confirmed no temporary Worker remained.

The telemetry query covered epoch milliseconds **1793626215964–1793627274610** (2026-11-02 UTC). Successful fixed-A CPU samples were baseline **[22, 3, 3] ms** and candidate **[31, 3, 3, 2] ms**; corresponding wall times were **[23, 4, 4] ms** and **[32, 4, 4, 3] ms**. The 401 gate failure (CPU 3 ms) and unscheduled GET (CPU 1 ms) are excluded from successful query measurements. Samples are too few and unbalanced for a performance conclusion; first requests do not prove isolate cold starts. Occasional successful invocations above the documented Free-plan CPU limit do not imply an unlimited or differently configured limit.

Ignored evidence: `mcp-result.json` (SHA-256 `4cc53984bb6df99754cfa0c7a6982516a227f59518b8312105f40639ea9e2034`), `mcp-cleanup-independent.json`, `mcp-partial-telemetry.json`, and the consumed `mcp-precharge-receipt.json`, all under `.acceptance/native-cpu-comparison/`. **This batch is not a completed or passing CPU comparison.** After this initial batch and its separately observed GET, the append-only ledger stood at **148/200**, with **52** slots remaining; no refund/reset occurred. The corrected run below is separately charged.

### Atomic bootstrap safeguards

For a corrected hosted run, the generator accepts a trusted build-time bootstrap fragment that installs the random token as a `secret_text` binding in the **initial multipart upload**, alongside the pinned code and WASM. Tokens are still generated only inside MCP memory. It enables `workers.dev` explicitly with preview URLs off; it does not create a second version by updating a secret afterward. Before entering the upload/cleanup lifecycle, it inventories both exact names and refuses to upload or delete anything if either exists or inventory cannot be confirmed.

The local one-shot runner separately binds the new 40-slot receipt to ordinals **149–188**, the target names, and the generated arrow digest. It writes an exclusive per-run started marker before the MCP execution call; an ambiguous response cannot lead to automatic replay. The original 108–147 receipt, report, and deployment manifest remain historical evidence, not reusable authorization. The bundled bootstrap transports the four pinned modules as gzip/base64 and verifies their decoded lengths and SHA-256 hashes before any Worker upload. This transport-only change leaves the uploaded modules unchanged. These safeguards address the observed version-window hypothesis without claiming that its exact provider-side mechanism was proved.

### Corrected hosted CPU batch: completed

On 2026-11-02, isolated Workers `superdoh-cpu-baseline-299a090d` and `superdoh-cpu-candidate-299a090d` were created by one MCP execution with code and random secret bindings in each initial multipart upload. Both used compatibility date `2026-10-19`, identical compatibility flags and DNS limits, account-default Free-plan CPU limits, invocation logs sampled at 100%, traces off, preview URLs off, and expiry `2026-11-02T14:31:20.033Z`. No production routes or configuration were modified.

Transport preparation observed an HTTP 413 for an inert uncompressed combined-size MCP probe (the owner handoff did not preserve its exact byte count/time). The compressed same-size inert probe passed with HTTP 200 and **1,390,032 code bytes**, without Worker/API requests from its code. A local runner connection failed before the one-shot execution marker existed; a read-only MCP probe and inventory confirmed connectivity and both targets absent. No benchmark execution had started. The subsequent marked execution occurred once, with no in-page retry and no extra reservation.

The fresh receipt precharged **149–188**. All **40/40 POSTs returned HTTP 200 with the exact expected decoded-wire SHA-256**, in the prescribed alternating order. The safe report has `usageKnown: true`, no failure, unknown cases, or unsent cases. Both Worker deletions succeeded in `finally`; independent inventory at `2026-11-02T14:20:58.390Z` confirmed neither remained and no temporary acceptance/CPU Workers were listed.

Actual Workers Observability fields were `$workers.cpuTimeMs` and `$workers.wallTimeMs`, in milliseconds. Query window: **2026-11-02T14:19:00.000Z–2026-11-02T14:21:24.857Z**. The 40 benchmark invocation timestamps span **2026-11-02T14:20:46.714Z–2026-11-02T14:20:48.020Z**. All 40 were matched one-to-one to report order, service, fixed path, sample, status, and successful outcome. Each variant used one script version throughout: baseline `eac9b99c-4c90-426b-853a-65568b4ef39d`, candidate `b1d78be8-a336-499d-9293-39ec1229f8c9`.

Quantiles below are empirical nearest-rank: sorted sample at `ceil(p × n)`. All timings are **ms**; CPU and wall time are separate. With n=10, p99 equals the maximum and is not a robust tail estimate.

| Variant | Case | n | CPU p50 | CPU p99 | CPU max | Wall p50 | Wall p99 | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Legacy baseline | A | 10 | 1 | 15 | 15 | 2 | 18 | 0 |
| Legacy baseline | AAAA | 10 | 1 | 5 | 5 | 2 | 5 | 0 |
| Native candidate | A | 10 | 2 | 17 | 17 | 3 | 18 | 0 |
| Native candidate | AAAA | 10 | 1 | 2 | 2 | 1 | 2 | 0 |

All samples are retained, in sample order (not trimmed):

- baseline A CPU: `[15, 2, 1, 2, 1, 1, 2, 1, 1, 2]`; wall: `[18, 2, 2, 3, 2, 2, 2, 2, 2, 2]`.
- baseline AAAA CPU: `[5, 1, 2, 1, 1, 2, 1, 3, 2, 1]`; wall: `[5, 2, 3, 1, 1, 3, 1, 5, 2, 1]`.
- candidate A CPU: `[17, 2, 2, 1, 1, 1, 3, 2, 4, 1]`; wall: `[18, 3, 3, 1, 2, 1, 4, 3, 4, 2]`.
- candidate AAAA CPU: `[2, 1, 1, 2, 1, 1, 1, 1, 1, 1]`; wall: `[2, 1, 1, 2, 2, 1, 1, 2, 2, 1]`.

The first observed A request used 15 ms baseline / 17 ms Native CPU; the remaining A requests ranged 1–2 / 1–4 ms. The first AAAA samples were 5 / 2 ms. These are **first/repeated observations, not independently verified isolate-cold/warm starts**; AAAA shares Worker initialization with A. The measurements include the matching wrapper and fixed-answer path, not arbitrary production workloads. Native A p50/max were higher here, while Native AAAA max was lower: this small millisecond-resolution sample does **not** establish general improvement, regression significance, or broad performance parity. No invocation had a CPU-exhaustion outcome. Successful first invocations above the documented Free limit do not prove a different configured cap.

The same telemetry contained two additional `GET /` invocations returning 403, one per variant. Their provenance is unknown; neither is in the POST driver schedule. They were excluded from CPU comparison and separately charged at **189–190**, without refunding any earlier reservation. The final shared ledger is **190/200**, with **10** remaining. No further Worker requests are planned.

Ignored evidence under `.acceptance/native-cpu-comparison/`: `mcp-bundled-result.json` (SHA-256 `ae0dbfcf19a48c670e7ec25a81d46a4bb9f93a2a0fc4dd85c3a142303b3db0c7`), `mcp-bundled-cleanup-independent.json`, `mcp-bundled-telemetry.json` (42 sanitized invocations), `mcp-bundled-cpu-summary.json`, `mcp-compressed-payload-probe.json`, the consumed `mcp-precharge-receipt-149-188.json`, and exclusive `mcp-bundled-started-299a090d.json`. The executed secret-free arrow SHA-256 is `0907b496a0f3d5aaef4f9d6eb5aa733ac27e336439317d79a1326f447d9ca1df`. The historical failed report and its partial telemetry remain intact and are not mixed into these groups.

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
- CPU evidence: the separate corrected comparison above completed all four 10-sample groups from actual invocation telemetry. No CPU was measured for the earlier successful 25-case functional run; its invocation logs and traces were disabled. Separate MCP queries read historical CPU from production instances (`superdoh` and `super-doh`) with heterogeneous legacy traffic and sparse sampling; they are not a Native candidate/baseline comparison and support no parity or performance conclusion.
- Shared epic request ledger: cumulative count is 190/200 (10 remaining); no reset or refund occurred. The unsupported MCP `redirect: "error"` option consumed one logical attempt (ordinal 6) but emitted no HTTP (`sent:false`). The subsequent direct-fetch batch conservatively consumed ordinals 31–55: one Worker POST received HTTP 403 and the other 24 were not sent. The earlier failed Browser Rendering batch consumed ordinals 56–81 as a 26-slot planned baseline; its 25 vector outcomes remain unknown because the API returned no safe report. The successful Browser Rendering batch consumed ordinals 82–107: one planned navigation plus 25 POSTs, with all 25 POST results confirmed; no additional navigation retry was observed in the returned report. Do not infer a guaranteed 26-request upper bound from this result. CPU reservations 108–147 and 149–188 remain charged in full; the three observed unscheduled GETs are separately charged at 148 and 189–190.
