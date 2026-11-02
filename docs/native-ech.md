# Native ECH library

The `ech@1.0.0` library owns ECH configuration acquisition and delegates DNS record edits to `dns@1.0.0`. ECH actions return ordinary serializable values; they do not own or commit DNS session state.

## Operations

### `loadEch`

Input: `{ "config": "<base64 ECHConfigList>" }`. The action validates canonical Base64 and the complete ECHConfigList, then exposes `{ base64, source: "direct" }` as its named result.

### `queryEch`

Input: `{ "name": "example.com", "upstream": "primary", "cache": true }`. `upstream` must resolve to a declared `resources.dns.upstreams` entry during preflight. The action asks the DNS library for an explicit HTTPS (type 65) query against that upstream, validates the DNS response and extracts exactly one usable ServiceMode ECH config. `cache` may be `true`/`false` or a partial `{ read, write, maxTtl }` policy. Its result has `source: "https"`.

### `probeEch`

Input: `{ "options": { "hostname": "ech.example", "port": 443 } }`. The probe uses the shared `platform.network.connect` socket port and cache port, with the request's cancellation signal and shared execution budget. It requests raw TCP (`secureTransport: "off"`, `allowHalfOpen: false`) and performs the TLS/ECH probe above that stream. Certificate verification remains disabled by default. Custom trust roots are accepted only when `verifyCertificate: true`; cache identity separates verification mode and trust roots as well as target, SNI, ALPN, timeout, and byte limit. The result has `source: "probe"`.

### `applyEch`

Input: `{ "config": "<base64 ECHConfigList>", "selector": "...optional CEL..." }`. A result from an earlier action can be passed with a Native result reference, for example `{ "config": { "ref": "results.source" } }`. The action delegates HTTPS/SVCB selection, ECH parameter replacement, authentication-metadata invalidation, and response candidate validation to `dns.applyEch`. The DNS session remains the only owner of candidate commit and rollback.

## Boundaries and errors

The library imports no Native implementation or legacy rules executor. Upstream names are preflighted before execution; the query is an explicit operation rather than a second rule session. Active probing is unavailable when the platform has no socket port. Invalid ECH data, ambiguous DNS extraction, cache failures, probe failures, cancellation, and resource exhaustion fail the current action without independently committing state. Probe error messages are sanitized.

## Verification

The ECH boundary suite is `node --test test/native/ech.mjs`; the real DNS service integration suite is `node --test test/native/dns-services.mjs`; the standalone strict type check is `npx tsc --noEmit -p test/native/ech-tsconfig.json`. The DNS suite exercises the implemented `query` and `applyEch` services with controlled network/cache ports, while the ECH-only suite verifies the library boundary. The Worker adapter at `src/platform/ports.js` forwards the raw-TCP options. Overall Native acceptance still depends on the core dispatcher/session integration tests; isolated library tests do not establish that application-level acceptance by themselves.
