# Meta / CF ECH Native configuration

This directory contains a Native `version: 1` configuration for the main-parity fixture. `bindings.json` is the generated plan consumed by `test/cloud/main-parity/main.js`; it is not a Worker binding map and must not be passed through the legacy rule interpreter. The plan uses `executeDnsPlan(queryWire, configuration, options)` directly.

## Files

- `native-data.json` is the declarative, non-secret source for DNS upstreams, cache policy, domain lists, and remote IP-list sources. The generator reads this file rather than legacy `DNS_RULE_*` bindings.
- `meta-routes.json` contains the 21 exact routes and 8 suffix routes plus their source commit.
- `bindings.json` and `dashboard.txt` are generated Native configuration output.
- `main-parity-report.json` records the generated plan size and fixture revision.
- `bindings.literal.json` and `report.literal.json` are historical legacy snapshots. Runtime code and the Native generators do not import them.

## Generation

From the repository root, run these in order only when intentionally refreshing the tracked example:

```sh
node scripts/generate-ip-list-ech.mjs
node scripts/generate-main-parity.mjs
```

The first step writes a valid Native resource plan; the second adds the ordered Native actions and conditions. The scripts write to this example directory, so inspect the generated diff before retaining it. They do not create deployments or configure Wrangler.

## Native behavior represented

The plan uses domain-list matching for fixed routes and AAAA policy, response-answer IP-list matching for the Meta/Cloudflare classification paths, and explicit DNS/ECH steps for preferred-address fallback, HTTPS synthesis, and primary/secondary ECH retrieval. DNS record edits intersect the selector with the explicit `matchIp` result map; they do not use a legacy `inList` rule or embed provider ranges in CEL.

The upstreams and remote list URLs in `native-data.json` are fixtures/examples, not authorization to contact them. `test/cloud/main-parity/main.js` replaces them with its explicitly configured controlled fixture service and supplies fail-closed platform ports. Do not copy this full example over an existing deployment's paths, keys, sources, cache policy, or limits.

The current offline main-parity run passes all 15 suites and 72 individual fixture assertions through local controlled ports. This is local functional evidence only; earlier cloud checks and the dated report remain historical evidence, not a current cloud parity claim. Local wall time is not CPU evidence; any CPU comparison must use separately authorized Cloudflare telemetry as described in `docs/native-cloud-acceptance.md`.
