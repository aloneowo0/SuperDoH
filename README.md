# SuperDoH

Standalone, cross-runtime TypeScript DNS and TLS 1.3 ECH libraries built for **Cloudflare Workers (`workerd`, `no_nodejs_compat`)**, **Node.js**, **Bun**, **Deno**, and **browsers**.

## Packages

| Package | Path | Description | Subpath Exports |
| --- | --- | --- | --- |
| [`@superdoh/dns`](./packages/dns/README.md) | [`packages/dns`](./packages/dns) | Sans-I/O DNS packet parser, DNSSEC-safe editor, EDNS(0), SVCB/HTTPS, DoH (RFC 8484), DNS-over-TCP framing, and ECHConfigList helpers backed by Rust/WASM (`domain 0.13.1`) | `.`, `./doh`, `./tcp`, `./ech`, `./init`, `./wasm` |
| [`@superdoh/ech-probe`](./packages/ech-probe/README.md) | [`packages/ech-probe`](./packages/ech-probe) | Zero-PKI TLS 1.3 ECH retry-config probe (~23 KiB bundled) with opt-in X.509 chain verification + Mozilla CA store and pure config parser (`cloudflare:sockets` + `node:net`) | `.`, `./verified`, `./config` |

## Workspace Commands

```bash
# Install workspace links and dev tooling
npm install

# Build all packages into packages/*/dist/ (uses checked-in WASM in packages/dns/wasm/)
npm run build

# Rebuild Rust/WASM from source (requires rustc, wasm32-unknown-unknown, wasm-bindgen-cli; optional wasm-opt)
npm run build:wasm

# Typecheck all packages and consumer .d.ts suites
npm run typecheck

# Run Rust unit tests for @superdoh/dns
npm run test:rust

# Run full build + typecheck + Rust tests + Node/workerd/packaging test suites
npm test
```

## Documentation

- [`@superdoh/dns` README](./packages/dns/README.md)
- [`@superdoh/ech-probe` README](./packages/ech-probe/README.md)
- [Domain Glossary (`CONTEXT.md`)](./CONTEXT.md)

## License

[MIT](./LICENSE). Third-party notices for vendored/compiled components are shipped inside each package (`packages/dns/THIRD_PARTY_LICENSES.txt`, `packages/dns/LICENSE.domain`, `packages/ech-probe/vendor/licenses/`).
