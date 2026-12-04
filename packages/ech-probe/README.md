# `@superdoh/ech-probe`

Lightweight TLS 1.3 Encrypted Client Hello (ECH) retry-config probe and `ECHConfigList` parser for **Cloudflare Workers (`workerd`, `no_nodejs_compat`)**, **Node.js**, **Bun**, **Deno**, and **browsers**.

- **Zero-PKI default entrypoint (`@superdoh/ech-probe`)**: Under 25 KB bundled — performs a full TLS 1.3 handshake with intentionally invalid outer ECH, verifies `CertificateVerify` (RSA-PSS >= 2048-bit, ECDSA P-256/P-384/P-521, Ed25519 via pure WebCrypto + minimal DER SPKI parser) and `Finished`, writes client `Finished`, and returns parsed ECH retry configs (`authenticated: false`).
- **Opt-in X.509 chain verification (`@superdoh/ech-probe/verified`)**: Loads the bundled PKI verifier and lazy Mozilla root CA store (or custom PEM/DER `caCertificates`) for authenticated probes (`authenticated: true`), keeping the ~760 KB PKI/CA store completely tree-shaken out of apps that only import `@superdoh/ech-probe`.
- **Pure config parser (`@superdoh/ech-probe/config`)**: Zero-network, zero-PKI RFC 9849 `ECHConfigList` parser.
- **Cross-runtime TCP transport**: Uses `cloudflare:sockets` in `workerd`, `node:net` in Node.js / Bun / Deno, and `probeWithConnect(connect, options)` in browsers or custom runtimes.

## Subpath Exports

| Import Path | Runtime Behavior | Contents |
| --- | --- | --- |
| `@superdoh/ech-probe` | `workerd` (`cloudflare:sockets`), `node` / `default` (`node:net`), `browser` (transport-injected) | `probeEch` (Workers/Node), `probeWithConnect`, `parseEchConfigList`, `EchProbeError`, types (zero PKI / CA store) |
| `@superdoh/ech-probe/verified` | `workerd`, `node` / `default`, `browser` | `probeEchVerified`, `probeEch` (polymorphic), `probeWithConnectVerified`, `probeWithConnect`, `parseTrustAnchors`, `parseEchConfigList`, `EchProbeError`, types |
| `@superdoh/ech-probe/config` | Pure JS (zero network, zero PKI) | `parseEchConfigList`, `EchProbeError`, config types |

## Quick Start

### Cloudflare Workers (`workerd`, `no_nodejs_compat` safe)

Fast zero-PKI probe (keeps Worker bundle tiny):

```ts
import { probeEch } from '@superdoh/ech-probe';

export default {
  async fetch(): Promise<Response> {
    const result = await probeEch({
      hostname: 'cloudflare-ech.com',
      alpn: ['h2', 'http/1.1'],
      timeoutMs: 5000,
    });

    return Response.json({
      authenticated: result.authenticated,
      base64: result.base64,
      configs: result.configs.length,
    });
  },
};
```

Full X.509 certificate chain & hostname verification against the built-in Mozilla root store (or custom PEM/DER CAs):

```ts
import { probeEchVerified } from '@superdoh/ech-probe/verified';

export default {
  async fetch(): Promise<Response> {
    const result = await probeEchVerified({
      hostname: 'cloudflare-ech.com',
      timeoutMs: 5000,
    });

    return Response.json({
      authenticated: result.authenticated, // true
      serverName: result.serverName,
      base64: result.base64,
    });
  },
};
```

### Node.js (and Bun / Deno)

Works out-of-the-box over `node:net` TCP sockets:

```ts
import { probeEch } from '@superdoh/ech-probe';
import { parseTrustAnchors, probeEchVerified } from '@superdoh/ech-probe/verified';

// 1. Fast zero-PKI probe (verifies TLS 1.3 CertificateVerify + Finished)
const fast = await probeEch({
  hostname: '1.1.1.1',
  serverName: 'cloudflare-ech.com',
  port: 443,
  alpn: ['h2'],
});

// 2. Authenticated probe with X.509 chain + hostname validation
const verified = await probeEchVerified({
  hostname: 'cloudflare-ech.com',
  timeoutMs: 8000,
});

// 3. Preflight custom PEM/DER trust anchors without network I/O
const roots = parseTrustAnchors();
console.log(fast.base64, verified.authenticated, roots.length);
```

### Pure Offline `ECHConfigList` Parsing (Browsers / Edge / Node)

```ts
import { parseEchConfigList } from '@superdoh/ech-probe/config';

// Wire-encoded ECHConfigList (2-byte total length + one or more ECHConfig entries)
const wireBytes = new Uint8Array([0x00, 0x06, 0xfe, 0x0e, 0x00, 0x02, 0x01, 0x02]);
const list = parseEchConfigList(wireBytes);
console.log(list.base64, list.configs);
```

## Security Model

- **Unverified mode (`@superdoh/ech-probe`)**: Always verifies the TLS 1.3 `CertificateVerify` signature (using the leaf certificate's SPKI, enforcing RSA >= 2048 bits and canonical DER) and `server Finished` MAC, and sends `client Finished`. It does **not** verify the X.509 trust chain or hostname (`authenticated: false`). Calling `probeEch` from `@superdoh/ech-probe` with `verifyCertificate: true` or `caCertificates` throws a `TypeError` directing you to `@superdoh/ech-probe/verified`.
- **Verified mode (`@superdoh/ech-probe/verified`)**: Additionally validates canonical X.509 DER, validity windows, signature algorithms (rejecting SHA-1/weak RSA-PSS), RSA >= 2048 bits, CA `basicConstraints`/`pathLenConstraint`/`keyUsage`/`extendedKeyUsage`, leaf DNS `subjectAltName` matching, and RFC 5280 `nameConstraints` against the bundled Mozilla CA snapshot (loaded lazily by issuer subject) or custom `caCertificates`.

## Building from Source

```bash
node packages/ech-probe/scripts/build.mjs
```
