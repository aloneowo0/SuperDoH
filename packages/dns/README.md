# `@superdoh/dns`

Standalone **Sans-I/O** TypeScript DNS packet parser, DNSSEC-safe editor, and protocol toolkit backed by Rust/WASM (`domain 0.13.1`).

- **Zero network I/O**: Pure packet transformation and wire framing — never calls `fetch()` or opens sockets.
- **Zero-config sync startup** across **Cloudflare Workers (`workerd` with `no_nodejs_compat`)**, **Node.js**, **Bun**, and **Deno** via `package.json` conditional exports.
- **Explicit browser/bundler init** via `@superdoh/dns/init`.
- **Full DNS protocol coverage**: 38 native RR types + lossless `Raw` fallback, EDNS(0) (`ECS`, `COOKIE`, `TCP_KEEPALIVE`, `PADDING` / RFC 8467, `EDE`), SVCB/HTTPS (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `dohpath`, `ohttp`, `tls-supported-groups`), RFC 8484 DoH, RFC 1035 DNS-over-TCP framing, and RFC 9849 ECHConfigList parsing.
- **DNSSEC & TSIG safety**: Automatic `AD` bit clearing and covered `RRSIG` stripping via `DnsEditor`, plus a hard guard preventing accidental re-encoding of `TSIG` / `SIG(0)` records.

## Subpath Exports

| Import Path | Runtime Behavior | Contents |
| --- | --- | --- |
| `@superdoh/dns` | Sync auto-init (`workerd`, `node`, `default`); uninitialized (`browser`) | Core parser/encoder, EDNS, SVCB/HTTPS, record helpers, `DnsEditor`, TypeScript types |
| `@superdoh/dns/doh` | Sync auto-init (`workerd`, `node`, `default`); uninitialized (`browser`) | Sans-I/O RFC 8484 DoH & DNS-JSON request/response helpers |
| `@superdoh/dns/ech` | Sync auto-init (`workerd`, `node`, `default`); uninitialized (`browser`) | Pure RFC 9849 `ECHConfigList` parser & HTTPS ECH helpers |
| `@superdoh/dns/tcp` | Pure JS (zero WASM) | RFC 1035 DNS-over-TCP 2-byte length-prefixed framing & incremental stream deframer |
| `@superdoh/dns/init` | Explicit init | `init(source?)`, `initSync(module)`, `isInitialized()` for browsers and custom bundlers |

## Quick Start

### Cloudflare Workers (`workerd`, `no_nodejs_compat` safe)

No async init step and no Node.js compatibility flags are required — the `workerd` conditional export statically imports the compiled `.wasm` module and initializes synchronously on module load.

```ts
import { TYPES, editMessage } from '@superdoh/dns';
import {
  createDohRequest,
  createDohResponse,
  finalizeResponse,
  parseDohRequest,
} from '@superdoh/dns/doh';
import { applyHttpsEch } from '@superdoh/dns/ech';

export default {
  async fetch(request: Request): Promise<Response> {
    // 1. Parse incoming RFC 8484 DoH query (GET ?dns=, POST wire, or opt-in DNS-JSON)
    const { wire: queryWire, format, query } = await parseDohRequest(request, {
      allowJson: true,
    });

    // 2. Forward to your upstream using standard fetch()
    const upstreamReq = createDohRequest('https://cloudflare-dns.com/dns-query', queryWire);
    const upstreamRes = await fetch(upstreamReq);
    const upstreamWire = new Uint8Array(await upstreamRes.arrayBuffer());

    // 3. Edit records safely (automatically clears AD and strips only affected RRSIGs)
    const editor = editMessage(upstreamWire)
      .setTtl(60, { rtype: TYPES.A })
      .mutate((msg) => applyHttpsEch(msg, 'AEX+DQBB...'));

    // 4. Re-align ID/questions/RD/CD to original client query and enforce max size
    const finalWire = finalizeResponse(editor.message, query, queryWire, {
      maxResponseBytes: 4096,
      invalidateRrsets: [...editor.invalidatedRrsets],
    });

    return createDohResponse(finalWire, { format });
  },
};
```

### Node.js (and Bun / Deno)

Zero-config synchronous initialization via `node:fs`:

```ts
import {
  TYPES,
  buildQuery,
  buildResponse,
  editMessage,
  extractIps,
  parseMessage,
  toDnsJson,
} from '@superdoh/dns';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';

// Build a DNS query wire packet directly (no intermediate JSON)
const queryWire = buildQuery('example.com', TYPES.A, 0x1234);

// Frame/deframe DNS-over-TCP streams (pure JS, zero WASM)
const framed = frameTcpMessage(queryWire);
const framer = createTcpFramer();
const [unframed] = framer.push(framed);
if (!unframed) throw new Error('incomplete TCP frame');

// Parse without formatting zonefile `data` strings by default (faster)
const parsed = parseMessage(unframed);
// Pass `{ includeDisplay: true }` when you want human-readable `record.data` strings
const withDisplay = parseMessage(unframed, { includeDisplay: true });

// DNSSEC-safe chained editing + RFC 8467 query padding (multiple of 128 bytes)
const paddedQuery = editMessage(parsed)
  .setEdns({ udp_payload_size: 1232 })
  .setEcs({ address: '203.0.113.0', source_prefix: 24 })
  .pad() // 128-byte blocks for queries, 468-byte blocks for responses
  .toWire();

// Build a response and run fast zero-copy wire inspection
const responseWire = buildResponse(parsed, {
  answers: [
    { name: 'example.com', rtype: TYPES.A, class: 1, ttl: 60, rdata: { A: { addr: '93.184.216.34' } } },
  ],
});
const ips = extractIps(responseWire, TYPES.A);
const json = toDnsJson(responseWire);
```

### Browser / Custom Bundlers

In browser environments, the `"browser"` export condition points to the uninitialized core so you control how the `.wasm` binary is loaded:

```ts
import { init } from '@superdoh/dns/init';
import { buildQuery, parseMessage } from '@superdoh/dns';

// Loads the adjacent bundled `dns_bindgen_bg.wasm` automatically,
// or pass a URL, Response, ArrayBuffer, Uint8Array, or WebAssembly.Module.
await init();

const wire = buildQuery('cloudflare.com', 'HTTPS', 42);
const msg = parseMessage(wire);
```

## Core API Summary

### Constants
- `FLAGS`: `QR`, `AA`, `TC`, `RD`, `RA`, `AD`, `CD`
- `TYPES`: `A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `SIG`, `AAAA`, `SRV`, `DNAME`, `OPT`, `DS`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `TLSA`, `SVCB`, `HTTPS`, `TSIG`, `ANY`, `CAA`
- `EDNS_OPTIONS`: `ECS` (8), `COOKIE` (10), `TCP_KEEPALIVE` (11), `PADDING` (12), `EDE` (15)
- `SVC_PARAMS`: `MANDATORY` (0), `ALPN` (1), `NO_DEFAULT_ALPN` (2), `PORT` (3), `IPV4HINT` (4), `ECH` (5), `IPV6HINT` (6), `DOHPATH` (7), `OHTTP` (8), `TLS_SUPPORTED_GROUPS` (9)

### Packet, RDATA & Wire Inspection
- `createMessage(options?)`, `parseMessage(wire, { includeDisplay? })`, `encodeMessage(msg, options?)`, `encodeResponse(msg, query, maxBytes, options?)`
- `buildQuery(name, rtype?, id?, options?)`, `buildResponse(query, options?)`
- **Zero-JSON `wire -> wire` primitives**: `prepareQueryWire(queryWire, options?)` (EDNS0 + public ECS + optional `StreamTarget` TCP framing), `buildIpResponse(queryWire, ips, options?)` (`StaticCompressor` pointer-compressed `A`/`AAAA`), `buildErrorResponse(queryWire, options?)` (with optional RFC 8914 `EDE` + 12-byte header fallback), `padMessageWire(wire, blockSize?, udpPayloadSize?)`
- **Native IP helpers (`core::net`)**: `parseIpBytes(ip)`, `isPublicIp(ip)`
- `decodeRdata(rtype, bytes)`, `encodeRdata(rtype, value)`
- `validateMessage(wire)`, `matchResponse(response, query)`, `extractIps(wire, rtype?)`, `toDnsJson(wire)`
- `typeCode(name)`, `typeName(code)`, `normalizeDomainName(name)`

### EDNS(0) & SVCB/HTTPS Helpers
- `getEdns`, `setEdns`, `removeEdns`, `getEdnsOption`, `setEdnsOption`, `removeEdnsOption`, `getRcode`, `setRcode`
- `encodeEcs` / `decodeEcs` / `getEcs` / `setEcs`
- `encodeEde` / `decodeEde` / `getEde` / `setEde`
- `encodeCookie` / `decodeCookie` / `getCookie` / `setCookie`
- `encodeKeepalive` / `decodeKeepalive` / `getTcpKeepalive` / `setTcpKeepalive`
- `encodePadding` / `decodePadding` / `getPadding` / `setPadding`, `padMessage(message, blockSize?, udpPayloadSize?)`
- `encodeSvcParam` / `decodeSvcParam` / `getSvcParam` / `setSvcParam` / `removeSvcParam` (fully typed overloads for keys `0`–`9`)

### Record Helpers & `DnsEditor`
- Plain helpers (with optional RRset tracking): `addRecords`, `removeRecords`, `replaceRecords`, `setTtl`, `setRecordName`, `rewriteQuery`
- `editMessage(input, options?)` / `class DnsEditor`: chainable methods (`addRecords`, `removeRecords`, `replaceRecords`, `setTtl`, `setRecordName`, `rewriteQuery`, `setRcode`, `setEdns`, `removeEdns`, `setEdnsOption`, `removeEdnsOption`, `setEcs`, `setEde`, `setCookie`, `setTcpKeepalive`, `setPadding`, `pad`, `invalidateRrset`, `mutate`) plus `encode(options?)`, `toWire(options?)`, and `toResponseWire(originalQuery, maxBytes, options?)`.

### Protocol Subpaths
- **`@superdoh/dns/doh`**: `DNS_MEDIA_TYPE`, `DNS_JSON_MEDIA_TYPE`, `DohHttpError`, `encodeDnsBase64Url`, `decodeDnsBase64Url`, `createDohRequest`, `parseDohRequest` (supports `negotiateResponseFormat` & `randomizeJsonId`), `readDohResponse`, `cancelDohBody`, `createDohResponse`, `finalizeResponse`, `toDnsJson`.
- **`@superdoh/dns/tcp`** (zero WASM): `frameTcpMessage`, `unframeTcpMessage`, `createTcpFramer`.
- **`@superdoh/dns/ech`**: `ECH_VERSION_DRAFT_18`, `EchConfigError`, `parseEchConfigList`, `inspectHttpsWire`, `rewriteHttpsEchWire`, `getHttpsEch`, `setHttpsEch`, `extractHttpsEch`, `applyHttpsEch`.

## Building from Source

```bash
# 1. Build Rust WASM bindings into packages/dns/wasm/ (runs wasm-opt -Oz automatically if available)
node packages/dns/scripts/build-wasm.mjs

# 2. Compile TypeScript and stage dist/ + dist/wasm/
node packages/dns/scripts/build.mjs
```
