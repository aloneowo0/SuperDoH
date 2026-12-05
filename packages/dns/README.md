# `@superdoh/dns`

**DNS for Humans** — a clean, Python-`requests`-inspired **Sans-I/O** TypeScript DNS packet parser, DNSSEC-safe editor, and protocol toolkit backed by Rust/WASM (`domain 0.13.1`).

- **Human-first ergonomics, zero feature loss**: Cohesive verbs (`query`, `inspect`, `reply`, `edit`, `parse`, `encode`, `pad`, `serveDoh`) and focused toolkits (`rr`, `edns`, `svcb`, `ip`, `doh`, `ech`, `tcp`) with 100% `camelCase` types.
- **Zero network I/O**: Pure packet transformation and wire framing — never calls `fetch()` or opens sockets.
- **Zero-config sync startup** across **Cloudflare Workers (`workerd` with `no_nodejs_compat`)**, **Node.js**, **Bun**, and **Deno** via `package.json` conditional exports; explicit browser init via `@superdoh/dns/init`.
- **Full DNS protocol coverage**: All 38 native RR types + lossless `Raw` fallback, EDNS(0) (`ECS`, `COOKIE`, `TCP_KEEPALIVE`, `PADDING` / RFC 8467, `EDE`, 12-bit extended RCODE), SVCB/HTTPS (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `dohpath`, `ohttp`, `tls-supported-groups`), RFC 8484 DoH + DNS-JSON, RFC 1035 DNS-over-TCP framing, and RFC 9849 `ECHConfigList` parsing & injection.
- **DNSSEC & TSIG safety**: Automatic `AD` bit clearing and selective covered `RRSIG` stripping via `edit()`, plus a hard guard preventing accidental re-encoding of `TSIG` / `SIG(0)` records.

## Subpath Exports

| Import Path | Runtime Behavior | Contents |
| --- | --- | --- |
| `@superdoh/dns` | Sync auto-init (`workerd`, `node`, `default`); uninitialized (`browser`) | `query`, `inspect`, `reply`, `edit`, `parse`, `encode`, `pad`, `serveDoh`, plus `rr`, `edns`, `svcb`, `ip`, `doh`, `ech` |
| `@superdoh/dns/doh` | Sync auto-init (`workerd`, `node`, `default`); uninitialized (`browser`) | `serveDoh` (`doh.serve`) & Sans-I/O RFC 8484 DoH + DNS-JSON helpers |
| `@superdoh/dns/ech` | Sync auto-init (`workerd`, `node`, `default`); uninitialized (`browser`) | RFC 9849 `ECHConfigList` parser, zero-AST `inspectHttps`, & `rewriteHttpsEch` |
| `@superdoh/dns/tcp` | Pure JS (zero WASM) | RFC 1035 DNS-over-TCP 2-byte length-prefixed framing & incremental stream deframer |
| `@superdoh/dns/init` | Explicit init | `init(source?)`, `initSync(module)`, `isInitialized()` for browsers and custom bundlers |

## Quick Start

### 1. Cloudflare Workers DoH Server in Seconds (`serveDoh`)

No async WASM init step and no Node.js compatibility flags are required on Cloudflare Workers:

```ts
import { TYPES, edit, reply, serveDoh } from '@superdoh/dns';
import { createDohRequest, readDohResponse } from '@superdoh/dns/doh';
import { rewriteHttpsEch } from '@superdoh/dns/ech';

export default {
  async fetch(request: Request): Promise<Response> {
    return serveDoh(request, async (ctx) => {
      // 1. Block Firefox DoH canary or custom rules in one line
      if (ctx.name === 'use-application-dns.net') {
        return reply.nxdomain(ctx.wire);
      }

      // 2. Prepare upstream wire (EDNS0 + masked public ECS from CF-Connecting-IP)
      const upstreamQuery = ctx.prepare({
        clientIp: request.headers.get('CF-Connecting-IP'),
      });
      const res = await fetch(createDohRequest('https://dns.google/dns-query', upstreamQuery));
      const upstreamWire = await readDohResponse(res);

      // 3. Inject ECH on HTTPS(65) answers in a single zero-AST WASM pass, or edit records
      if (ctx.rtype === TYPES.HTTPS) {
        return rewriteHttpsEch(upstreamWire, ctx.wire, 'AEX+DQBB...', { alpn: ['h2', 'h3'] }).wire;
      }

      const edited = edit(upstreamWire).ttl(60, { rtype: TYPES.A });
      return {
        wire: edited.message,
        invalidateRrsets: edited.invalidatedRrsets,
        cacheControl: 'max-age=60',
      };
    });
  },
};
```

### 2. Node.js, Bun & Deno ("Requests for DNS")

```ts
import * as dns from '@superdoh/dns';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';

// 1. Build a DNS query wire packet (with optional EDNS0, public ECS, RFC 8467 padding, or TCP framing)
const queryWire = dns.query('example.com', 'A', {
  id: 0x1234,
  clientIp: '203.0.113.42',
  pad: true, // pads query to 128-byte blocks
});

// 2. Frame / deframe DNS-over-TCP streams (pure JS, zero WASM)
const framed = frameTcpMessage(queryWire);
const framer = createTcpFramer();
const [unframed] = framer.push(framed);
if (!unframed) throw new Error('incomplete TCP frame');

// 3. Build a pointer-compressed IP response or rich multi-record response
const responseWire = dns.reply(unframed, ['93.184.216.34', '93.184.216.35'], { ttl: 120 });

// 4. Inspect wire responses lazily without allocating a full 38-RR AST unless needed
const pkt = dns.inspect(responseWire, unframed);
console.log(pkt.ok, pkt.rcode, pkt.ipStrings); // true, 0, ['93.184.216.34', '93.184.216.35']
const dnsJson = pkt.json();

// 5. Fluent DNSSEC-safe packet editing + ergonomic `rr.*` builders + 468-byte response padding
const customWire = pkt
  .edit()
  .txt('example.com', 'hello-dns', 300)
  .https('example.com', { alpn: ['h2', 'h3'], ipv4Hint: ['93.184.216.34'] })
  .pad()
  .bytes();
void dnsJson;
void customWire;
```

### 3. Browser / Custom Bundlers

In browser environments, the `"browser"` export condition points to the uninitialized core so you control how `.wasm` is loaded:

```ts
import { init } from '@superdoh/dns/init';
import { inspect, query } from '@superdoh/dns';

// Loads bundled `dns_bindgen_bg.wasm` automatically, or pass URL / Response / BufferSource / WebAssembly.Module
await init();

const wire = query('cloudflare.com', 'HTTPS', { id: 42 });
const pkt = inspect(wire);
void pkt.id;
```

## Complete API Overview

### Constants
- `FLAGS`: `QR`, `AA`, `TC`, `RD`, `RA`, `AD`, `CD`
- `TYPES`: `A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `SIG`, `AAAA`, `SRV`, `DNAME`, `OPT`, `DS`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `TLSA`, `SVCB`, `HTTPS`, `TSIG`, `ANY`, `CAA`
- `EDNS_OPTIONS`: `ECS` (8), `COOKIE` (10), `TCP_KEEPALIVE` (11), `PADDING` (12), `EDE` (15)
- `SVC_PARAMS`: `MANDATORY` (0), `ALPN` (1), `NO_DEFAULT_ALPN` (2), `PORT` (3), `IPV4HINT` (4), `ECH` (5), `IPV6HINT` (6), `DOHPATH` (7), `OHTTP` (8), `TLS_SUPPORTED_GROUPS` (9)

### Core Intent Verbs
- **`query(name, rtype?, options?)`**: Build query wire (`id`, `flags`, `class`, `edns`, `clientIp`, `ipv4Prefix`, `ipv6Prefix`, `ecs`, `pad`, `tcp`).
  - **`query.prepare(queryWire, options?)`**: Zero-JSON `wire -> wire` EDNS(0) + public-unicast ECS + optional `StreamTarget` 2-byte TCP framing.
- **`inspect(wire, expectedQuery?)`**: Single-pass wire validation & query matching returning `DnsPacketView` (`.bytes`, `.ok`, `.id`, `.isResponse`, `.rcode`, `.questionCount`, `.answerCount`, `.ips`, `.ipStrings`, `.ipv4s()`, `.ipv6s()`, `.https()`, `.ech`, `.json()`, `.parse()`, `.edit()`).
- **`reply(query, answersOrIps?, options?)`**: Build DNS response wire echoing query ID/flags/questions.
  - **`reply.ips(query, ips, options?)`**: `StaticCompressor` pointer-compressed `A` / `AAAA` fast path.
  - **`reply.nodata(query, options?)`**, **`reply.nxdomain(query)`**, **`reply.servfail(query, options?)`**, **`reply.error(query, rcode, options?)`** (with optional RFC 8914 `EDE` + 12-byte header fallback).
- **`edit(input, options?)` / `class DnsEditor`**: Fluent DNSSEC-safe editor accepting `Bytes | DnsPacketView | DnsMessage`, with shorthands `.a()`, `.aaaa()`, `.cname()`, `.txt()`, `.https()`, `.svcb()`, `.add()`, `.remove()`, `.replace()`, `.ttl()`, `.rename()`, `.rewriteQuery()`, `.rcode()`, `.edns()`, `.removeEdns()`, `.ednsOption()`, `.removeEdnsOption()`, `.ecs()`, `.ede()`, `.cookie()`, `.keepalive()`, `.padding()`, `.ech()`, `.pad()`, `.invalidateRrset()`, `.mutate()`, `.bytes()` / `.encode()` / `.toWire()`, and `.toResponseWire()`.
- **`parse(wire, { includeDisplay? })`**, **`encode(msg, options?)`**, **`encode.response(msg, queryWire, maxBytes?, options?)`**, **`pad(wire | msg, blockSize?, udpPayloadSize?)`**, **`toDnsJson(wire)`**.
- **`typeCode(name)`**, **`typeName(code)`**, **`normalizeDomainName(name)`**.

### Cohesive Toolkits
- **`rr`**:
  - Builders: `rr.a`, `rr.aaaa`, `rr.cname`, `rr.ns`, `rr.ptr`, `rr.dname`, `rr.txt`, `rr.mx`, `rr.srv`, `rr.soa`, `rr.caa`, `rr.https`, `rr.svcb`, `rr.tlsa`, `rr.ds`, `rr.dnskey`, `rr.sshfp`, `rr.naptr`, `rr.raw`, and `rr.record` (typed across all 38 native RR types via `NativeRdataMap`).
  - Codecs & mutators: `rr.value`, `rr.createMessage`, `rr.decodeRdata`, `rr.encodeRdata`, `rr.add`, `rr.remove`, `rr.replace`, `rr.setTtl`, `rr.rename`, `rr.rewriteQuery`.
- **`edns`**:
  - `edns.get`, `edns.set`, `edns.remove`, `edns.getOption`, `edns.setOption`, `edns.removeOption`, `edns.getRcode`, `edns.setRcode`.
  - Typed sub-namespaces: `edns.ecs.{encode,decode,get,set}`, `edns.ede.{encode,decode,get,set}`, `edns.cookie.{encode,decode,get,set}`, `edns.keepalive.{encode,decode,get,set}`, `edns.padding.{encode,decode,get,set}`.
- **`svcb`**: `svcb.encodeParam`, `svcb.decodeParam`, `svcb.getParam`, `svcb.setParam`, `svcb.removeParam` (typed overloads for keys `0`–`9` + custom keys).
- **`ip`**: `ip.parseBytes(addr)`, `ip.isPublic(addr)`, `ip.extract(wire, rtype?)`.
- **`doh` (`@superdoh/dns/doh`)**: `serveDoh` (`doh.serve`), `createDohRequest`, `parseDohRequest`, `readDohResponse`, `cancelDohBody`, `createDohResponse`, `finalizeResponse`, `encodeDnsBase64Url`, `decodeDnsBase64Url`, `toDnsJson`, `DohHttpError`.
- **`ech` (`@superdoh/dns/ech`)**: `parseEchConfigList`, `inspectHttps` (`ech.inspect`), `rewriteHttpsEch` (`ech.rewrite`), `getHttpsEch`, `setHttpsEch`, `extractHttpsEch`, `applyHttpsEch`, `EchConfigError`, `ECH_VERSION_DRAFT_18`.
- **`tcp` (`@superdoh/dns/tcp`)**: `frameTcpMessage` (`tcp.frame`), `unframeTcpMessage` (`tcp.unframe`), `createTcpFramer` (`tcp.createFramer`).

## Building from Source

```bash
# 1. Build Rust WASM bindings into packages/dns/wasm/ (runs wasm-opt -Oz automatically if available)
node packages/dns/scripts/build-wasm.mjs

# 2. Compile TypeScript and stage dist/ + dist/wasm/
node packages/dns/scripts/build.mjs
```
