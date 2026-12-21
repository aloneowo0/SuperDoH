<div align="center">
  <img src="../../assets/logo.svg" width="84" height="84" alt="@superdoh/dns logo" />

  # `@superdoh/dns`

  *DNS for Humans — 基于 Rust `domain 0.13` + WASM 的人性化 Sans-I/O DNS 协议工具库*

  [![Version](https://img.shields.io/badge/version-0.2.0-0EA5E9?style=flat-square)](./package.json)
  [![Runtimes](https://img.shields.io/badge/runtimes-Workers_%7C_Node_%7C_Deno_%7C_Bun_%7C_Browser-F38020?style=flat-square&logo=cloudflare&logoColor=white)](#子路径导出)
  [![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?style=flat-square&logo=typescript&logoColor=white)](./tsconfig.json)
  [![WASM Core](https://img.shields.io/badge/Rust_WASM-domain_0.13.1-000000?style=flat-square&logo=rust&logoColor=white)](./rust/Cargo.toml)
  [![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square)](./LICENSE)

  [特性](#特性) • [子路径导出](#子路径导出) • [快速上手](#快速上手) • [核心接口](#核心接口) • [源码构建](#源码构建)
</div>

`@superdoh/dns` 是一个**零网络 I/O（Sans-I/O）**的跨运行时 DNS 线格式解析、DNSSEC 安全编辑与 DoH / DoT / ECH 协议工具包。它在保留 Rust `domain 0.13.1` 完整协议能力的同时，提供类 Python `requests` 风格的简洁动词与分组工具箱。

> [!TIP]
> 在 **Cloudflare Workers**（`workerd`，无需 `nodejs_compat`）、**Node.js**、**Bun** 与 **Deno** 中导入即可同步使用，无需手动调用异步初始化函数；浏览器端可通过 `@superdoh/dns/init` 按需加载 `.wasm` 模块。

## 特性

- **直觉化高层动词**：以 `query`、`inspect`、`reply`、`edit`、`parse`、`encode`、`pad`、`serveDoh` 与 `sanitizeDohResponseWire` 覆盖常见场景，辅以全 `camelCase` 类型契约。
- **全量 DNS 与 DoH 协议覆盖**：原生支持 38 种标准 RR 类型、RFC 3597 `TYPE<N>` 与无损 `Raw` 字节兜底；完整支持 EDNS(0)（`ECS` 含 `0.0.0.0/0` 与 `::/0` 隐私退出、`COOKIE`、`TCP_KEEPALIVE`、RFC 7830/8467 `PADDING`、`EDE` 与 12 位扩展 RCODE）、SVCB / HTTPS 参数（`0..9` + 自定义键）、RFC 8484 DoH（`GET` / `HEAD` / `POST` / CORS `OPTIONS`）+ 全参数 `application/dns-json`（`name`、`type`、`cd`、`do`、`edns_client_subnet`、`ct`、`random_padding`）、RFC 1035 TCP 分帧及 RFC 9849 `ECHConfigList`。
- **单遍 `wire -> wire` 快路径与响应隐私清洗**：内置无需序列化完整 AST 的 WASM 原语（`query.prepare`、`reply.ips`、`inspect`、`inspectHttps`、`rewriteHttpsEch`、`sanitizeDohResponseWire`），单遍完成逐跳选项剥离、非显式回显 `ECS` 与 `DO=0` 签名清理、`468B` 块对齐填充及 RFC 8484 §5.1 / RFC 2308 缓存 `cacheTtl` 推导。
- **DNSSEC 与消息认证保护**：`edit()` 自动追踪被修改的 RRset，编码时清除 `AD` 标志并仅剥离受影响的 `RRSIG`；对携带 `TSIG` / `SIG(0)` 的报文默认阻止静默重编码，避免输出损坏签名。

## 子路径导出

| 导入路径 | 运行时加载行为 | 包含内容 |
| --- | --- | --- |
| `@superdoh/dns` | `workerd` / `node` 自动同步初始化；`browser` 待初始化 | 核心动词（`query`、`inspect`、`reply`、`edit`、`serveDoh`、`sanitizeDohResponseWire` 等）及 `rr`、`edns`、`svcb`、`ip`、`doh`、`ech` 工具箱 |
| `@superdoh/dns/doh` | `workerd` / `node` 自动同步初始化；`browser` 待初始化 | `serveDoh`、`sanitizeDohResponseWire` 与纯 Sans-I/O RFC 8484 DoH / DNS-JSON 请求响应编解码 |
| `@superdoh/dns/ech` | `workerd` / `node` 自动同步初始化；`browser` 待初始化 | RFC 9849 `ECHConfigList` 解析、单遍 `inspectHttps` 与 `rewriteHttpsEch` |
| `@superdoh/dns/tcp` | 纯 JS（零 WASM 依赖） | RFC 1035 DNS-over-TCP 双字节大端长度帧编解码与流式拆包状态机 |
| `@superdoh/dns/init` | 显式初始化入口 | 供浏览器与自定义打包器调用的 `init(source?)`、`initSync(module)` 与 `isInitialized()` |

## 快速上手

### 1. Cloudflare Workers 构建 DoH 服务（`serveDoh` + `sanitizeDohResponseWire`）

`serveDoh` 自动完成 `GET` / `HEAD ?dns=`、`POST application/dns-message`、`GET` / `HEAD` 全参数 DNS-JSON（`name`、`type` 含 `TYPE<N>`、`cd`、`do`、`edns_client_subnet`、`ct`、`random_padding`）、可选 CORS `OPTIONS` 预检（`cors: true`）、`Accept` 内容协商及 RFC 错误状态码映射：

```ts
import { TYPES, reply, sanitizeDohResponseWire, serveDoh } from '@superdoh/dns';
import { createDohRequest, readDohResponse } from '@superdoh/dns/doh';
import { rewriteHttpsEch } from '@superdoh/dns/ech';

export default {
  async fetch(request: Request): Promise<Response> {
    return serveDoh(
      request,
      async (ctx) => {
        // 1. 高版本 EDNS 探测返回 BADVERS(16)，Canary 域名一键返回 NXDOMAIN
        if (ctx.ednsVersion !== null && ctx.ednsVersion > 0) {
          return reply.error(ctx.wire, 16);
        }
        if (ctx.name === 'use-application-dns.net') {
          return reply.nxdomain(ctx.wire);
        }

        // 2. 生成携带 EDNS(0) 与公网掩码 ECS 的上游查询报文（尊重客户端 /0 隐私退出）
        const upstreamQuery = ctx.prepare({
          clientIp: ctx.clientEcsOptOut ? null : request.headers.get('CF-Connecting-IP'),
        });
        const res = await fetch(createDohRequest('https://dns.google/dns-query', upstreamQuery));
        let upstreamWire = await readDohResponse(res);

        // 3. 单遍注入 HTTPS(65) ECH 参数
        if (ctx.rtype === TYPES.HTTPS) {
          upstreamWire = rewriteHttpsEch(upstreamWire, ctx.wire, 'AEX+DQBB...', {
            alpn: ['h2', 'h3'],
          }).wire;
        }

        // 4. 单遍剥离逐跳选项 / 未请求回显 ECS / DO=0 签名，按 468B 填充并推导缓存 TTL
        const sanitized = sanitizeDohResponseWire(upstreamWire, ctx.wire, { padBlockSize: 468 });
        return {
          wire: sanitized.wire,
          cacheControl:
            sanitized.cacheTtl !== null
              ? `private, max-age=${sanitized.cacheTtl}`
              : 'private, no-store',
        };
      },
      { cors: true, allowBadEdnsVersion: true },
    );
  },
};
```

### 2. Node.js / Bun / Deno 客户端查询、检视与编辑

```ts
import * as dns from '@superdoh/dns';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';

// 1. 构建查询报文（可选自动注入公网 ECS、RFC 8467 块填充或 TCP 长度帧头）
const queryWire = dns.query('example.com', 'A', {
  id: 0x1234,
  clientIp: '203.0.113.42',
  pad: true,
});

// 2. DNS-over-TCP 帧封装与流式拆包（纯 JS，零 WASM 开销）
const framed = frameTcpMessage(queryWire);
const framer = createTcpFramer();
const [unframed] = framer.push(framed);
if (!unframed) throw new Error('incomplete TCP frame');

// 3. 构建指针压缩的 IP 响应并通过惰性视图检视
const responseWire = dns.reply(unframed, ['93.184.216.34', '93.184.216.35'], { ttl: 120 });
const pkt = dns.inspect(responseWire, unframed);
console.log(pkt.ok, pkt.rcode, pkt.ipStrings);

// 4. 从视图直接进入链式 DNSSEC 安全编辑器并应用 468 字节响应填充
const customWire = pkt
  .edit()
  .txt('example.com', 'v=spf1 -all', 300)
  .https('example.com', { alpn: ['h2', 'h3'], ipv4Hint: ['93.184.216.34'] })
  .pad()
  .bytes();

void customWire;
```

### 3. 浏览器与自定义打包器

在 `"browser"` 导出条件下，包本体不会发起静态 `.wasm` 导入，由调用方显式控制二进制加载时机：

```ts
import { init } from '@superdoh/dns/init';
import { inspect, query } from '@superdoh/dns';

// 默认加载同目录打包产物，也可传入 URL / Response / BufferSource / WebAssembly.Module
await init();

const wire = query('cloudflare.com', 'HTTPS', { id: 42 });
const pkt = inspect(wire);
console.log(pkt.id, pkt.questionCount);
```

## 核心接口

### 常量表

- **`FLAGS`**：`QR`、`AA`、`TC`、`RD`、`RA`、`AD`、`CD`
- **`TYPES`**：`A`、`NS`、`CNAME`、`SOA`、`PTR`、`MX`、`TXT`、`SIG`、`AAAA`、`SRV`、`DNAME`、`OPT`、`DS`、`RRSIG`、`NSEC`、`DNSKEY`、`NSEC3`、`TLSA`、`SVCB`、`HTTPS`、`TSIG`、`ANY`、`CAA`
- **`EDNS_OPTIONS`**：`ECS` (`8`)、`COOKIE` (`10`)、`TCP_KEEPALIVE` (`11`)、`PADDING` (`12`)、`EDE` (`15`)
- **`SVC_PARAMS`**：`MANDATORY` (`0`)、`ALPN` (`1`)、`NO_DEFAULT_ALPN` (`2`)、`PORT` (`3`)、`IPV4HINT` (`4`)、`ECH` (`5`)、`IPV6HINT` (`6`)、`DOHPATH` (`7`)、`OHTTP` (`8`)、`TLS_SUPPORTED_GROUPS` (`9`)

### 顶层动词

| 函数 | 说明 |
| --- | --- |
| `query(name, rtype?, options?)` | 构建查询报文（支持 `id`、`flags`、`class`、`edns`、`clientIp`、`ecs`、`pad`、`tcp` 及 `TYPE<N>`） |
| `query.prepare(wire, options?)` | 单遍 `wire -> wire` 附加 EDNS(0)、公网掩码 ECS、剥离逐跳选项及可选 `StreamTarget` TCP 双字节帧头 |
| `inspect(wire, expectedQuery?)` | 单遍校验报文并可选核对查询一致性，返回惰性 `DnsPacketView`（`.ok`、`.rcode`、`.qname`、`.qtype`、`.qclass`、`.clientEcs`、`.minAnswerTtl`、`.ips` 含 `ttl`、`.ipStrings`、`.ech`、`.https()`、`.json()`、`.parse()`、`.edit()`） |
| `reply(query, answersOrIps?, options?)` | 构建响应报文，附带 `reply.{ips, nodata, nxdomain, servfail, error}` 快捷构造器 |
| `edit(input, options?)` | 创建基于驻留 WASM `WasmPacket` 句柄的零 JSON DNSSEC 安全链式 `DnsEditor`（支持 `.id` / `.alignToQuery` / `.a` / `.aaaa` / `.cname` / `.txt` / `.https` / `.svcb` / `.ech` / `.flattenHttps` / `.httpsHints` / `.ttl` / `.clampTtl` / `.rename` / `.rcode` / `.edns` / `.ecs` / `.ede` / `.pad` / `.bytes` / `.toResponseWire` / `.dispose`） |
| `parse(wire, { includeDisplay? })` | 解码完整 38 种原生 RR 结构；默认省略展示字符串 `data` 以节省开销 |
| `encode(msg, options?)` | 单遍编码 `DnsMessage`（附带带尺寸上限与请求一致性核验的 `encode.response`） |
| `pad(wire \| msg, blockSize?, udpSize?)` | 统一对线格式字节或 `DnsMessage` 执行 RFC 8467 块对齐填充（查询默认 `128B`，响应默认 `468B`） |
| `serveDoh(request, handler, options?)` | 高阶 DoH 处理器（别名 `doh.serve`），支持 `GET` / `HEAD` / `POST`、可选 `cors`（`OPTIONS` `204` 预检）、全参数 `dns-json` 与 `allowBadEdnsVersion` |
| `sanitizeDohResponseWire(resWire, reqWire, opts?)` | 单遍 WASM 响应清洗器（别名 `doh.sanitizeResponse`）：剥离逐跳选项、非请求回显 `ECS` 与 `DO=0` 签名，执行客户端 `OPT` 上限内的块填充并推导 `cacheTtl` |
| `toDnsJson(wire)` | 将二进制 DNS 报文单遍转换为标准 Google / Cloudflare `application/dns-json` 对象（剔除伪记录 `OPT`） |

> [!IMPORTANT]
> `encode()` 与 `edit().bytes()` 默认启用 `TSIG` / `SIG(0)` 消息认证保护：若输入报文携带认证记录，直接重编码会抛出异常；在代理转发场景下可传入 `{ stripAuth: true }` 或使用默认剥离认证记录的 `encode.response()` / `finalizeResponse()`。

### 分组工具箱

- **`rr`（记录构建与 RDATA 编解码）**：
  - 构建器：`rr.a`、`rr.aaaa`、`rr.cname`、`rr.ns`、`rr.ptr`、`rr.dname`、`rr.txt`、`rr.mx`、`rr.srv`、`rr.soa`、`rr.caa`、`rr.https`、`rr.svcb`、`rr.tlsa`、`rr.ds`、`rr.dnskey`、`rr.sshfp`、`rr.naptr`、`rr.raw` 以及支持全部 38 种原生类型的泛型 `rr.record`。
  - 工具函数：`rr.value(record)`、`rr.createMessage`、`rr.decodeRdata`、`rr.encodeRdata`、`rr.add`、`rr.remove`、`rr.replace`、`rr.setTtl`、`rr.rename`、`rr.rewriteQuery`。
- **`edns`（EDNS0 与扩展选项）**：
  - `edns.get`、`edns.set`、`edns.remove`、`edns.getOption`、`edns.setOption`、`edns.removeOption`、`edns.getRcode`、`edns.setRcode`。
  - 子命名空间：`edns.{ecs, ede, cookie, keepalive, padding}.{encode, decode, get, set}`。
- **`svcb`（RFC 9460 服务绑定参数）**：`svcb.{encodeParam, decodeParam, getParam, setParam, removeParam}`（其中 `ALPN` 解码统一返回 `string[]`，编码同时兼容 `string` 与 `ByteData`）。
- **`ip`（原生地址解析与扫描）**：`ip.parseBytes(addr)`、`ip.isPublic(addr)`、`ip.extract(wire, rtype?)`。
- **`doh`（`@superdoh/dns/doh`）**：`serveDoh`（`doh.serve`）、`sanitizeDohResponseWire`（`doh.sanitizeResponse`）、`createDohRequest`（支持 `POST` / `GET` / `HEAD`）、`parseDohRequest`（支持 `GET` / `HEAD` 及全参数 `dns-json`：`name` / `type` 含 `TYPE<N>` / `cd` / `do` / `edns_client_subnet` / `ct` / `random_padding`）、`readDohResponse`、`cancelDohBody`、`createDohResponse`（支持 `isHead`）、`finalizeResponse`、`encodeDnsBase64Url`、`decodeDnsBase64Url`、`DohHttpError`。
- **`ech`（`@superdoh/dns/ech`）**：`parseEchConfigList`、`filterEchConfigList`（`ech.filterConfigList`）、`inspectHttps`（`ech.inspect`）、`rewriteHttpsEch`（`ech.rewrite`）、`getHttpsEch`、`setHttpsEch`、`extractHttpsEch`、`applyHttpsEch`、`EchConfigError`。
- **`tcp`（`@superdoh/dns/tcp`）**：`frameTcpMessage`（`tcp.frame`）、`unframeTcpMessage`（`tcp.unframe`）、`createTcpFramer`（`tcp.createFramer`）。

## 源码构建

仓库已提交预编译 WASM 产物；若修改了 `rust/src/` 下的 Rust 源码，可按如下步骤重新编译：

```bash
# 1. 编译 Rust WASM 绑定（若环境已安装 wasm-opt 会自动执行 -Oz 体积优化）
node packages/dns/scripts/build-wasm.mjs

# 2. 编译 TypeScript 并生成 dist/ 多条件导出产物
node packages/dns/scripts/build.mjs
```
