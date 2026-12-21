# DoH 协议栈 IETF RFC、Chromium 与 DNS-JSON 合规性权威参考手册

> **规范基线（Primary Sources）**
> - **DoH 与 HTTP 语义/缓存**：RFC 8484（DNS Queries over HTTPS）、RFC 9110（HTTP Semantics）、RFC 9111（HTTP Caching）、RFC 2308（Negative Caching of DNS Queries）、RFC 4648 §5（Base64url）
> - **EDNS(0) 与抗流量分析填充**：RFC 6891（EDNS(0)）、RFC 7830（EDNS(0) Padding Option）、RFC 8467（Padding Policies for EDNS(0)）
> - **EDNS 扩展选项与 DNSSEC**：RFC 7871（EDNS Client Subnet）、RFC 7873（DNS Cookies）、RFC 7828（edns-tcp-keepalive）、RFC 7901（CHAIN Query Requests）、RFC 8914（Extended DNS Errors）、RFC 4035（DNSSEC Protocol Modifications）、RFC 5155（DNSSEC Hashed Authenticated Denial of Existence, NSEC3）
> - **服务绑定、HTTPS RR 与 ECH**：RFC 9460（SVCB and HTTPS Resource Records）、RFC 9461（Service Binding Mapping for DNS）、RFC 9849（TLS Encrypted Client Hello）、RFC 3597（Handling of Unknown DNS Resource Record Types）
> - **Chromium 网络栈源码**：
>   - `net/dns/dns_http_attempt.cc`（DoH HTTP 状态码判定与传输层健康度统计）
>   - `net/dns/resolve_context.cc`（DoH 服务器失败计数与自动回退状态机）
>   - `net/dns/dns_task_results_manager.cc` & `net/dns/dns_response_result_extractor.cc`（并发 `A`/`AAAA`/`HTTPS` 查询的 `canonical_name` 配对与 `ServiceEndpoint` 组装）
> - **DNS-JSON 事实标准**：Google Public DNS JSON API 规范（`dns.google/resolve`）与 Cloudflare 1.1.1.1 DoH JSON 格式规范
> - **SuperDoH 实现映射**：
>   - `packages/dns/rust/src/{wire_ops,edns,svcb,ech,validation,message}.rs`
>   - `packages/dns/src/{doh,core,ech}.ts`
>   - `src/{index,entrance,config}.ts`、`src/dns/{edns,ecs-override,ech,rewrite}.ts`、`src/pipeline/{index,matcher,classify}.ts`
>
> > **范围说明（现行 Worker 基线）**：本文档主要作为 `@superdoh/dns` 协议栈的 RFC 与 Chromium 合规参考手册。自 [ADR 0004](./adr/0004-stealth-entrance-primary-fallback-cn-pipeline.md)–[ADR 0007](./adr/0007-dns302-doh-redirect.md) 起，**根 Worker** 已重构为纯二进制隐蔽入口模式：不暴露 `OPTIONS` / `application/dns-json` / `/health` / CORS，入口上一切非法 HTTP 方法、参数或格式探针统一静默返回静态 `404.html`；同时命中 `dns302` 规则的查询（默认内置 `CN` 规则，可在 `src/rules/dns302.ts` 扩展多国规则）在 `dns302` 策略组（`DISABLE_GROUPS`）默认开启且 `wire.byteLength <= 512` 时零子请求返回 HTTP `302`（`Location: <targetUrl>?dns=<base64url>`、`Cache-Control: private, no-store`）。文末旧版 `src/doh.ts` / `src/profile.ts` 路径映射与 `dns-json` 条目仅对应历史版本或 `@superdoh/dns` 子包能力。

---

## 核心合规矩阵速览（Executive Summary）

| 合规域 | 权威规范与核心章节 | 关键协议不变量（Invariants） | SuperDoH 落地层 |
| :--- | :--- | :--- | :--- |
| **DoH HTTP 传输与缓存** | RFC 8484 §4.1–§4.2, §5.1, §6<br>RFC 9110 §9.3, §12.5, §15.5<br>RFC 9111 §5.2.2 · RFC 2308 §5<br>Chromium `DnsHTTPAttempt` | 支持 `GET`/`HEAD`/`POST`/`OPTIONS`；HTTP 层错误用 `400`/`405`/`406`/`413`/`414`/`415`，**所有合法 DNS 响应（含 `SERVFAIL`/`BADVERS`/`NOTIMP`/`REFUSED`/`FORMERR`）一律返回 HTTP `200 OK`**；按最小 Answer TTL 或 `min(SOA.TTL, SOA.MINIMUM)` 输出 `Cache-Control: private, max-age=<minTtl>`，`TC=1`/错误/`TTL=0` 输出 `private, no-store` | `packages/dns/src/doh.ts`<br>`src/index.ts`<br>`src/doh.ts` |
| **EDNS Padding 与抗指纹** | RFC 7830 §3.1, §4<br>RFC 8467 §4.1<br>RFC 6891 §6.1.1, §6.2.3 | 入站接受**任意字节值**的 Padding；出站仅在请求含 `OPT` 时按 `468` 字节块对齐填充且不越过请求方 `OPT` UDP Payload Size；无 `OPT` 线格式查询与 `dns-json` 响应通过 HTTP `X-Padding` 对齐 `468B`，移除 `X-Upstream-Time` 计时侧信道 | `packages/dns/rust/src/{edns,wire_ops}.rs`<br>`packages/dns/src/{core,doh}.ts`<br>`src/doh.ts` |
| **EDNS 状态机、ECS 与 `DO` 位** | RFC 6891 §6.1.1, §6.1.3<br>RFC 7871 §6, §7.1.2, §7.2.2, §7.5, §11.1<br>RFC 7873 / 7828 / 7901 / 8914<br>RFC 4035 §3.2.1 · RFC 5155 §7.2 | `VERSION > 0` 返回 `BADVERS (16)`，多 `OPT` 返回 `FORMERR (1)`；尊重客户端 `0.0.0.0/0` 与 `::/0` ECS 隐私退出，钳制客户端宽前缀至 `/24` (IPv4) / `/56` (IPv6)，拒绝非零查询 `scope`，剥离未请求的回显 `ECS`；双向剥离逐跳选项 `10`/`11`/`12`/`13`；客户端 `DO=0` 时剥离未请求的 `RRSIG`/`NSEC`/`NSEC3` | `packages/dns/rust/src/{edns,wire_ops,validation}.rs`<br>`src/{edns,profile}.ts` |
| **`SVCB`/`HTTPS`、`ECH` 与 Chromium** | RFC 9460 §2.2, §2.4.2, §7, §8<br>RFC 9461 · RFC 9849 §4<br>Chromium `DnsTaskResultsManager` | 保持 AliasMode（`priority == 0`）原样透传；仅对目标 ServiceMode 记录改写 `ech`/`alpn`/`hints`，严格维护 `mandatory (0)` 与 `no-default-alpn (2)` 约束；当地址替换扁平化 `A`/`AAAA` CNAME 时同步扁平化 `HTTPS` CNAME（`stripCname`），避免 Chromium 因跨查询 `canonical_name` 失配丢弃 ECH | `packages/dns/rust/src/{svcb,ech}.rs`<br>`src/{ech,profile,config}.ts` |
| **`application/dns-json`** | Google Public DNS JSON Spec<br>Cloudflare 1.1.1.1 DoH JSON Spec<br>RFC 3597 §5 | 完整支持 `name`、`type`（含 `TYPE<N>`）、`cd`、`do`、`edns_client_subnet`、`ct`、`random_padding`；单趟输出规范 `Status`/`TC`/`RD`/`RA`/`AD`/`CD` 与各 Section 记录（剔除伪记录 `OPT`） | `packages/dns/src/doh.ts`<br>`packages/dns/rust/src/validation.rs`<br>`src/doh.ts` |

---

## 第一章：RFC 8484 (DoH) 与 HTTP 语义/缓存合规（RFC 9110 / 9111 / 2308）

### 1.1 HTTP 方法矩阵（`GET`、`HEAD`、`POST`、`OPTIONS`）与 Base64url 规范性

依据 **RFC 8484 §4.1**、**RFC 9110 §9.3** 与 **Fetch CORS 协议**，DoH 端点必须同时满足原生系统解析器（Chromium、Apple Network.framework、Android Private DNS / Cronet）与浏览器端 Web Fetch 客户端的传输契约：

1. **`GET`（RFC 8484 §4.1, §4.1.1, §6）**：
   - 线格式查询通过唯一查询参数 `?dns=<base64url>` 承载。
   - **RFC 8484 §6 / RFC 4648 §5 严格无填充编码**：必须使用 URL-safe 字母表（`A-Za-z0-9-_`），**严禁携带 `=` 填充符**（RFC 8484 §4.1.1 & §6），且必须拒绝 `len % 4 == 1` 或末尾残余非零比特（Non-canonical trailing bits）的畸形输入。SuperDoH 在 `packages/dns/rust/src/wire_ops.rs`（`decode_base64url`）中基于 `base64::engine::general_purpose::URL_SAFE_NO_PAD` 强制执行规范性校验。
2. **`HEAD`（RFC 9110 §9.3.2）**：
   - RFC 9110 §9.3.2 规定 `HEAD` 的响应头集合必须与相同 URI 的 `GET` 请求一致，仅省略响应消息体（Empty Body）。支持 `HEAD` 使 HTTP 缓存代理与连通性探针能够安全验证 `Content-Type`、`Cache-Control` 与 `Content-Length`。
   - SuperDoH 对 `HEAD` 复用与 `GET` 完全一致的参数校验、DNS 解析与响应头构造流水线，并在最终序列化阶段返回空 Body（`null`）及与 `GET` 等长的元数据头。
3. **`POST`（RFC 8484 §4.1, §4.1.1）**：
   - 请求头 `Content-Type` 媒体类型部分（忽略分号参数并按大小写不敏感匹配，遵循 **RFC 9110 §8.3.1**）必须精确为 `application/dns-message`；消息体为原始 DNS 二进制线格式报文，且 URL 不得混杂额外查询参数。
4. **`OPTIONS` 与 CORS 预检（RFC 9110 §9.3.7）**：
   - 浏览器脚本在发起带 `Content-Type: application/dns-message` 的跨域 `POST` 请求前，会先发送 `OPTIONS` 预检请求。
   - SuperDoH 对 DoH 路由上的 `OPTIONS` 直接返回 `204 No Content`，携带：
     - `Allow: GET, HEAD, POST, OPTIONS`
     - `Access-Control-Allow-Origin: *`
     - `Access-Control-Allow-Methods: GET, HEAD, POST, OPTIONS`
     - `Access-Control-Allow-Headers: Content-Type, Accept`
     - `Access-Control-Max-Age: 86400`
   - 同时在所有正常/错误 DoH 响应上附带 `Access-Control-Allow-Origin: *`（及 `Access-Control-Expose-Headers`），消除浏览器侧跨域拦截。

### 1.2 HTTP 状态码精确映射规范

依据 **RFC 8484 §4.1.1、§4.2.1** 与 **RFC 9110 §15.5**，HTTP 状态码严格限定用于表达 **HTTP 传输与封装层** 的成败：

| HTTP 状态码 | 权威规范依据 | 触发条件（HTTP 封装/协商层） | 附加响应头要求 |
| :--- | :--- | :--- | :--- |
| **`200 OK`** | RFC 8484 §4.2.1<br>RFC 9110 §15.3.1 | 任何完成了合法 DoH 交互并产出 DNS 响应报文的请求——**无论 DNS RCODE 为 `NOERROR (0)`、`FORMERR (1)`、`SERVFAIL (2)`、`NXDOMAIN (3)`、`NOTIMP (4)`、`REFUSED (5)` 还是 `BADVERS (16)`** | `Content-Type`、`Cache-Control`、`Vary: Accept` |
| **`400 Bad Request`** | RFC 8484 §4.2.1<br>RFC 9110 §15.5.1 | 缺失/未知/重复查询参数、`?dns=` 与 `?name=` 混用、非法/带 `=`/非规范 Base64url、报文不足 12 字节 DNS Header、或将 `QR=1` 响应包当作查询提交 | `Cache-Control: private, no-store` |
| **`405 Method Not Allowed`** | RFC 9110 §15.5.6 | 方法不属于 `GET`/`HEAD`/`POST`/`OPTIONS`（或对纯 `dns-json` 查询使用 `POST`） | **必须携带** `Allow: GET, HEAD, POST, OPTIONS`（JSON 路径为 `GET, HEAD, OPTIONS`） |
| **`406 Not Acceptable`** | RFC 8484 §4.1<br>RFC 9110 §12.5.1, §15.5.7 | 客户端 `Accept` 头显式排除了所有可协商的输出媒体类型（如 `q=0` 或仅接受无关 MIME） | `Cache-Control: private, no-store` |
| **`413 Content Too Large`** | RFC 8484 §4.2.1<br>RFC 9110 §15.5.14 | `POST` 请求 `Content-Length` 或流式读取的字节数超过允许的 DNS 报文大小上限 | 流式提前取消 Body 读取（`cancelReader`） |
| **`414 URI Too Long`** | RFC 8484 §4.2.1<br>RFC 9110 §15.5.15 | `GET`/`HEAD` 请求查询串长度或 `?dns=` Base64url 编码长度超出上限 | `Cache-Control: private, no-store` |
| **`415 Unsupported Media Type`** | RFC 8484 §4.1.1<br>RFC 9110 §15.5.16 | `POST` 请求缺失 `Content-Type` 或媒体类型不是 `application/dns-message` | `Cache-Control: private, no-store` |

### 1.3 为什么 DNS 级错误必须返回 HTTP `200 OK`（Chromium `DnsHTTPAttempt` 健康度机制）

> [!IMPORTANT]
> **RFC 8484 §4.2.1 原文铁律**：
> *"A successful HTTP response with a 2xx status code (§6.3 of [RFC7231]) is used for any valid DNS response, regardless of the DNS response code. For example, a successful 2xx HTTP status code is used even with a DNS message whose DNS response code indicates failure, such as SERVFAIL or NXDOMAIN."*

在工程实践中，把 DNS 协议级拒绝/格式错误误映射为 HTTP `400` 或 `502`/`504`，会直接击穿 **Chromium 安全 DNS（Secure DNS）服务器健康度状态机**：

1. **Chromium 源码判定逻辑（`net/dns/dns_http_attempt.cc` 与 `net/dns/resolve_context.cc`）**：
   - 在 `DnsHTTPAttempt::OnResponseCompleted` 中，Chromium 首先检查 HTTP 响应状态码与 `Content-Type`。**凡是 `http_response_code != 200`**（包括 `400`、`500`、`502`、`504`），均不会进入 DNS 报文解析，而是直接被判定为 DoH 传输层故障（`ERR_DNS_MALFORMED_RESPONSE` / 连接级失败），并调用 `ResolveContext::RecordServerFailure` 累加该 DoH 端点的连续失败计数。
   - 一旦某 DoH 服务器因个别异常查询（例如客户端发出 `OPCODE != 0`、非 `IN` 类查询、`EDNS VERSION = 1` 探测、或单个被墙/死掉的权威域触发上游超时）返回非 `200` 状态码达到回退阈值，Chromium 会将该 DoH 服务器标记为**全局不健康（Unhealthy）**：在“自动模式（Automatic）”下整机静默降级回明文 UDP 53 DNS（导致隐私与防污染彻底失效）；在“严格加密模式（Secure）”下阻断后续所有正常域名的解析！
2. **SuperDoH 的协议分层处置规则**：
   - 只要 HTTP 传输封装合法且报文具备可识别的 12 字节查询头（`QR == 0`），以下所有 **DNS 协议语义层异常** 一律构造合法 DNS 响应报文并以 **HTTP `200 OK`** 返回：
     - **`BADVERS`（扩展 `RCODE = 16`，Header `RCODE = 0` + `OPT EXTENDED-RCODE = 1`, `OPT VERSION = 0`）**：客户端 `OPT` 版本 `> 0`（**RFC 6891 §6.1.3**）。
     - **`NOTIMP`（`RCODE = 4`）**：`OPCODE != 0`（非标准 `QUERY`，**RFC 1035 §4.1.1**）。
     - **`REFUSED`（`RCODE = 5`）**：不支持的查询类（如 `QCLASS != IN (1)` 且非 `ANY (255)` 策略拒绝，**RFC 1035 §4.1.1**）。
     - **`FORMERR`（`RCODE = 1`）**：具备合法 12 字节查询头，但 `QDCOUNT != 1`、存在非空 Answer/Authority、包含多个 `OPT` 记录、`OPT` Owner 非根 `.`、EDNS 选项 TLV 畸形或报文尾部存在多余残余字节（**RFC 1035 §4.1.1 & RFC 6891 §6.1.1**）。
     - **`SERVFAIL`（`RCODE = 2`）**：全部上游超时、不可达或结果被防污染策略拦截（附可选 **RFC 8914** EDE 诊断码）。
   - Chromium 收到 `200 OK` + 上述 DNS 报文后，调用 `ResolveContext::RecordServerStats` 记录**服务器传输健康（Healthy）**，仅将该笔单次 DNS 事务标记为对应 RCODE，保护全局 DoH 通道零抖动。

### 1.4 RFC 8484 §5.1 HTTP 缓存交互与负缓存 TTL 计算（RFC 2308 §5 / RFC 9111 §5.2.2）

**RFC 8484 §5.1** 要求 DoH 服务器显式输出 HTTP 缓存控制头，使 HTTP 缓存生存期严格受控于 DNS 记录自身的 TTL 上界：

1. **正响应 TTL 提取（RFC 8484 §5.1）**：
   - 当 `RCODE == 0`（`NOERROR`）且 Answer 区非空时，扫描 Answer 区全部资源记录，取最小 `TTL` 作为 `minTtl`：
     $$\text{minTtl} = \min_{rr \in \text{Answer}} \text{rr.ttl}$$
   - **严禁混入 `OPT`（`TYPE = 41`）伪记录**：`OPT` 位于 Additional 区，其 32-bit `TTL` 字段实际编码的是 `EXTENDED-RCODE (8b) | VERSION (8b) | DO (1b) | Z (15b)`（**RFC 6891 §6.1.3**），一旦开启 `DO = 1`（`0x00008000 = 32768`）并将其误当作普通 RR TTL，将严重污染缓存计算。
2. **负响应（`NXDOMAIN` / `NODATA`）TTL 提取（RFC 2308 §3 & §5）**：
   - 当响应为 `NXDOMAIN`（`RCODE == 3`）或 `NODATA`（`RCODE == 0` 且 `ANCOUNT == 0`）时，依据 **RFC 8484 §5.1** 引用的 **RFC 2308 §5**，扫描 Authority 区中的 `SOA`（`TYPE = 6`）记录，取 `SOA` 记录头部的 `TTL` 与 `SOA` RDATA 末尾 32-bit 无符号整数 `MINIMUM` 字段的较小值：
     $$\text{minTtl} = \min(\text{SOA.ttl},\; \text{SOA.minimum})$$
3. **为什么必须使用 `private` 而非 `public`（RFC 9111 §5.2.2.7）**：
   - SuperDoH 会根据客户端连接 IP（`CF-Connecting-IP`）派生 ECS 子网，并根据客户端所在国家/地区（`request.cf.country`）激活区域化 `ServiceProfile`（如静态 IP 替换、`blockIpv6`、ECH 注入）。
   - 根据 **RFC 9111 §5.2.2.7**，个性化或含子网作用域的响应**不得**存入多租户共享代理缓存（Shared Cache），否则会造成跨地区/跨运营商污染；声明 `Cache-Control: private, max-age=<minTtl>`（配合 `Vary: Accept`）既禁止中间共享缓存串扰，又完全激活终端浏览器/OS 本地 DoH HTTP 缓存（**RFC 8484 §5.1**）。
4. **不可缓存条件一律降级为 `Cache-Control: private, no-store`（RFC 9111 §5.2.2.5 & RFC 8484 §5.1）**：
   - 存在截断标志 `TC == 1`；
   - 非正/负缓存 RCODE（即 `RCODE != 0 && RCODE != 3`，包括 `FORMERR`、`SERVFAIL`、`NOTIMP`、`REFUSED`、`BADVERS`）；
   - Answer 区无记录且 Authority 区无 `SOA` 记录；
   - 计算所得 `minTtl == 0`（瞬态零 TTL 记录严禁落盘缓存）。

---

## 第二章：EDNS(0) Padding 与抗流量指纹侧信道（RFC 7830 / RFC 8467）

TLS 1.3 虽然加密了 HTTP/2 与 HTTP/3 的应用层字节，但**无法隐藏 TLS 记录帧的长度与响应到达耗时**。攻击者仅凭加密包大小分布与毫秒级响应时延即可对访问域名建立高精度指纹分类器。SuperDoH 遵循 **RFC 7830** 与 **RFC 8467** 在 DNS 线格式层与 HTTP 头部层实施双重抗侧信道保护。

### 2.1 入站宽容度：接受任意字节值的 `PADDING` 选项（RFC 7830 §3.1）

> [!CAUTION]
> **常见实现反模式**：强制要求客户端发来的 EDNS `PADDING`（`OptionCode = 12`）字节必须全为 `0x00`，否则报 `FORMERR` 或 `400`。这直接违反了 **RFC 7830 §3.1** 的 `MUST` 级互操作要求！

**RFC 7830 §3.1（Option Format）** 明确规定：
- 发送端生成填充时**应当（`SHOULD`）**将 `PADDING` 字节置为 `0x00`；但在存在加密前压缩顾虑等场景下，客户端**可以（`MAY`）**填入任意随机非零字节；
- **接收端必须（`MUST`）接受任意字节值的 `PADDING` 选项**：*"PADDING octets of any value MUST be accepted in the messages received."*
- **SuperDoH 实现**：在 `packages/dns/rust/src/edns.rs` 中，`decode_padding` 仅校验选项长度在 `u16` 合法界内且无越界残余，**接受任意字节值输入**；而在 `encode_padding` 生成出站填充时严格写出全 `0x00` 字节切片，完美契合“严进宽出（Postel's Law / RFC 7830 §3.1）”。

### 2.2 出站块长填充策略：`468` 字节对齐与边界约束（RFC 8467 §4.1 / RFC 7830 §4 / RFC 6891 §6.1.1）

当向客户端返回 `application/dns-message` 二进制响应时，SuperDoH 严格执行以下三条正交边界铁律：

1. **无 `OPT` 请求绝不注入 `OPT`（RFC 6891 §6.1.1）**：
   - **RFC 6891 §6.1.1** 规定，若客户端原始查询未携带 `OPT` 伪记录，服务器在正常响应中**严禁（`MUST NOT`）**擅自附加 `OPT` 记录（唯一例外是因请求自身携带高版本 `OPT` 触发的 `BADVERS`）。因此对非 EDNS 客户端，绝不通过注入 `OPT` 来做线格式填充，而是交由 2.3 节的 HTTP `X-Padding` 头完成对齐。
2. **推荐块长策略：`468` 字节整数倍（RFC 8467 §4.1）**：
   - **RFC 8467 §4.1（Block-Length Padding）** 规定客户端查询推荐对齐至 `128` 字节倍数，而服务器响应**应当（`SHOULD`）对齐至 `468` 字节的整数倍**（`3 × 468 = 1404` 字节恰好安全落入典型 IPv4/IPv6 MTU 窗口内，兼顾混淆熵与分片避免）。
   - 注意一个 `PADDING` TLV 自身占用 **4 字节头部**（2 字节 `OPTION-CODE = 12` + 2 字节 `OPTION-LENGTH`）。设剥离旧 `PADDING` 后但已含 `OPT` 记录头的响应基础长度为 $L_{\text{base}}$：
     - 若 $L_{\text{base}} \bmod 468 == 0$，无需追加 `PADDING` TLV（或视策略保持精确块边界）；
     - 若余数 $r = L_{\text{base}} \bmod 468 \neq 0$，所需总补充字节数 $\Delta = (468 - r)$：当 $\Delta \ge 4$ 时，写入 `OPTION-LENGTH` 为 $\Delta - 4$ 的 `PADDING` 选项，使最终线格式长度精确满足 $(L_{\text{base}} + 4 + (\Delta - 4)) \bmod 468 == 0$；当 $1 \le \Delta < 4$（不足以放下 4 字节 TLV 头）时，跨入下一块 $\Delta' = \Delta + 468$，写入长度为 $\Delta' - 4$ 的填充字节。
3. **请求方 UDP Payload Size 硬上界（RFC 7830 §4 & RFC 6891 §6.2.3）**：
   - **RFC 7830 §4（Usage Considerations）** 强制规定：填充后的 DNS 报文总长度**绝不得（`MUST NOT`）**超过客户端查询 `OPT` 记录 `CLASS` 字段声明的 Requestor's UDP Payload Size（按 **RFC 6891 §6.2.3** 下限钳制为 $\max(\text{client\_udp\_size},\, 512)$，硬上限 `65535`）：
     $$L_{\text{padded}} \le \min\bigl(65535,\; \max(\text{client\_opt.udp\_payload\_size},\; 512)\bigr)$$
   - 若补齐到下一个 `468` 倍数会突破该上限，则最多填充至该上限所能容纳的最大剩余字节（若连 4 字节 TLV 头都放不下则不追加 `PADDING`），绝不因填充人为制造 `TC=1` 截断或越界包。

### 2.3 HTTP `X-Padding` 块对齐与移除 `X-Upstream-Time` 计时预言机

1. **HTTP `X-Padding` 头（覆盖非 EDNS 线格式与 `application/dns-json`）**：
   - 对于未携带 `OPT` 的传统线格式查询以及所有 `application/dns-json` 响应，DNS 载荷本身不包含 EDNS(0) `PADDING` 选项。
   - SuperDoH 在 HTTP 响应生成层（`src/doh.ts` / `packages/dns/src/doh.ts`）计算响应载荷字节长度并对 `468` 取模，输出由 ASCII 安全填充字符组成的 `X-Padding` HTTP 响应头，将传输层加密帧负载统一补齐至 `468` 字节块边界（与 Cloudflare 1.1.1.1 及 Google Public DNS 的 JSON 抗侧信道实践一致）。
2. **彻底移除 `X-Upstream-Time` 计时预言机（Timing-Oracle Elimination）**：
   - 在代理架构中暴露 `X-Upstream-Time` 会造成两类严重隐私与策略泄露：
     - **规则集探测（Rule-Set Fingerprinting）**：本地静态 IP 替换（`cf-remap`、`meta`）、`blockIpv6` 快速合成、Canary 域名与内存探针缓存命中均无实时上游耗时，攻击者只需比对响应头是否存在 `X-Upstream-Time` 即可 100% 枚举 Worker 内置的域名分流表；
     - **上游路径指纹（Upstream Path Fingerprinting）**：`X-Upstream-Time` 剥离了客户端到边缘节点的 RTT 噪声，直接暴露边缘机房到 `google` vs `opendns` 或 `foreignOnly` 路径的精确毫秒差。
   - 因此 SuperDoH 严禁在生产 HTTP 响应头中输出 `X-Upstream-Time` 或任何内部路由诊断标头。

---

## 第三章：EDNS(0) 状态机、ECS 隐私边界、逐跳选项剥离与 DNSSEC `DO` 位

### 3.1 `OPT` 伪记录结构校验：`BADVERS (16)` 与 `FORMERR (1)`（RFC 6891）

依据 **RFC 6891 §6.1.1** 与 **§6.1.3**，SuperDoH 在解析客户端查询时严格区分结构性畸形与版本不兼容：

1. **多 `OPT` 或非法位置 $\to$ `FORMERR`（`RCODE = 1`，RFC 6891 §6.1.1）**：
   - 一条 DNS 报文最多只能包含 **0 或 1 条** `OPT`（`TYPE = 41`）记录，且必须位于 **Additional 区**，其 Owner Name 必须为根域名 `.`（单字节 `0x00`）。
   - 若查询在 Answer/Authority 区出现 `OPT`、Additional 区出现 `>= 2` 条 `OPT`、`OPT` Owner 非根 `.`、或 `OPT` RDATA 内任一 `(OPTION-CODE, OPTION-LENGTH)` 切片越界，必须返回 HTTP `200 OK` 封装的 **`FORMERR`（`RCODE = 1`）**。
2. **高版本 EDNS 查询 $\to$ `BADVERS`（扩展 `RCODE = 16`，RFC 6891 §6.1.3）**：
   - `OPT` 记录 32-bit `TTL` 字段第 `16..23` 位为 `VERSION`（`((ttl >> 16) & 0xFF)`）。
   - 当客户端请求 `VERSION > 0` 时，服务器**必须（`MUST`）**返回扩展错误码 **`BADVERS`（12-bit `RCODE = 16`）**：即 DNS 主头部低 4 位 `RCODE = 0`，并在响应 Additional 区附带一条 **`VERSION = 0`**、`EXTENDED-RCODE = 1`（`ttl = 0x0100_0000`）的 `OPT` 记录，通告本服务器支持的最高 EDNS 版本为 `0`（注意规避 `domain = 0.13.1` 上游 `OptRcode::checked_from_int` 位掩码反转缺陷，直接按位构造或调用 `OptRcode::masked_from_int(16)`）。

### 3.2 EDNS Client Subnet (ECS) 隐私保护与双向净化（RFC 7871）

ECS（`OptionCode = 8`，**RFC 7871**）直接涉及用户地理位置与家庭/企业子网拓扑披露，SuperDoH 在 `wire_ops.rs`、`edns.rs` 与 `profile.ts` 中实施全链路四重守卫：

1. **尊重显式隐私退出 `0.0.0.0/0` 与 `::/0`（RFC 7871 §7.1.2 & §7.5）**：
   - 根据 **RFC 7871 §7.1.2（Stub Resolvers）**，注重隐私的客户端会在查询中显式附带 `SOURCE PREFIX-LENGTH = 0`（即 `0.0.0.0/0` 或 `::/0`，地址字节长度为 0）以禁止上游递归解析器泄露任何客户端 IP 前缀。
   - 根据 **RFC 7871 §7.5（Transitivity）**，中间转发/递归解析器**必须尊重该选择**：当检测到客户端自带 `source_prefix == 0` 的 ECS 选项时，SuperDoH **严禁**使用 `CF-Connecting-IP` 覆盖它，并将请求合并键标记为无子网（`noecs`）。
2. **钳制过宽的客户端前缀（RFC 7871 §11.1 & §6）**：
   - 根据 **RFC 7871 §11.1（Privacy Considerations）**，向外部上游转发超过 `/24`（IPv4）或 `/56`（IPv6）的细粒度前缀会造成终端个体追踪。
   - 若客户端查询自带 `source_prefix > 0` 的 ECS 选项，SuperDoH 将其 `SOURCE PREFIX-LENGTH` 钳制至配置上限：
     $$P_{\text{v4}}' = \min(P_{\text{client}},\, 24), \qquad P_{\text{v6}}' = \min(P_{\text{client}},\, 56)$$
     同时严格按照 **RFC 7871 §6** 将超出 $P'$ 比特位之后的所有尾部主机比特清零并截断多余字节（且若客户端 ECS 地址本身属于私有/保留地址空间如 RFC 1918 / Loopback / Link-Local / ULA，则直接剥离不予外发）。
3. **拒绝非零查询 `SCOPE PREFIX-LENGTH`（RFC 7871 §6 & §7.1.2）**：
   - **RFC 7871 §7.1.2** 规定查询报文中的 `SCOPE PREFIX-LENGTH` **必须（`MUST`）置为 `0`**（`SCOPE` 仅在服务器响应中用于指示缓存覆盖范围）。客户端查询若携带 `scope_prefix != 0`，或 `ADDRESS` 尾部未掩码位含非零脏比特（§6），均按畸形 ECS 拒绝（返回 `FORMERR`）。
4. **剥离未请求的上游回显 `ECS`（RFC 7871 §7.2.2）**：
   - 当客户端原始查询**未携带** `ECS` 选项，而 SuperDoH 为了获得就近 CDN 调度自行根据 `CF-Connecting-IP` 向上游注入了 `/24` 或 `/56` `ECS` 时，支持 ECS 的上游（如 `dns.google`）会在响应 `OPT` 中回显该 `ECS` 选项。
   - **RFC 7871 §7.2.2（Intermediate Nameservers）** 明确规定：若下游客户端的原始查询不包含 `ECS` 选项，中间解析器在向下游转发响应时**严禁（`MUST NOT`）**包含 `ECS` 选项！SuperDoH 在响应收尾阶段严格跟踪 `clientSentEcs`：凡 `clientSentEcs == false`，一律从出站响应 `OPT`（及 `dns-json`）中彻底剥离上游回显的 `ECS`，既满足 §7.2.2，又防止在响应包中回传客户端自身的公网子网信息。

### 3.3 双向逐跳（Hop-by-Hop）EDNS 选项剥离与 EDE（RFC 7873 / 7828 / 7830 / 7901 / 8914）

EDNS 选项并非全部具有端到端传递性。作为无状态边缘 DoH 代理，转发逐跳传输/会话层选项会导致协议故障或跨跳隐私追踪。SuperDoH 在 **入站（Client $\to$ Upstream）** 与 **出站（Upstream $\to$ Client）** 两个方向同时剥离以下四类逐跳选项：

| EDNS 选项码 | 选项名称与权威规范 | 为什么必须双向剥离（Protocol & Privacy Rationale） |
| :--- | :--- | :--- |
| **`10`** | `COOKIE`<br>RFC 7873 §5, §5.2.3, §5.4 | DNS Cookie 绑定于单跳 `(Client IP, Server IP)` 对。将客户端 Cookie 透传给多路径上游（`google`/`opendns`）不仅会在客户端切换网络时充当跨 IP 追踪指纹，更会因 Server Cookie 密钥与源 IP 不匹配直接触发上游返回 **`BADCOOKIE`（扩展 `RCODE = 23`）**！同理，上游针对 Worker 边缘 IP 签发的 Server Cookie 对终端客户端毫无意义且会破坏客户端 Cookie 缓存。 |
| **`11`** | `TCP-KEEPALIVE`<br>RFC 7828 §3.1, §3.2.1, §3.3.1 | 仅用于协商单条 TCP/DoT 套接字空闲保活时长（以 100ms 为单位）。**RFC 7828 §3.1** 禁止在非 TCP 关联外跨跳转发；DoH 连接生命周期完全由 HTTP/2 `PING`/`GOAWAY` 或 HTTP/3 QUIC Idle Timeout 管辖。 |
| **`12`** | `PADDING`<br>RFC 7830 §3–§4 · RFC 8467 §4.1 | 纯逐跳流量分析防护载荷。入站剥离客户端原始填充以避免向上游透传无谓长度特征；出站在所有记录改写（ECH 注入、`RRSIG` 清理、`ECS` 剥离）尘埃落定后，于边缘统一重新计算并填充至精确的 `468` 字节整数倍。 |
| **`13`** | `CHAIN`<br>RFC 7901 §3, §5 | 逐跳请求递归解析器拼装完整 DNSSEC 验证链。在双路径竞速与合成改写代理场景下跨跳透传会引发超大响应放大或验证链断裂。 |

与此同时，对于 **RFC 8914（Extended DNS Errors，`OptionCode = 15`）**：
- 当客户端携带了 `OPT`（`clientHadOpt == true`）时，SuperDoH 保留上游合法的 `EDE` 诊断信息，并在本地拦截污染 IP（写入 `INFO-CODE = 17 Filtered`，§4.18）或全路径不可达（写入 `INFO-CODE = 22 No Reachable Authority`，§4.23）构造 `SERVFAIL` 时精准附加 `EDE` 选项；若 `clientHadOpt == false`，则绝不附加 `OPT`/`EDE`（遵守 **RFC 6891 §6.1.1**）。

### 3.4 DNSSEC `DO` 位语义与剥离未请求的签名记录（RFC 4035 §3.2.1 / RFC 5155 §7.2）

1. **向上游查询统一置 `DO = 1`（RFC 4035 §3.2.1）**：
   - **RFC 4035 §3.2.1（The DO Bit）** 规定，安全感知解析器的上游查询侧应当在 `OPT` 记录中设置 `DO = 1`（`0x8000`），以便上游执行 DNSSEC 校验并在验证通过时返回 `AD = 1`（若客户端请求携带 `CD = 1` 则原样透传 `CD` 标志）。
2. **当客户端 `DO = 0` 时强制剥离未请求的 DNSSEC 记录（RFC 4035 §3.2.1 & RFC 5155 §7.2）**：
   - **RFC 4035 §3.2.1** 强制规定：若发起方客户端查询**未设置 `DO` 位**（即未携带 `OPT` 记录，或携带了 `OPT` 但 `DO == 0`），服务器在向客户端返回响应前**必须剥离（`MUST strip`）** Answer、Authority 与 Additional 区中所有非显式请求的验证用 DNSSEC 资源记录——包括 **`RRSIG`（`TYPE = 46`）**、**`NSEC`（`TYPE = 47`）** 以及 **RFC 5155 §7.2 / §9.1** 扩展定义的 **`NSEC3`（`TYPE = 50`）**！
   - **显式 QTYPE 例外（RFC 4035 §3.2.1）**：若客户端在 Question 区显式查询的 `QTYPE` 本身就是 `RRSIG (46)`、`NSEC (47)` 或 `NSEC3 (50)`（或 `ANY (255)`），则在 Answer 区保留与该 `QTYPE` 直接匹配的记录。
3. **改写后签名一致性保护**：
   - 即便客户端设置了 `DO = 1`，只要 SuperDoH 修改了响应中的任一 RRset（例如向 `HTTPS` 记录注入 `ech`、静态替换 `A`/`AAAA` 记录或改写了查询名），覆盖被修改 `(Owner, Class, Rtype)` 的原 `RRSIG` 已在密码学上失效，SuperDoH 会同步剔除对应失效 `RRSIG` 并将 Header 的 **`AD`（Authenticated Data，`0x0020`）清零**，杜绝下游验证器报 `DNSSEC_BOGUS`。

---

## 第四章：`SVCB` / `HTTPS` 记录、`ECH` 与 Chromium `DnsTaskResultsManager` 同步

### 4.1 AliasMode（`priority == 0`）保护与目标作用域 ServiceMode 改写（RFC 9460 / 9461）

依据 **RFC 9460 §2.2、§2.4.2、§2.4.3**，`SVCB`（`TYPE = 64`）与 `HTTPS`（`TYPE = 65`）严格划分为两种互斥工作模式：

1. **AliasMode（`SvcPriority == 0`，RFC 9460 §2.4.2）**：
   - 作用等同于可在区域顶点（Zone Apex）合法部署的重定向别名，指引客户端转向 `TargetName` 继续解析。
   - **RFC 9460 §2.4.2 强制规范**：客户端在 AliasMode 下**必须忽略（`MUST ignore`）**任何 `SvcParams`。因此：
     - SuperDoH 在 `packages/dns/rust/src/svcb.rs` 线格式校验中，仅对 `priority != 0` 执行 ServiceMode 参数间耦合校验，容忍上游可能附带非标准参数的合法 AliasMode 记录；
     - 在非扁平化 ECH 改写（`packages/dns/rust/src/ech.rs` `rewrite_https_ech_wire`）中，**原样无损保留所有 `priority == 0` 的 AliasMode 记录**，绝不向 AliasMode 记录错误注入 `alpn` 或 `ech` 参数。
2. **目标作用域 ServiceMode 改写（`SvcPriority > 0`，RFC 9460 §2.4.3 & §2.2）**：
   - 仅针对 Answer 区中 `priority > 0` 的 ServiceMode `HTTPS` 记录执行策略改写（注入/更新 `key5 = ech`、按策略补齐或覆盖 `key1 = alpn`、按需剥离 `key4 = ipv4hint` 与 `key6 = ipv6hint`）。
   - 所有改写后的 `SvcParams` 经由 `domain::rdata::svcb::SvcParamsBuilder` 冻结序列化，保证输出线格式 **100% 满足 RFC 9460 §2.2 键号严格升序（Strictly Increasing Order）、无重复键且禁止保留键 `key65535`**。

### 4.2 `mandatory (0)` 与 `no-default-alpn (2)` 结构不变量（RFC 9460 §7–§8）

在解析校验（`svcb::validate_wire`）与动态改写（`ech::rewrite_https_ech_wire`）全过程中，SuperDoH 强制维护 **RFC 9460 §7 与 §8** 的交叉不变量：

1. **`mandatory`（`SvcParamKey = 0`，RFC 9460 §7 & §8）**：
   - 值长度必须非空且为 `2` 的正整数倍；内部列出的 16-bit 键号必须**严格升序且唯一**，且**严禁包含 `0`（`mandatory` 自身）或 `65535`**；
   - 在 ServiceMode（`priority > 0`）下，`mandatory` 列出的**每一个键号都必须真实存在于同一条记录的 `SvcParams` 中**（§8）。
   - **联动修剪关键细节**：当启用 `stripHints` 剥离 `ipv4hint (4)` 与 `ipv6hint (6)` 时，若原记录的 `mandatory` 列表恰好包含 `4` 或 `6`，直接删除 `ipv4hint`/`ipv6hint` 而不更新 `mandatory` 会制造出引用缺失键的非法 `HTTPS` 记录（导致客户端整条丢弃该记录）！因此 `ech.rs` 在剥离地址提示的同时，**同步从 `mandatory` 键列表中剔除 `4` 与 `6`**，且若剔除后 `mandatory` 为空列表则连同 `key0` 一并移除，严守 §8 非空与存在性契约。
2. **`no-default-alpn`（`SvcParamKey = 2`，RFC 9460 §7.1.2）**：
   - 参数值长度**必须为 `0`**（空值标志）；
   - 在 ServiceMode（`priority > 0`）下，凡包含 `no-default-alpn (2)` 的记录，**必须同时包含 `alpn (1)` 参数**（否则客户端没有任何可用协议可协商，属协议级非法记录）。SuperDoH 在校验器中拒绝孤立的 `no-default-alpn`，且在 ECH 改写逻辑中只补齐/替换非空 `alpn` 而不破坏 `no-default-alpn` 的前置依赖。

### 4.3 RFC 9849 `ECHConfigList` 深度校验（`packages/dns/rust/src/ech.rs`）

针对 `SvcParamKey::ECH (5)` 承载的二进制 `ECHConfigList`（`opaque ECHConfigList<1..2^16-1>`），SuperDoH 不依赖 `domain` 库仅检查长度的浅层封装，而是实现了完整的 **RFC 9849 §4** TLS 线格式解析器：
- 校验外层 `u16` 字节长度头与总切片长度严丝合缝（拒绝空列表或尾部夹带垃圾字节，总长上限 `65537` 字节）；
- 对未知 ECH 版本（`version != 0xfe0d`）按 `contents` 长度安全跳过并原样保留（**RFC 9849 §4 前向兼容要求**）；
- 对标准版本 **`0xfe0d`（RFC 9849 Draft-18 / Final）** 逐字段校验：`config_id`、HPKE `kem_id` 及公钥长度（对 `DHKEM(X25519, HKDF-SHA256) = 0x0020` 强制断言公钥精确为 `32` 字节）、非空且 4 字节对齐的对称套件列表 `(kdf_id, aead_id)`、`maximum_name_length`、符合 LDH 域名规则且末级标签非纯数字/十六进制字面量的 ASCII `public_name`（拒绝 IP 字面量充当 SNI 外层公用名），以及无重复类型的 `ECHConfigExtension` 扩展列表。

### 4.4 Chromium `DnsTaskResultsManager` 跨查询 `canonical_name` 同步机制

> [!IMPORTANT]
> **为什么许多 DoH 优选/分流方案在 CNAME 子域名（如 `pbs.twimg.com`、`api.x.com`、`www.instagram.com`）上会出现“IP 优选生效了，但浏览器静默丢弃 ECH 退回明文 SNI”？**
> 根源在于 **Chromium `net/dns/dns_task_results_manager.cc` 的跨查询 `canonical_name` 一致性校验**！

#### 1. Chromium 内部端点拼装机制（`dns_task_results_manager.cc` & `dns_response_result_extractor.cc`）
当用户访问 `https://pbs.twimg.com`、`https://api.x.com` 或 `https://www.instagram.com` 时，Chromium 的 `HostResolverManager` 会并发发出三条独立的 DoH 查询：`A (1)`、`AAAA (28)` 与 `HTTPS (65)`：
- 每当一条查询返回，`DnsResponseResultExtractor` 会沿着该响应 Answer 区的 `CNAME` 链从 `QNAME` 追踪至最终目标所有者域名（`canonical_name`），提取地址列表或 `ConnectionEndpointMetadata`（内含 `supported_protocol_alpns` 与 **`ech_config_list`**）。
- 随后 `DnsTaskResultsManager` 将 `A`/`AAAA` 产出的 IP 地址端点与 `HTTPS` 产出的元数据按规范域名（`canonical_names_` / `target_name`）配对组装为供 Happy Eyeballs v3 调度的 `ServiceEndpoint`。**一旦 `HTTPS` 记录所锚定的规范名/目标名与 `A`/`AAAA` 地址记录的规范名失配（Mismatch），`DnsTaskResultsManager` 会判定该 `HTTPS` 元数据属于未对齐的异构别名目标而将其丢弃，最终回退为无 ECH 的普通 TLS 握手！**

#### 2. 失配故障复现链路与 SuperDoH 的同步扁平化修复
考虑真实线上带 CNAME 的子域名（例如 `www.instagram.com CNAME geo-p42.instagram.com.`，或 `pbs.twimg.com` / `api.x.com` 指向多级 CDN 别名）：

```mermaid
flowchart TD
    Q["Chromium 并发查询 QNAME = pbs.twimg.com / www.instagram.com"] --> QA["A / AAAA 查询"]
    Q --> QH["HTTPS (TYPE=65) 查询"]
    QA -->|"ServiceProfile 地址替换 (buildIpResponseWire)"| FlatA["合成直连响应：pbs.twimg.com IN A <优选IP><br/>(无 CNAME，Chromium A canonical_name = pbs.twimg.com)"]
    QH -->|"若保留上游 CNAME 链"| MisH["pbs.twimg.com CNAME cdn-alias...<br/>cdn-alias IN HTTPS 1 . ech=...<br/>(HTTPS canonical_name = cdn-alias != pbs.twimg.com)"]
    QH -->|"SuperDoH 同步扁平化 (stripCname = true)"| SyncH["合成直连响应：pbs.twimg.com IN HTTPS 1 . alpn=... ech=...<br/>(HTTPS canonical_name = pbs.twimg.com, TargetName = .)"]
    FlatA & MisH --> Drop["DnsTaskResultsManager: canonical_name 失配 -> 丢弃 ECH -> 明文 SNI!"]
    FlatA & SyncH --> Ok["DnsTaskResultsManager: canonical_name 精确对齐 -> 启用优选 IP + ECH!"]
```

- **SuperDoH 的跨查询同步不变量**：
  凡是命中的 `ServiceProfile` 配置了 **`address` 地址替换策略**（导致 `A`/`AAAA` 响应由 `buildIpResponseWire` 直接以 `QNAME` 为 Owner 合成、原本的上游 CNAME 链被扁平化抹平）或显式声明了 `ech.stripCname = true` 时，SuperDoH 在处理同域名的 `HTTPS (65)` 查询时**强制同步启用 CNAME 扁平化（`stripCname = true`）与地址提示剥离（`stripHints = true`）**，直接在 `QNAME` 顶点合成单条 `TargetName = "."`、`SvcPriority = 1` 的 ServiceMode `HTTPS` 记录（剔除所有中间 `CNAME` 与 AliasMode `HTTPS 0` 记录）。
- 由此保证 Chromium 收到的 `A`/`AAAA` 与 `HTTPS` 两条并发响应具有 **100% 相同的 `canonical_name == QNAME` 且 `TargetName == "."`**，使 `pbs.twimg.com`、`api.x.com`、`www.instagram.com` 等所有 CNAME 子域名稳定握手 ECH。

---

## 第五章：Google / Cloudflare `application/dns-json` 事实标准规范

除 RFC 8484 定义的 `application/dns-message` 二进制线格式外，现代 Web 应用与诊断工具广泛依赖由 **Google Public DNS（`dns.google/resolve`）** 与 **Cloudflare 1.1.1.1** 共同确立的 `application/dns-json` 事实标准。SuperDoH 在同一 DoH 入口上通过内容协商与查询参数识别无缝兼容该规范。

### 5.1 请求查询参数完整契约（`GET` / `HEAD`）

当请求携带 JSON 查询参数（如 `?name=`）或 `GET`/`HEAD` 请求通过 `Accept: application/dns-json` 协商时，支持以下全部 7 个标准参数（重复同名参数或未知参数一律返回 `400 Bad Request`）：

| 参数名 | 是否必填 | 合法取值格式与默认值 | 协议映射与合规行为 |
| :--- | :--- | :--- | :--- |
| **`name`** | **必填** | `1..=253`（带尾点 `<=254`）ASCII/Punycode 域名（严禁空白与控制字符） | 归一化为小写域名并编码进 DNS Question `QNAME` |
| **`type`** | 可选 | 十进制整数 `1..=65535`、大小写不敏感标准助记符（`A`、`AAAA`、`HTTPS`、`SVCB` 等），或 **RFC 3597 §5 通用格式 `TYPE<N>`**（如 `TYPE65`、`TYPE65534`）；默认 `1` (`A`) | 经由 `Rtype::from_str` / 十进制校验映射为 16-bit `QTYPE`；非法类型名或越界数字返回 `400` |
| **`cd`** | 可选 | `'true'` \| `'false'` \| `'1'` \| `'0'`；默认 `false` | 控制 DNS Header 的 `CD`（Checking Disabled，`0x0010`）位 |
| **`do`** | 可选 | `'true'` \| `'false'` \| `'1'` \| `'0'`；默认 `false` | 控制客户端请求的 EDNS `OPT` `DO`（DNSSEC OK，`0x8000`）位语义：**仅当 `do=true`/`1` 时在 JSON 响应中保留未显式请求的 `RRSIG`/`NSEC`/`NSEC3` 记录**（**RFC 4035 §3.2.1**） |
| **`edns_client_subnet`** | 可选 | CIDR 字符串 `IPv4/prefix`、`IPv6/prefix`、纯 IP（默认 `/24` 或 `/56`），或隐私退出 `0.0.0.0/0` / `::/0` | 校验合法性后注入客户端查询 `OPT` 的 **RFC 7871** `CLIENT-SUBNET` 选项：尊重 `/0` 退出，并将过细前缀钳制至 `/24`（IPv4）/ `/56`（IPv6）且主机位清零 |
| **`ct`** | 可选 | `'application/dns-message'` \| `'application/dns-json'` \| `'application/x-javascript'` | 显式覆盖输出 `Content-Type`：传 `ct=application/dns-message` 时，对 `?name=` 查询直接返回二进制线格式响应！ |
| **`random_padding`** | 可选 | 任意由 URL 安全未保留字符（`[A-Za-z0-9._~-]`）组成的随机串 | 服务器校验字符集与总 URI 长度上限后**静默忽略其值**，供客户端掩盖 HTTPS `GET` 请求长度 |

### 5.2 响应 JSON Schema 与伪记录过滤规则

SuperDoH 通过 Rust WASM 单趟零中间树转换器（`packages/dns/rust/src/validation.rs` `dns_json`）将最终收尾后的 DNS 线格式报文序列化为标准 JSON 对象（响应头 `Content-Type: application/dns-json; charset=utf-8`，并附带与线格式一致的 `Cache-Control: private, max-age=<minTtl>` / `private, no-store` 及 `468B` 对齐的 `X-Padding` 头）：

```json
{
  "Status": 0,
  "TC": false,
  "RD": true,
  "RA": true,
  "AD": false,
  "CD": false,
  "Question": [
    { "name": "example.com.", "type": 65 }
  ],
  "Answer": [
    {
      "name": "example.com.",
      "type": 65,
      "TTL": 300,
      "data": "1 . alpn=\"h2,h3\" ech=\"AEX+DQBB...\""
    }
  ]
}
```

**关键序列化不变量**：
1. **`Status` 12-bit 扩展状态码拼合**：`Status = (header.flags & 0x000F) | (opt.ext_rcode << 4)`，确保 `BADVERS (16)` 等扩展 RCODE 在 JSON 中无损呈现，而非被截断为 `0`。
2. **伪记录 `OPT (41)` 严格剔除**：Additional 区中的 `OPT` 伪记录绝不进入 JSON `Additional` 数组（其 `ext_rcode` 已合入 `Status`）。
3. **RDATA 标准文本展示格式（Presentation Format）**：标准记录按 RFC 1035 / RFC 9460 主文件格式输出（域名统一保留规范或展示形式，SVCB/HTTPS 输出 `priority target key=value`），未知记录类型自动回退为 **RFC 3597 §5** `\# <length> <hex>` 标准表示。

---

## 附录：核心规范条款与 SuperDoH 实现模块速查索引

| 协议主题 | 权威规范章节 | SuperDoH 源码模块定位 |
| :--- | :--- | :--- |
| DoH 方法路由、CORS 预检、HTTP 状态码映射 | RFC 8484 §4.1–§4.2 · RFC 9110 §9.3, §15.5 | `packages/dns/src/doh.ts` · `src/{index,doh}.ts` |
| DNS 错误使用 HTTP `200 OK` 保护服务器健康度 | RFC 8484 §4.2.1 · Chromium `net/dns/dns_http_attempt.cc` | `src/{index,doh,edns}.ts` · `packages/dns/rust/src/wire_ops.rs` |
| Base64url 无填充严格编解码 | RFC 8484 §6 · RFC 4648 §5 | `packages/dns/rust/src/wire_ops.rs` (`encode_base64url` / `decode_base64url`) |
| `Cache-Control: private, max-age=<minTtl>` 与 `SOA` 负缓存 | RFC 8484 §5.1 · RFC 2308 §5 · RFC 9111 §5.2.2 | `packages/dns/src/doh.ts` · `src/doh.ts` |
| 入站任意字节 Padding 容忍与出站 `468B` 块对齐 | RFC 7830 §3.1, §4 · RFC 8467 §4.1 · RFC 6891 §6.1.1 | `packages/dns/rust/src/{edns,wire_ops,message}.rs` · `packages/dns/src/core.ts` |
| HTTP `X-Padding` (`468B`) 与移除 `X-Upstream-Time` | RFC 8467 §4.1（HTTP 延伸实践） | `src/doh.ts` · `packages/dns/src/doh.ts` |
| `BADVERS (16)`、单 `OPT` 校验与 `FORMERR (1)` | RFC 6891 §6.1.1, §6.1.3 | `packages/dns/rust/src/{validation,wire_ops}.rs` · `packages/dns/src/doh.ts` |
| ECS `/0` 退出、`/24` & `/56` 钳制、`scope=0`、剥离回显 | RFC 7871 §6, §7.1.2, §7.2.2, §7.5, §11.1 | `packages/dns/rust/src/{edns,wire_ops}.rs` · `src/{edns,profile}.ts` |
| 双向剥离逐跳选项（`10`/`11`/`12`/`13`）与 EDE (`15`) | RFC 7873 · RFC 7828 · RFC 7830 · RFC 7901 · RFC 8914 | `packages/dns/rust/src/{edns,wire_ops}.rs` · `src/edns.ts` |
| 客户端 `DO=0` 剥离未请求的 `RRSIG`/`NSEC`/`NSEC3` | RFC 4035 §3.2.1 · RFC 5155 §7.2 | `packages/dns/rust/src/{wire_ops,message,validation}.rs` · `packages/dns/src/doh.ts` |
| `SVCB`/`HTTPS` AliasMode、`mandatory` 与 `no-default-alpn` | RFC 9460 §2.2, §2.4.2, §7, §7.1.2, §8 · RFC 9461 | `packages/dns/rust/src/{svcb,ech}.rs` |
| `ECHConfigList` (`0xfe0d`) 深度校验与过滤 | RFC 9849 §4 | `packages/dns/rust/src/ech.rs` · `src/ech.ts` |
| 跨查询 `canonical_name` 同步（`HTTPS` CNAME 扁平化） | Chromium `net/dns/dns_task_results_manager.cc` | `src/{profile,ech,config}.ts` · `packages/dns/rust/src/ech.rs` |
| Google / Cloudflare `application/dns-json` 全参数与响应 | Google / Cloudflare DNS-JSON Spec · RFC 3597 §5 | `packages/dns/src/doh.ts` · `packages/dns/rust/src/validation.rs` · `src/doh.ts` |
