# SuperDoH

运行于 Cloudflare Workers（`workerd`，零 `nodejs_compat`）的纯 API DNS over HTTPS（DoH）代理服务及跨运行时 TypeScript 工作区，采用单一领域上下文组织根 Worker 与 `@superdoh/dns`、`@superdoh/ech-probe` 两个独立协议包。

## Language

### 协议与子包域（`@superdoh/dns` / `@superdoh/ech-probe`）

**Sans-I/O**：
不发起任何网络请求（不调用 `fetch()`、不打开套接字）的纯协议编解码与状态转换边界；`@superdoh/dns` 全部子路径均遵循此边界。

**线格式报文（Wire Message）**：
符合 RFC 1035/6891 的二进制 DNS 报文（`Uint8Array`），长度上限 65,535 字节。

**解析报文（ParsedMessage）**：
经解码得到的结构化 DNS 报文对象，包含问题段、应答段、权威段、附加段及只读头部快照；默认不生成展示字符串 `data`。

**RRset 失效追踪（Invalidated RRsets）**：
按规范化域名（ASCII 小写、去末尾点）、记录类型与类别记录被改写的资源记录集合；重新编码时据此清除 `AD` 标志并仅剥离受影响的 `RRSIG`。

**消息认证保护（TSIG / SIG(0) Guard）**：
对携带 `TSIG` 或 `SIG(0)` 记录的报文禁止静默重编码，必须显式剥离消息认证记录后才允许输出。

**单次块填充（Single-Pass RFC 8467 Padding）**：
在单次编码流程中按块大小（查询默认 128 字节、响应默认 468 字节）写入 EDNS(0) Option 12 零字节填充；入站解码兼容任意字节值的 `PADDING` 选项（RFC 7830 §3.1）。

**响应隐私清洗与块填充（Response Wire Sanitization，`sanitizeDohResponseWire`）**：
单遍扫描上游 DNS 响应并对齐客户端原始查询的 WASM 原语：剥离逐跳 EDNS 选项（`COOKIE` / `TCP_KEEPALIVE` / `PADDING` / `CHAIN`）、清理非显式回显 `ECS`（RFC 7871 §7.2.2）与未请求 `RRSIG` / `NSEC` / `NSEC3`（RFC 4035 `DO=0`），在请求含 `OPT` 时按客户端 UDP 载荷上限执行 `468` 字节块填充（无 `OPT` 时严格不伪造 `OPT`），并同步计算 RFC 8484 §5.1 / RFC 2308 缓存 `cacheTtl`。

**服务绑定参数（SvcParam）**：
RFC 9460/9461 `SVCB` / `HTTPS` 记录参数集合；AliasMode（`priority === 0`）不应用 ServiceMode 语义修改，剥离地址提示时联动修剪 `mandatory` 列表。

**ECHConfigList**：
RFC 9849 / draft-18 的二进制或 Base64 编码 ECH 配置列表结构；仅解析结构本身不代表服务器身份已认证。

**未认证探测（Unauthenticated Probe）**：
零 PKI TLS 1.3 握手探测；校验 `CertificateVerify`（叶证书 SPKI）与 `Finished` 并提取 `retry_configs`，但不验证 X.509 信任链与主机名。
_Avoid_: 跳过校验探测、不安全探测

**认证探测（Verified Probe）**：
完整校验 X.509 信任链、有效期、签名算法与主机名 SAN 的 TLS 1.3 探测（`@superdoh/ech-probe/verified`）。

**信任锚（Trust Anchors）**：
用于认证探测的本地根证书集合（PEM 或规范 DER），仅做无网络结构化预检。

**套接字适配器（ProbeSocket / ConnectFn）**：
将不同运行时的原生 TCP 传输（`cloudflare:sockets`、`node:net` 或自定义连接器）统一为 WHATWG Streams 的抽象层。

### Worker 路由与分流域

**单一入口（Single-Path Entrance）**：
由环境变量 `ENTRANCE` 控制的暴露路径模型：未配置时仅挂载 `/dns-query` 与 `/health`，其余路径返回 `404`；配置合法路径时挂载 `/<ENTRANCE>` 与最小健康检查 `/<ENTRANCE>/health`，同时在根路径 `GET /`（及 `HEAD /`）提供零网络子请求的静态 HTML 伪装响应以防御主动探测，其余非入口路径统一返回无差别静态 HTML `404`；配置非法非空路径时 fail-closed 返回全站 `404`。
_Avoid_: 动态网站反代、第三方 PROXY 代理、公开配置端点、首页交互界面

**双路上游调度（Dual-Path Upstream Scheduling）**：
每次上游解析最多并发请求 2 个上游端点（统一支持 `https://` DoH、`tls://` / `dot://` DoT 与 `tcp://` DNS-over-TCP；混配时优先 1 个支持 ECS 的主力上游与 1 个无 ECS 兜底上游），并在任一路径胜出或超时后立即中止其余在途请求或关闭流式套接字的唯一请求原语。
_Avoid_: 多路全量并发、自适应并发配额

**ECS 保护窗（ECS Protect Window）**：
双路并发起始阶段的短暂优先窗口；窗口期内仅允许支持客户端子网（ECS）的上游正向应答立即胜出，暂存无 ECS 上游的早期正向应答以优先保留就近调度精度。

**响应分类（Response Classification）**：
上游应答的三态校验结果：`positive`（`NOERROR`、`TC=0` 未截断、含应答记录且未命中全量 RFC 6890 黑名单网段）、`negative`（`TC=0` 未截断的 `NXDOMAIN` 或空 `NOERROR`）或 `invalid`（报文畸形、`TC=1` 截断、非预期 RCODE 或命中黑名单网段）。

**私有 HTTP 缓存与双层填充（Private HTTP Cache & Dual-Layer Padding）**：
按最小正向应答 TTL 或负缓存 `SOA` `min(TTL, MINIMUM)` 输出 `Cache-Control: private, max-age=<N>`（错误、`TC=1` 或零 TTL 回退 `private, no-store`）；有 `OPT` 线格式响应走 EDNS `468B` 填充，无 `OPT` 线格式与 `application/dns-json` 响应通过 HTTP `X-Padding` 对齐 `468B` 块边界，且严禁输出 `X-Upstream-Time` 计时侧信道头。

**服务策略画像（ServiceProfile）**：
按客户端国家码激活、通过域名或预编译网段匹配、并声明式组合 `blockIpv6`、`address` 与 `ech` 策略的独立分流单元。
_Avoid_: 硬编码服务商分支、内置固定流程

**预编译网段区间（CompiledCidrs）**：
在离线阶段已完成解析、排序与合并的不相交 IPv4（`Uint32Array` 区间对）与 IPv6（128 位 `bigint` 区间数组）查找结构。
_Avoid_: 运行期延迟网段编译

**优选域名替换（Preferred Address Policy）**：
当画像命中 `preferred` 地址策略时，经不含国内解析器的上游查询目标优选域名（可选验证返回地址归属指定 `CompiledCidrs`），并以所得地址集替换应答记录；失败时回退第一阶段结果。

**静态地址策略（Static Address Policy）**：
按精确域名映射或通配规则列表执行静态地址改写的策略，支持 `prepend`（前置并保留第一阶段回退）、`merge-cidr`（静态地址与网段过滤后的第一阶段地址合并并限长）及 `replace`（纯替换）三种模式。

**两级边缘缓存（Two-Tier PoP Cache）**：
由单实例内存（L1 Isolate `Map`）与同机房跨实例共享缓存（L2 Cloudflare `caches.default`）组成的两级边缘缓存，统一承载 `ECHConfigList` 与由 `A`/`AAAA` 第一阶段解析直接写入的域名 IP 归属结果，消除同 PoP 多实例冷启动重复探测与竞态。
_Avoid_: 仅单实例内存缓存、跨地区全局共享缓存

**动态 ECH 策略（Dynamic ECH Policy）**：
针对 `HTTPS(65)` 应答获取并注入实时 `ECHConfigList` 的策略，分为 `dns`（查询上游 `HTTPS` 记录）与 `tls-probe`（TLS 1.3 实时握手提取 `retry_configs`）两种获取源，结合 L1 + L2 `caches.default` 两级边缘缓存（10 分钟新鲜 / 1 小时陈旧）、并发单飞合并、`ExecutionContext.waitUntil` 零阻塞后台刷新及冷启动跨查询同步，保障 Chromium `50ms` 窗口内稳定完成 ECH 注入。

**跨查询规范名同步（Cross-Query Canonical Name Sync）**：
当画像通过 `address` 策略展平 `A`/`AAAA` 应答的 CNAME 链时，对同域名 `HTTPS(65)` 响应同步启用 CNAME 扁平化（`stripCname: true`）与地址提示剥离（`stripHints: true`），确保 Chromium `DnsTaskResultsManager` 跨查询 `canonical_name` 精确对齐而不静默丢弃 ECH。

**HTTPS 地址提示快捷匹配（HTTPS Hint Shortcut）**：
在 `HTTPS(65)` 查询未命中域名规则时，优先复用由 `A`/`AAAA` 第一阶段结果直接写入的 L1 内存、在途 `A` 查询（`probeInFlight`）与 L2 `caches.default` 完成归属分类，未命中时再回退检查第一阶段 `HTTPS` 应答自带的 `ipv4hint` / `ipv6hint` 参数，仅在仍无法判定时才触发 `A` 记录探测。

**离线数据同步（Offline Data Sync）**：
通过独立命令按需拉取 GeoIP 与 Cealing-Host 规则并预编译落盘为静态 TypeScript 常量的离线流程，完全脱离构建、开发、测试与部署热路径。
_Avoid_: 构建期代码生成、运行期远程拉取

## Bounded Context & Module Boundaries

本仓库采用**单上下文**组织：

- **公共协议内核（只读依赖）**：
  - `packages/dns`（`@superdoh/dns`）：人性化 Sans-I/O DNS 协议内核（核心动词 `query`/`inspect`/`reply`/`edit`/`parse`/`encode`/`pad`/`serveDoh`/`sanitizeDohResponseWire` 与分组工具箱 `rr`/`edns`/`svcb`/`ip`/`doh`/`ech`/`tcp`）。
  - `packages/ech-probe`（`@superdoh/ech-probe`）：跨运行时零 PKI / 可选认证 TLS 1.3 ECH 探测。
- **根 Worker 运行时模块（`src/`）**：
  - `src/index.ts`：HTTP 入口、`ENTRANCE` 校验（fail-closed）、单路径路由（DoH、`/health` 及配置 `ENTRANCE` 时的零子请求静态 HTML 根伪装与静态 `404`）、Canary 域与顶层异常兜底。
  - `src/doh.ts`：RFC 8484 Wire / DNS-JSON（`GET`/`HEAD`/`POST`/CORS `OPTIONS` 及全量查询参数）解析与内容协商、有界响应流读取（`65535` 字节）、`sanitizeDohResponseWire` 响应清洗、`Cache-Control: private, max-age` 与 `X-Padding` 无状态响应封装。
  - `src/edns.ts`：EDNS(0)（`UDP 4096`、`DO=1`）与公网 ECS（尊重 `/0` 隐私退出、钳制 `/24` 与 `/56`）注入、双向逐跳选项剥离、应答安全校验与全量 RFC 6890 `blockedCidrs` / `TC=1` 过滤、标准 DNS 错误码与 IP 应答构建。
  - `src/upstream.ts`：全 Worker 唯一的上游传输（DoH `fetch` 与基于 `cloudflare:sockets` + `@superdoh/dns/tcp` 的 DoT / DNS-over-TCP）+ `AbortController` 调度器（`parseUpstreamUrl`、`selectDualUpstreams`、`queryDualPath`）。
  - `src/profile.ts`：声明式 `ServiceProfile` 匹配、两阶段 `A`/`AAAA` 分流、跨查询 CNAME 同步、`HTTPS(65)` 跨查询归属复用/地址提示匹配与两级缓存 `A` 记录探测。
  - `src/ech.ts`：`dns` / `tls-probe` ECH 获取、单飞合并、两级边缘缓存（10 分钟新鲜 / 1 小时陈旧，配合 `waitUntil` 异步后台刷新）、冷启动同步与 `HTTPS(65)` 注入/合成。
  - `src/cidr.ts`：原始 IP 字节转换与 `O(log N)` 合并区间二分匹配。
  - `src/config.ts` & `src/types.ts`：纯静态 TypeScript 配置（`DEFAULT_CONFIG`、`SERVICE_PROFILES`）与共享领域类型契约。
  - `src/data/cidrs.ts` & `src/data/google-proxy.ts`：仓库提交的离线预编译区间与静态代理规则常量。
- **离线工具、测试与文档**：
  - `scripts/sync-data.mjs`：按需离线数据同步 CLI（支持 `--proxy` 与代理环境变量）。
  - `test/config.test.mjs` & `test/worker.test.mjs`：配置/区间不变量测试与 Miniflare `workerd` 端到端测试。
  - `docs/research-doh-rfc-compliance.md` & `docs/adr/`：DoH / EDNS / SVCB / Chromium / DNS-JSON 合规性权威参考手册与架构决策记录（ADR 0001–0003）。

## Invariants

1. **零 `nodejs_compat` 与零构建期联网**：根 Worker 始终运行于 `["no_nodejs_compat", "no_nodejs_compat_v2"]`；`npm run build`、`npm run dev`、`wrangler deploy` 与 `npm test` 均不产生任何联网请求或配置/模板代码生成。
2. **单一路径暴露、零子请求伪装与 fail-closed**：未配置 `ENTRANCE` 时仅 `/dns-query` 与 `/health` 可达，其余路径返回 `404`；配置合法 `ENTRANCE` 时挂载 `/<ENTRANCE>` 与最小健康检查 `/<ENTRANCE>/health`，根路径 `GET /`（及 `HEAD /`）仅返回零网络子请求的静态 HTML，其余非入口路径统一返回无差别静态 HTML `404`；非法 `ENTRANCE` 全部返回 `404`，绝不静默回退至 `/dns-query` 或发起第三方反代子请求。
3. **最大双路并发与及时取消**：`src/upstream.ts` 是唯一允许向上游 DNS 发起网络请求（DoH `fetch` 或 DoT/TCP 流式套接字）的模块；每次调用最多发出 2 路请求，且在任何返回路径前必须同步 `abort()` 仍在途的控制器（立即取消 HTTP 响应流或关闭 TCP/TLS 套接字）并清理全部定时器。
4. **策略无硬编码分支**：`src/upstream.ts`、`src/profile.ts`、`src/ech.ts` 与 `src/index.ts` 不包含针对特定 CDN/服务商名称的硬编码分支，全部差异化行为必须经 `ServiceProfile` 声明表达。
5. **预编译区间有序不相交**：`CompiledCidrs.v4` 必须为偶数长度且满足 `v4[2*i + 1] + 1 < v4[2*(i + 1)]`；`CompiledCidrs.v6` 必须满足 `v6[i][1] + 1n < v6[i + 1][0]`。
6. **单次读取与零 `Response.clone()`**：上游 DoH 响应体仅读取一次且严格限制为 65,535 字节以内，非 `200` 或超限响应立即取消流。
7. **协议分层状态码、响应隐私清洗与双层抗特征填充**：凡具备合法查询头的 DNS 协议层错误（`BADVERS`/`NOTIMP`/`REFUSED`/`FORMERR`/`SERVFAIL`）一律以 HTTP `200 OK` 返回标准 DNS 报文；所有响应须经 `sanitizeDohResponseWire` 剥离逐跳选项、未请求回显 `ECS` 与 `DO=0` 未请求签名记录，按 `468` 字节块对齐填充（含 `OPT` 走 EDNS Option 12 且不越过客户端 UDP 载荷上限，无 `OPT` 严禁注入 `OPT` 而与 `dns-json` 统一走 HTTP `X-Padding`），按 TTL 输出 `Cache-Control: private, max-age=<N>` 或 `private, no-store`，且严禁暴露 `X-Upstream-Time`。
8. **跨查询规范名一致性**：凡通过 `address` 策略展平 `A`/`AAAA` CNAME 链的画像，处理同域名 `HTTPS(65)` 响应时必须同步启用 `stripCname: true`，保证 Chromium 并发查询的 `canonical_name` 严格一致。
