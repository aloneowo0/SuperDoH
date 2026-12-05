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
在单次编码流程中按块大小（查询默认 128 字节、响应默认 468 字节）写入 EDNS(0) Option 12 零字节填充。

**服务绑定参数（SvcParam）**：
RFC 9460/9461 `SVCB` / `HTTPS` 记录参数集合；AliasMode（`priority === 0`）不应用 ServiceMode 语义修改。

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
由环境变量 `ENTRANCE` 控制的纯 API 暴露路径模型；未配置时仅挂载 `/dns-query` 与 `/health`，配置合法路径时直接挂载 `/<ENTRANCE>` 与 `/<ENTRANCE>/health`，配置非法非空路径时 fail-closed 返回全站 `404`。
_Avoid_: 伪装入口、网站反代、公开配置端点、首页界面

**双路上游调度（Dual-Path Upstream Scheduling）**：
每次上游解析最多并发请求 2 个上游端点（统一支持 `https://` DoH、`tls://` / `dot://` DoT 与 `tcp://` DNS-over-TCP；混配时优先 1 个支持 ECS 的主力上游与 1 个无 ECS 兜底上游），并在任一路径胜出或超时后立即中止其余在途请求或关闭流式套接字的唯一请求原语。
_Avoid_: 多路全量并发、自适应并发配额

**ECS 保护窗（ECS Protect Window）**：
双路并发起始阶段的短暂优先窗口；窗口期内仅允许支持客户端子网（ECS）的上游正向应答立即胜出，暂存无 ECS 上游的早期正向应答以优先保留就近调度精度。

**响应分类（Response Classification）**：
上游应答的三态校验结果：`positive`（`NOERROR` 且含应答记录且未命中黑名单网段）、`negative`（`NXDOMAIN` 或空 `NOERROR`）或 `invalid`（报文畸形、非预期 RCODE 或命中黑名单网段）。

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

**动态 ECH 策略（Dynamic ECH Policy）**：
针对 `HTTPS(65)` 应答获取并注入实时 `ECHConfigList` 的策略，分为 `dns`（查询上游 `HTTPS` 记录）与 `tls-probe`（TLS 1.3 实时握手提取 `retry_configs`）两种获取源，支持并发单飞合并与新鲜/陈旧两级缓存。

**HTTPS 地址提示快捷匹配（HTTPS Hint Shortcut）**：
在 `HTTPS(65)` 查询未命中域名规则时，优先检查上游应答 ServiceMode 记录中自带的 `ipv4hint` / `ipv6hint` 参数以零额外查询判定画像，仅在完全缺失地址提示时才触发缓存 `A` 记录探测。

**离线数据同步（Offline Data Sync）**：
通过独立命令按需拉取 GeoIP 与 Cealing-Host 规则并预编译落盘为静态 TypeScript 常量的离线流程，完全脱离构建、开发、测试与部署热路径。
_Avoid_: 构建期代码生成、运行期远程拉取

## Bounded Context & Module Boundaries

本仓库采用**单上下文**组织：

- **公共协议内核（只读依赖）**：
  - `packages/dns`（`@superdoh/dns`）：人性化 Sans-I/O DNS 协议内核（核心动词 `query`/`inspect`/`reply`/`edit`/`parse`/`encode`/`pad`/`serveDoh` 与分组工具箱 `rr`/`edns`/`svcb`/`ip`/`doh`/`ech`/`tcp`）。
  - `packages/ech-probe`（`@superdoh/ech-probe`）：跨运行时零 PKI / 可选认证 TLS 1.3 ECH 探测。
- **根 Worker 运行时模块（`src/`）**：
  - `src/index.ts`：HTTP 入口、`ENTRANCE` 校验（fail-closed）、单路径路由（DoH 与 `/health`）、Canary 域与顶层异常兜底。
  - `src/doh.ts`：RFC 8484 Wire / DNS-JSON 解析与内容协商、有界响应流读取（`65535` 字节）与无状态响应封装。
  - `src/edns.ts`：EDNS(0)（`UDP 4096`、`DO=1`）与公网 ECS（`/24`、`/56`）注入、应答安全校验与 `blockedCidrs` 过滤、`SERVFAIL`/IP 应答构建。
  - `src/upstream.ts`：全 Worker 唯一的上游传输（DoH `fetch` 与基于 `cloudflare:sockets` + `@superdoh/dns/tcp` 的 DoT / DNS-over-TCP）+ `AbortController` 调度器（`parseUpstreamUrl`、`selectDualUpstreams`、`queryDualPath`）。
  - `src/profile.ts`：声明式 `ServiceProfile` 匹配、两阶段 `A`/`AAAA` 分流、`HTTPS(65)` 地址提示快捷匹配与 256 项 LRU `A` 记录探测。
  - `src/ech.ts`：`dns` / `tls-probe` ECH 获取、单飞合并、10 分钟新鲜 / 1 小时陈旧缓存与 `HTTPS(65)` 注入/合成。
  - `src/cidr.ts`：原始 IP 字节转换与 `O(log N)` 合并区间二分匹配。
  - `src/config.ts` & `src/types.ts`：纯静态 TypeScript 配置（`DEFAULT_CONFIG`、`SERVICE_PROFILES`）与共享领域类型契约。
  - `src/data/cidrs.ts` & `src/data/google-proxy.ts`：仓库提交的离线预编译区间与静态代理规则常量。
- **离线工具与测试**：
  - `scripts/sync-data.mjs`：按需离线数据同步 CLI（支持 `--proxy` 与代理环境变量）。
  - `test/config.test.mjs` & `test/worker.test.mjs`：配置/区间不变量测试与 Miniflare `workerd` 端到端测试。

## Invariants

1. **零 `nodejs_compat` 与零构建期联网**：根 Worker 始终运行于 `["no_nodejs_compat", "no_nodejs_compat_v2"]`；`npm run build`、`npm run dev`、`wrangler deploy` 与 `npm test` 均不产生任何联网请求或配置/模板代码生成。
2. **单一路径暴露与 fail-closed**：未配置 `ENTRANCE` 时仅 `/dns-query` 与 `/health` 可达；配置合法 `ENTRANCE` 时仅 `/<ENTRANCE>` 与 `/<ENTRANCE>/health` 可达；非法 `ENTRANCE` 全部返回 `404`，绝不静默回退至 `/dns-query`。
3. **最大双路并发与及时取消**：`src/upstream.ts` 是唯一允许向上游 DNS 发起网络请求（DoH `fetch` 或 DoT/TCP 流式套接字）的模块；每次调用最多发出 2 路请求，且在任何返回路径前必须同步 `abort()` 仍在途的控制器（立即取消 HTTP 响应流或关闭 TCP/TLS 套接字）并清理全部定时器。
4. **策略无硬编码分支**：`src/upstream.ts`、`src/profile.ts`、`src/ech.ts` 与 `src/index.ts` 不包含针对特定 CDN/服务商名称的硬编码分支，全部差异化行为必须经 `ServiceProfile` 声明表达。
5. **预编译区间有序不相交**：`CompiledCidrs.v4` 必须为偶数长度且满足 `v4[2*i + 1] + 1 < v4[2*(i + 1)]`；`CompiledCidrs.v6` 必须满足 `v6[i][1] + 1n < v6[i + 1][0]`。
6. **单次读取与零 `Response.clone()`**：上游 DoH 响应体仅读取一次且严格限制为 65,535 字节以内，非 `200` 或超限响应立即取消流。
