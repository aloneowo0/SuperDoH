# SuperDoH

运行于 Cloudflare Workers（`workerd`，零 `nodejs_compat`）的隐蔽静态伪装与二进制 RFC 8484 DNS over HTTPS（DoH）代理服务及跨运行时 TypeScript 工作区，采用单一领域上下文组织根 Worker 与 `@superdoh/dns`、`@superdoh/ech-probe` 两个独立协议包。

## Language

### 协议与子包域（`@superdoh/dns` / `@superdoh/ech-probe`）

**Sans-I/O**：
不发起任何网络请求（不调用 `fetch()`、不打开套接字）的纯协议编解码与状态转换边界；`@superdoh/dns` 全部子路径均遵循此边界。

**线格式报文（Wire Message）**：
符合 RFC 1035/6891 的二进制 DNS 报文（`Uint8Array`），长度范围为 12–65,535 字节。

**解析报文（ParsedMessage）**：
经解码得到的结构化 DNS 报文对象，包含问题段、应答段、权威段、附加段及只读头部快照；默认不生成展示字符串 `data`。

**RRset 失效追踪（Invalidated RRsets）**：
按规范化域名（ASCII 小写、去末尾点）、记录类型与类别记录被改写的资源记录集合；重新编码时据此清除 `AD` 标志并仅剥离受影响的 `RRSIG`。

**消息认证保护（TSIG / SIG(0) Guard）**：
对携带 `TSIG` 或 `SIG(0)` 记录的报文禁止静默重编码，必须显式剥离消息认证记录后才允许输出。

**单次块填充（Single-Pass RFC 8467 Padding）**：
在单次编码流程中按块大小（查询默认 128 字节、响应默认 468 字节）写入 EDNS(0) Option 12 零字节填充；入站解码兼容任意字节值的 `PADDING` 选项（RFC 7830 §3.1）。

**响应隐私清洗与块填充（Response Wire Sanitization，`sanitizeDohResponseWire`）**：
单遍扫描上游 DNS 响应并对齐客户端原始查询的 WASM 原语：剥离逐跳 EDNS 选项（`COOKIE` / `TCP_KEEPALIVE` / `PADDING` / `CHAIN`）、清理非显式回显 `ECS`（RFC 7871 §7.2.2）与未请求 `RRSIG` / `NSEC` / `NSEC3`（RFC 4035 `DO=0`），在客户端发送 `OPT` 时按其 UDP 载荷上限执行 `468` 字节块填充（无 `OPT` 时严格不伪造 `OPT`），并同步计算 RFC 8484 §5.1 / RFC 2308 缓存 `cacheTtl`。

**服务绑定参数（SvcParam）**：
RFC 9460/9461 `SVCB` / `HTTPS` 记录参数集合；AliasMode（`priority === 0`）不应用 ServiceMode 语义修改，剥离地址提示时联动修剪 `mandatory` 列表（键值 `4`/`6`）。

**ECHConfigList**：
RFC 9849 / draft-18 的二进制或 Base64 编码 ECH 配置列表结构；仅解析结构本身不代表服务器身份已认证。

**未认证探测（Unauthenticated Probe）**：
零 PKI TLS 1.3 握手探测；校验 `CertificateVerify`（叶证书 SPKI）与 `Finished` 并提取 `retry_configs`，但不验证 X.509 信任链与主机名；对于 Meta 目标需配合严格的 `publicName` 白名单过滤（`ech-public.atmeta.com`）。
_Avoid_: 跳过校验探测、不安全探测

**认证探测（Verified Probe）**：
完整校验 X.509 信任链、有效期、签名算法与主机名 SAN 的 TLS 1.3 探测（`@superdoh/ech-probe/verified`）。

**信任锚（Trust Anchors）**：
用于认证探测的本地根证书集合（PEM 或规范 DER），仅做无网络结构化预检。

**套接字适配器（ProbeSocket / ConnectFn）**：
将不同运行时的原生 TCP 传输（`cloudflare:sockets`、`node:net` 或自定义连接器）统一为 WHATWG Streams 的抽象层。

### Worker 路由与管线域

**静态资产伪装（Static Assets Camouflage）**：
由 Workers Static Assets（`ASSETS` 绑定与 `public/` 目录）在边缘直接托管的无脚本静态站点（`index.html`、`404.html`、`robots.txt`、`style.css`、`favicon.svg`、`favicon.ico`）；静态资源命中零 Worker 调用，任何非 `ENTRANCE` 路径及 `ENTRANCE` 上的非法探测统一通过 `serveStatic404` 返回与随机缺失路径字节级一致的 `404.html`。
_Avoid_: 动态网站反代、第三方 PROXY 代理、`/health` 状态页、`application/dns-json`、CORS 预检

**严格二进制隐蔽入口（Fail-Closed Binary RFC 8484 Entrance）**：
完全由 `ENTRANCE` 环境变量控制的纯二进制 DoH 双端点配置：未配置、空白、`/`、含 `.`/`..`/`//`/查询串或非法字符时通过 `normalizeEntrance` **fail-closed** 返回 `null` 并全站响应静态 `404.html`（绝不回退 `/dns-query`）；`matchEntranceProfile` 将 `<ENTRANCE>` 与 `<ENTRANCE>/main` 映射至默认 `'main'` 模式，将 `<ENTRANCE>/ytb` 映射至 YouTube 原生双栈 QUIC `h3` 直连 `'ytb'` 模式，其余子路径（如 `<ENTRANCE>/other`）静默返回静态 `404.html`。合法入口仅接受 `POST`（`Content-Type: application/dns-message`、空查询串、`Content-Length <= 65535`）与 `GET`/`HEAD`（严格唯一查询参数 `?dns=<base64url>`），要求合法 `Accept` 与 12–65,535 字节可解析 DNS 查询报文（`QR=0`、`QDCOUNT >= 1`），一切 HTTP/参数/格式探针均静默落回静态 `404.html`。

**本地保留域零毫秒拦截（Local Reserved `NXDOMAIN`）**：
对系统保留域（`use-application-dns.net`、`_dns.resolver.arpa`、`*.resolver.arpa`）、内网域（`localhost`、`.local`、`.lan`、`.home.arpa`、`wpad`）及私网/环回/链路本地/ULA 反向 `PTR`（RFC 1918 / `127.0.0.0/8` / `169.254.0.0/16` / `::1` / `fe80::/10` / `fc00::/7`），在 0 ms、零上游出站的前提下本地返回 `NXDOMAIN(3)`（`syntheticTtl = 300`）。

**主备竞速调度（Primary/Fallback Upstream Racing）**：
全 Worker 唯一上游原语 `queryPrimaryFallback`（及单路 `querySingleUpstream`），同时支持 `https://` DoH、`tls://`/`dot://` DoT 与 `tcp://` DNS-over-TCP；并发发起主上游（默认 Google `https://dns.google/dns-query`）与备用上游（默认 Quad9 `https://dns12.quad9.net/dns-query`），启用 `primaryGraceMs`（默认 `10ms`）主力宽限窗：主力合法即刻采用并立即 `abort()` 备用路；备用先达时缓冲等待至多 `10ms`，超时或主力失败则 **0 ms** 切至备用并立即中止主力路。普通客户端第一阶段查询跨请求**永不合并**。

**响应分类与安全过滤（Response Classification & Filtering）**：
上游应答的三态校验结果：`positive`（`NOERROR`、`TC=0`、含应答且所有 IP 未命中全量 RFC 6890 非公网 `BLOCKED_CIDRS`）、`negative`（`TC=0` 的 `NXDOMAIN` 或空 `NOERROR`）或 `invalid`（报文畸形、非 `200`、超 `65535B`、ID/问题不匹配、`TC=1` 截断、非预期 RCODE 或命中 `BLOCKED_CIDRS`）。

**`DO` 位透传与私有缓存填充（`DO`-Preserving EDNS & 468B Padding）**：
`prepareQuery` 严格保留客户端原始 `DO` 标志位（`dnssecOk: false` 保留已有 `DO=0`/`1`），仅对公网单播 `CF-Connecting-IP` 钳制 `/24` 与 `/56` ECS 并尊重 `/0` 隐私退出；出站经 `createFinalDohResponse` 输出 `Cache-Control: private, max-age=<min(TTL, 86400)>`（错误或零 TTL 为 `private, no-store`），有 `OPT` 走 `468B` EDNS Option 12 填充，无 `OPT` 走 HTTP `X-Padding`，严禁暴露 `X-Upstream-Time`、请求追踪头或 CORS 头，仅在内部 `console.log` 输出单行 JSON 结构化日志。

**两级按需边缘缓存（Two-Level On-Demand Cache）**：
零 KV、零 D1、零 Cron 触发器、零生产测试后门；由单实例单飞去重 `inFlight`、有界 L1 Isolate LRU `Map`（默认 `512` 项）与同 PoP 跨实例共享 L2 `caches.default`（以 `{ ts, freshUntil, staleUntil, value }` JSON 及 `serialize`/`deserialize` DTO 保留动态 TTL 与二进制字节结构）组成，结合 `ctx.waitUntil` 实现陈旧可用（SWR）零阻塞后台刷新。

**地区门控与 CN 四步管线（Region Gate & `CN` 4-Step Pipeline）**：
非 `CN` 客户端直接走标准 EDNS + 主备竞速原样透传；`CN` 客户端执行 **`特殊域名 -> ECH 增强 -> IP 优化 -> 原样透传`** 四步管线（`A` / `AAAA` / `HTTPS(65)`）：
1. **特殊域名与分类**：仅 `x.com` / Pixiv（-> `cf`、`v4Only: true`、`preferredDomain: 'icook.tw'`）、`twimg.com`/`t.co`/`twitter.com`（-> `cf`、`v4Only: true`、`preferredDomain: 'cloudflare.182682.xyz'`、`alpn: ['h2']`，与 `x.com` 的 `icook.tw` + `['h3', 'h2']` 隔离以避免 H3 连接池/端口复用冲突）与 `META_DOMAINS`（-> `meta` 双栈 `v4Only: false`，已移除非 Meta VIP 根域 `atmeta.com`/`metaquest.com`/`facebook.net` 并保留 `connect.facebook.net`）在 Step 1 零第一阶段查询短路；`YOUTUBE_GGC_DOMAINS`（`googlevideo.com`、`c.youtube.com`，优先级高于 `YOUTUBE_HYBRID_DOMAINS`）在 `'main'` 模式下走无 ECS 纯 IPv6 + H3 通道（`A` 返回空 `NOERROR`，`AAAA` 无 ECS 查询上游并展平 CNAME，`HTTPS(65)` 合成 `1 . alpn="h3,h2" ipv6hint=<v6>`），在 `'ytb'` 模式下走无 ECS 原生双栈 IPv4 + IPv6 + H3 通道（`A` 与 `AAAA` 均无 ECS 查询上游、过滤 `blockedCidrs` 并展平 CNAME，`HTTPS(65)` 并发查询 `A`+`AAAA` 合成 `1 . alpn="h3,h2" ipv4hint=<v4> ipv6hint=<v6>`）；`YOUTUBE_HYBRID_DOMAINS`（`youtube.com`、`youtube.com.hk`、`youtube.com.tw`、`youtube-nocookie.com`、`youtubei.googleapis.com`、`i.ytimg.com`、`ytimg.l.google.com`、`yt3.ggpht.com`、`youtu.be`、`yt.be`、`g.co`、`goo.gl`、`gcr.io`、`web.dev`、`translate.goog`、`usercontent.goog`、`pki.goog`）与 Google 域名（`GOOGLE_RELAY_DOMAINS` 与 `GOOGLE_DIRECT_DOMAINS`）及其余未列入域名均携带国内 ECS 发起第一阶段查询并先匹配 `CN_CIDRS`（按 `qname|ecs=...` 缓存与去重）：命中 `CN_CIDRS` 国内节点时判定 `'none'` 原样透传并完整保留空 `AAAA`；海外节点时 YouTube Hybrid 在 `'main'` 模式下走混合 H3 规则（`A -> 47.102.115.14`、`AAAA -> google.spacetime.cc.cd` IPv6、`HTTPS(65) -> 1 . alpn="h3,h2" ipv6hint=<v6>` 无 `ipv4hint`），在 `'ytb'` 模式下对 `google.spacetime.cc.cd` 同时解析 `A` + `AAAA`（不走 `47.102.115.14` 中继，缓存键与 `v6only=1` 严格隔离）并合成 `1 . alpn="h3,h2" ipv4hint=<v4> ipv6hint=<v6>`；其余 Google 按规则进入 `GOOGLE_RELAY_DOMAINS`（`47.102.115.14` `v4Only: true`）或 `GOOGLE_DIRECT_DOMAINS`（`google.spacetime.cc.cd` 双栈保留 `AAAA`，且非 H3 混合 Google 域名 `HTTPS(65)` 返回空 `NOERROR`），其余域名再按 `CF/META/CFT/VRC_CIDRS` 分类；仅 `TYPES.A`（含回退 `A` 探测）注册 `classificationInFlight` 并允许缓存 `'none'`，未列入的非 Google 域名若第一阶段 `AAAA` 返回空 `NOERROR` 则直接保持 `group = 'none'` 原样透传空 `AAAA`（绝不为纯 IPv4 域名伪造 IPv6），仅 `googleMode !== null` 在空 `AAAA` 时继续查缓存/`classificationInFlight` 或回退 `A` 探测；`HTTPS(65)` 优先扫 `ipv4Hints`/`ipv6Hints`（若非 Google 域名仅含 `ipv4Hints` 且无 `ipv6Hints`，判定 `v4Only = true` 避免注入合成 `ipv6hint`），缺失时经微任务让出查缓存/`classificationInFlight` 或回退轻量 `A` 探测。
2. **严格 ECH 增强**：`cf` 查询 `cloudflare-ech.com`（5m–2h 动态 TTL，12h 陈旧）；`meta` 动态解析 `www.meta.com` `A` 并行零 PKI TLS 1.3 握手，严格仅保留 `publicName === 'ech-public.atmeta.com'` 的 `ECHConfig`（1h 新鲜 / 12h 陈旧）；`cf` 仅在合成响应或上游缺少非空 `alpn` 时注入默认 `['h3', 'h2']`（若上游 ServiceMode `HTTPS` 已声明如 `['h2']` 则原样保留，除非规则显式指定 `alpn` 如 `twimg.com`/`t.co`/`twitter.com` 的 `['h2']`）、`meta` 强制锁定 `alpn=['h2']` 并展平 CNAME；冷启动 `A` 与非 `v4Only` `AAAA` 均通过 `syncColdEch` 与并发 `HTTPS(65)` 共享同一单飞 `getEchConfig` Promise 保持时序同步；`HTTPS(65)` 无法取得 ECH 时默认抗降级返回 HTTP `200 OK` + `SERVFAIL(2)`（除非显式开启 `allowPlaintextFallback`）。
3. **统一 `{ v4, v6 }` IP 优化与三记录同步替换**：输出统一 `AddressSet`（`{ v4, v6, ttl }`，`v4Only` 时 `v6 = []` 且 `AAAA` 快速返回空 `NOERROR`；空集合永不缓存）；涵盖优选域名通道（`cf`/`cft`/`vrc` 及其规则级 `preferredDomainOverride`，以及可选 `preferredDomains.meta` 均遵循 `v4Only`，携带国内 ECS 或显式 `0.0.0.0/0`，`CompiledCidrs` 校验，3m–30m / 4h SWR，失败回退第一阶段合规 IP）、Meta 多区就近通道（`META_ECS_GROUPS` 按港 → 韩 → 日 → 美西依次为 `hk-hkt`、`kr-kt`、`jp-iij`、`us-sjc` 四区全双栈共 8 路 `/24` ECS 探测 `primary`，仅作同后缀同 VIP 分片收敛：`^(scontent|video|external|z-p4-scontent)-[^.]+\.cdninstagram\.com$` -> `<prefix>.cdninstagram.com`、`^(scontent|video|external|static|z-m-scontent|z-p\d+-scontent|z-m-static)-[^.]+\.(xx|xy|xz)\.fbcdn\.net$` -> `<prefix>.(xx|xy|xz).fbcdn.net`、`^media-[^.]+\.cdn\.whatsapp\.net$` -> `mmx-ds.cdn.whatsapp.net` 并保留原应答属主名，`*.fna.fbcdn.net` 运营商缓存节点豁免 `META_CIDRS` 校验而保留 `blockedCidrs` 过滤与 ECH 注入；以 `META_MAX_CONCURRENT = 6` 分批并发（`6 + 2` 批次），`v4`/`v6` 均按纯区域顺序去重输出 `{ v4, v6, ttl: 1200 }`，`20m` / `4h` SWR）与 Google Cealing-Host 代理通道（`10m` / `2h` SWR）；同步替换 `A`、`AAAA`（空 `v6` 覆盖为空 `NOERROR`）与 `HTTPS(65)`（更新 `ipv4hint`/`ipv6hint`、移除空提示、联动修剪 `mandatory` `4`/`6` 键、展平 CNAME 至 `qname`；非 ECH 站点无 ServiceMode 时清为空 `NOERROR`）。
4. **原样透传**：未归类域名（`none`）或非 `A`/`AAAA`/`HTTPS` 查询类型原样保留第一阶段上游报文及原始 TTL。

**预编译网段区间（CompiledCidrs）**：
在离线阶段已完成解析、排序与合并的不相交 IPv4（`Uint32Array` 区间对）与 IPv6（128 位 `bigint` 区间数组）查找结构。
_Avoid_: 运行期延迟网段编译

**离线数据同步（Offline Data Sync）**：
通过独立命令按需拉取 GeoIP 与 Cealing-Host 规则并预编译落盘为静态 TypeScript 常量的离线流程，完全脱离构建、开发、测试与部署热路径。
_Avoid_: 构建期代码生成、运行期远程拉取

## Bounded Context & Module Boundaries

本仓库采用**单上下文**组织：

- **公共协议内核（只读依赖）**：
  - `packages/dns`（`@superdoh/dns`）：人性化 Sans-I/O DNS 协议内核（核心动词 `query`/`inspect`/`reply`/`edit`/`parse`/`encode`/`pad`/`sanitizeDohResponseWire` 与分组工具箱 `rr`/`edns`/`svcb`/`ip`/`doh`/`ech`/`tcp`）。
  - `packages/ech-probe`（`@superdoh/ech-probe`）：跨运行时零 PKI / 可选认证 TLS 1.3 ECH 探测。
- **静态伪装资产（`public/`）**：
  - `public/index.html`、`public/404.html`、`public/robots.txt`、`public/style.css`、`public/favicon.svg`、`public/favicon.ico`：经 Workers Static Assets（`ASSETS` 绑定）直接托管的静态站点，不含任何 DoH/DNS/代理品牌或 `ENTRANCE` 信息。
- **根 Worker 运行时模块（`src/`）**：
  - `src/index.ts`：极简 Worker 入口（`createWorkerHandler`）、`matchEntranceProfile` 双端点守卫（`<ENTRANCE>` / `<ENTRANCE>/main` 与 `<ENTRANCE>/ytb`）、顶层异常 `SERVFAIL` / 静态 `404` 兜底及单行 JSON 内部日志（`{ region, stage, group, upstream, rcode, ms }`）。
  - `src/entrance.ts`：fail-closed `normalizeEntrance`、`matchEntranceProfile`、静态 `404.html` 响应（`serveStatic404`）、严格二进制 RFC 8484 请求解析（`parseBinaryDohRequest` 含 DNS 协议错 `protocolErrorRcode` 识别）、本地保留域判定（`isLocalReservedDomain`）及出站响应清洗/468B 填充/`Cache-Control: private` 封装（`createFinalDohResponse`）。
  - `src/pipeline.ts`：协议错与本地保留域 `NXDOMAIN` 快速路径、非 `CN` 透传与 `CN` 四步管线（特殊域名、`A`-only `classificationInFlight`、`HTTPS(65)` 提示扫描与 `A` 回退、ECH、IP 优化与透传，支持 `'main'` 与 `'ytb'` 双配置模式）。
  - `src/ech.ts`：CF (`cloudflare-ech.com`) 与 Meta (`www.meta.com` + 严格 `ech-public.atmeta.com` 过滤 `filterEchConfigListStrict`) ECH 获取、单飞 L1/L2 缓存、冷启动 `A`/`HTTPS(65)` 同步（`syncColdEch`）与 CNAME 展平/`alpn` 注入（合成或缺失时注入，传 `forceAlpn=true` 时强制覆盖如 Meta `['h2']` 或规则级覆盖，`applyEchToHttpsResponse`）。
  - `src/optimize.ts`：统一 `{ v4, v6, ttl }` 渠道优化（`cf`/`cft`/`vrc` 优选域名与规则级 `preferredDomainOverride`、遵循 `v4Only` 的可选 `preferredDomains.meta`、Meta `hk-hkt`、`kr-kt`、`jp-iij`、`us-sjc` 四区全双栈（`META_MAX_CONCURRENT = 6` 分批并发，`6 + 2` 批次共 `8` 路）`/24` ECS 探测、`v4`/`v6` 按区域顺序去重、同后缀 Meta CDN 分片收敛（`canonicalizeMetaLookupDomain`，覆盖 `cdninstagram.com`、`(xx|xy|xz).fbcdn.net` 与 `media-*.cdn.whatsapp.net -> mmx-ds.cdn.whatsapp.net`）及 `*.fna.fbcdn.net` 豁免 `META_CIDRS`（`isMetaFnaDomain`）、Google Cealing-Host 与分离 `v6Ips` YouTube Hybrid 规则及 `'ytb'` 原生双栈模式）、`AddressSet` DTO 序列化及 `A`/`AAAA`/`HTTPS(65)` 三记录同步替换与无 ECH `h3,h2` 提示合成（`resolveAddressSet`、`applyAddressSetToResponse`、`buildH3Ipv6HttpsWire`、`buildH3DualStackHttpsWire`）。
  - `src/upstream.ts`：全 Worker 唯一出站网络传输（DoH `fetch` 与基于 `cloudflare:sockets` + `@superdoh/dns/tcp` 的 DoT / DNS-over-TCP）+ 10ms 主力宽限竞速与及时取消（`parseUpstreamUrl`、`queryPrimaryFallback`、`querySingleUpstream`）。
  - `src/edns.ts`：保留原始 `DO` 位的 `prepareQuery`、显式/无 ECS 查询构建（`buildExplicitEcsQuery`、`buildNoEcsQuery`）、上游应答校验与 RFC 6890 / `TC=1` 过滤（`evaluateUpstreamResponse`）、`SERVFAIL`/`EDE` 与 IP 响应线格式构建。
  - `src/cache.ts`：单飞去重（`getOrStartInFlight`）、L1 有界 LRU `Map`（512 项）与 L2 `caches.default`（`readCached`、`writeCached`、`getOrLoadCached`）及 `ctx.waitUntil` SWR 刷新。
  - `src/cidr.ts`：原始 IP 字节转换与 `O(log N)` 合并区间二分匹配。
  - `src/config.ts` & `src/types.ts`：纯静态 TypeScript 配置（`DEFAULT_CONFIG`、`UPSTREAMS`、`BLOCKED_CIDRS`、`META_DOMAINS`、`SPECIAL_DOMAINS`、`META_ECS_GROUPS`、`PREFERRED_DOMAINS`）与共享领域类型契约。
  - `src/data/cidrs.ts` & `src/data/google-proxy.ts`：仓库提交的离线预编译区间与 Google 代理规则常量。
- **离线工具、测试与文档**：
  - `scripts/sync-data.mjs`：按需离线数据同步 CLI（支持 `--proxy` 与代理环境变量）。
  - `test/config.test.mjs` & `test/worker.test.mjs`：离线配置/区间不变量测试与基于真实 `Miniflare`（`workerd` + Static Assets + `caches.default`）的高层 HTTP 端到端测试。
  - `docs/research-doh-rfc-compliance.md` & `docs/adr/`：DoH / EDNS / SVCB / Chromium 合规性参考手册与架构决策记录（ADR 0001–0004）。

## Invariants

1. **零 `nodejs_compat`、零存储绑定与零构建期联网**：根 Worker 始终运行于 `["no_nodejs_compat", "no_nodejs_compat_v2"]`，不绑定 KV、D1、R2、Durable Objects 或 Cron 触发器；生产源码不含任何 `__reset*ForTests` 测试后门；`npm run build`、`npm run dev`、`wrangler deploy` 与 `npm test` 均不产生任何联网请求或代码生成。
2. **静态伪装与 fail-closed 隐蔽入口**：未配置或非法 `ENTRANCE` 时全站 fail-closed 返回静态 `404.html`，绝不回退 `/dns-query`；合法 `ENTRANCE` 仅接受严格的二进制 RFC 8484 `POST`/`GET`/`HEAD` 请求，不暴露 `/health`、`application/dns-json` 或 CORS 头，且 `ENTRANCE` 上任何探针均返回与随机缺失路径字节级一致的静态 `404.html`。
3. **主备竞速、不跨请求合并与及时取消**：`src/upstream.ts` 是唯一允许向上游 DNS 发起网络请求的模块；普通客户端第一阶段查询跨请求永不合并；每次 `queryPrimaryFallback` 最多并发主备 2 路，10ms 主力宽限窗与 0ms 备用切换下在任何结算路径前必须同步 `abort()` 败者控制器并清理定时器。
4. **预编译区间有序不相交**：`CompiledCidrs.v4` 必须为偶数长度且满足 `v4[2*i + 1] + 1 < v4[2*(i + 1)]`；`CompiledCidrs.v6` 必须满足 `v6[i][1] + 1n < v6[i + 1][0]`。
5. **单次有界读取与零 `Response.clone()`**：入站与上游 DoH 响应体均仅读取一次且严格限制为 65,535 字节以内，非 `200` 或超限响应立即取消流。
6. **协议分层状态码、原始 `DO` 透传与抗侧信道响应**：合法查询头的 DNS 协议层错误（`BADVERS=16`/`NOTIMP=4`/`REFUSED=5`/`FORMERR=1`/`SERVFAIL=2`）一律以 HTTP `200 OK` 返回；`prepareQuery` 保留客户端原始 `DO` 位；出站响应经 `sanitizeDohResponseWire` 清洗、按 `468` 字节块对齐填充（有 `OPT` 走 EDNS Option 12，无 `OPT` 走 `X-Padding`）、输出 `Cache-Control: private`、原样透传保留上游 TTL，且严禁暴露 `X-Upstream-Time`、请求追踪头或 CORS 头。
7. **分类安全与跨查询 ECH 同步**：`CN` 管线中仅 `TYPES.A` 注册 `classificationInFlight` 并允许缓存 `'none'`，`TYPES.AAAA` 不得向并发 `HTTPS(65)` 投毒 `'none'`；Meta ECH 必须严格过滤至 `ech-public.atmeta.com`；冷启动 `A` 与并发 `HTTPS(65)` 共享单飞 ECH Promise；`HTTPS(65)` 在 ECH 不可用时默认返回 `SERVFAIL(2)` 防止明文降级；空 `AddressSet` 永不缓存，且 L2 `caches.default` 必须通过 JSON-safe DTO 序列化/反序列化二进制地址字节。
8. **三记录同步与规范名一致性**：`A` / `AAAA` / `HTTPS(65)` 地址替换同步展平 `CNAME` 并将主记录归属至 `qname`、修剪 `mandatory` `4`/`6` 键、在 `v6` 为空时将 `AAAA` 覆盖为空 `NOERROR`，保证浏览器跨查询 `canonical_name` 与地址视图严格一致。
