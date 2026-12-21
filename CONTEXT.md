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
零 PKI TLS 1.3 握手探测；校验 `CertificateVerify`（叶证书 SPKI）与 `Finished` 并提取 `retry_configs`，但不验证 X.509 信任链与主机名；对于 Meta 与 Vercel 目标需配合严格的 `publicName` 白名单过滤（`ech-public.atmeta.com` / `vercel-ech.com`）。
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

**严格二进制隐蔽入口（Default `/dns-query` & Fail-Closed Binary RFC 8484 Entrance）**：
由 `ENTRANCE` 环境变量控制的单一纯二进制 DoH 端点：未配置或空白时默认回退标准路径 `/dns-query`（`DEFAULT_ENTRANCE`）；显式配置自定义合法路径时仅该路径响应 DoH，`/dns-query` 严格返回静态 `404.html`；显式配置非空非法值（`/`、含 `.`/`..`/`//`/查询串或非法字符）时通过 `normalizeEntrance` **fail-closed** 返回 `null` 并全站响应静态 `404.html`（防配错秘密路径时意外暴露 `/dns-query`）；合法入口仅接受 `POST`（`Content-Type: application/dns-message`、空查询串、`Content-Length <= 65535`）与 `GET`/`HEAD`（严格唯一查询参数 `?dns=<base64url>`），要求合法 `Accept` 与 12–65,535 字节可解析 DNS 查询报文（`QR=0`、`QDCOUNT >= 1`），一切 HTTP/参数/格式探针均静默落回静态 `404.html`。

**运行时策略组禁用开关（`DISABLE_GROUPS`）**：
支持通过 `DISABLE_GROUPS` 环境变量（逗号/空白分隔，未知 token 静默忽略）在运行时按 **8 个正交策略组**关闭 `CN` 优化/分流策略：6 个渠道策略组（`cf`/`cloudflare`、`cft`/`cloudfront`、`vrc`/`vercel`、`fastly`、`meta`、`google`）、1 个强指抢救策略组（`forced`/`forced-ech`，一键关闭整张第三方强指抢救表但不影响原生 `CF_CIDRS`/`VRC_CIDRS` 与官方 `VERCEL_DOMAINS`）、1 个按国家/域名 `302` 直连分流组（`dns302`/`302`）以及全量开关（`all`/`*`，包含全部 8 个策略组）；由 `applyEnvConfig` 合并并按 Isolate 级 `WeakMap` 记忆化，管线内命中已禁用 `specialDomains` 规则直接单次 Stage-1 原样透传（即使命中 `FASTLY_CIDRS`/`CF_CIDRS` 也不二次改写），未命中规则但 Stage-1/ECH 落入禁用组时真实分类与缓存解耦并无损退回原样透传。

**本地保留域零毫秒拦截（Local Reserved `NXDOMAIN`）**：
对系统保留域（`use-application-dns.net`、`_dns.resolver.arpa`、`*.resolver.arpa`）、内网域（`localhost`、`.local`、`.lan`、`.home.arpa`、`wpad`）及私网/环回/链路本地/ULA 反向 `PTR`（RFC 1918 / `127.0.0.0/8` / `169.254.0.0/16` / `::1` / `fe80::/10` / `fc00::/7`），在 0 ms、零上游出站的前提下本地返回 `NXDOMAIN(3)`（`syntheticTtl = 300`）。

**主备竞速调度（Primary/Fallback Upstream Racing）**：
全 Worker 唯一上游原语 `queryPrimaryFallback`（及单路 `querySingleUpstream`、批量 `queryBatchUpstream`），同时支持 `https://` DoH、`tls://`/`dot://` DoT 与 `tcp://` DNS-over-TCP；并发发起主上游（默认 Google `https://dns.google/dns-query`）与备用上游（默认 Quad9 `https://dns12.quad9.net/dns-query`），启用 `primaryGraceMs`（默认 `10ms`）主力宽限窗：主力合法即刻采用并立即 `abort()` 备用路；备用先达时缓冲等待至多 `10ms`，超时或主力失败则 **0 ms** 切至备用并立即中止主力路。Meta 默认上游为 `UPSTREAMS.meta`（`tls://8.8.8.8:853` 单连接 RFC 7766 DoT 管线化批处理，socket 全失败回退主力 HTTP 上游；显式 `META_UPSTREAM` 或自定义 `PRIMARY_UPSTREAM` 时严格尊重不绕过）。普通客户端第一阶段查询跨请求**永不合并**。

**响应分类与安全过滤（Response Classification & Filtering）**：
上游应答的三态校验结果：`positive`（`NOERROR`、`TC=0`、含应答且所有 IP 未命中全量 RFC 6890 非公网 `BLOCKED_CIDRS`）、`negative`（`TC=0` 的 `NXDOMAIN` 或空 `NOERROR`）或 `invalid`（报文畸形、非 `200`、超 `65535B`、ID/问题不匹配、`TC=1` 截断、非预期 RCODE 或命中 `BLOCKED_CIDRS`）。

**`DO` 位透传与私有缓存填充（`DO`-Preserving EDNS & 468B Padding）**：
`prepareQuery` 严格保留客户端原始 `DO` 标志位（`dnssecOk: false` 保留已有 `DO=0`/`1`），仅对公网单播 `CF-Connecting-IP` 钳制 `/24` 与 `/56` ECS 并尊重 `/0` 隐私退出；出站经 `createFinalDohResponse` 输出 `Cache-Control: private, max-age=<min(TTL, 86400)>`（错误或零 TTL 为 `private, no-store`），有 `OPT` 走 `468B` EDNS Option 12 填充，无 `OPT` 走抗 HPACK/QPACK 霍夫曼压缩与动态表复用的 6-bit 随机等长 HTTP `X-Padding`（`src/dns/huffman-pad.ts`，最小 16 字符 / 64 bit 熵、零字节误差对齐 `468B`），严禁暴露 `X-Upstream-Time`、请求追踪头或 CORS 头，仅在内部 `console.log` 输出单行 JSON 结构化日志。

**两级按需边缘缓存（Two-Level On-Demand Cache）**：
零 KV、零 D1、零 Cron 触发器、零生产测试后门；由单实例单飞去重 `inFlight`、基于 `quick-lru` 的有界 L1 Isolate `QuickLRU`（默认 `512` 项）、有界 L1 负缓存（`negativeCache`，`256` 项，供 ECH 探测/获取失败 `20s` 冷却防雪崩并在正向写入时清除，SWR 陈旧期内保留已有正向值并节流后台重试）与同 PoP 跨实例共享 L2 `caches.default`（以 `{ ts, freshUntil, staleUntil, value }` JSON 及 `serialize`/`deserialize` DTO 保留动态 TTL 与二进制字节结构）组成，结合 `ctx.waitUntil` 实现陈旧可用（SWR）零阻塞后台刷新。

**Cloudflare 非 Web 隧道与 WARP 基础设施豁免（`CF_PASSTHROUGH_DOMAINS`）**：
`argotunnel.com`、`cftunnel.com`、`cloudflareclient.com` 及其任意子域名（大小写不敏感、忽略末尾点，经 `WeakMap` 预编译 `O(1)` 标签匹配）在 `CN` 管线进入 `SPECIAL_DOMAINS` 与分类前直接原样透传（保留上游 CF IP 与原始 TTL，不注入优选 IP 或 ECH、不写分类缓存）。`cfargotunnel.com` 被刻意排除，因为 `*.cfargotunnel.com` 是普通 Web 站点的 CNAME 目标。

**ECS 隐私脱敏覆写（`ECS_OVERRIDE`）**：
由 `src/dns/ecs-override.ts` 在入口层统一收敛 `clientIP`（不改变默认 `ECS_PREFIX4 = 24` 与 `ECS_PREFIX6 = 56`）：未设置/空白保持默认 `CF-Connecting-IP`；`off`/`none`/`false`/`0` 完全省略 ECS；`auto`/`isp` 完全不读取 `CF-Connecting-IP`（防止 IPv4/IPv6 子网泄露），仅依 `request.cf`（`CN`、`asn`/`asOrganization`、`regionCode`）映射为省市运营商官方公网 Local DNS `/24` 替身（非 `CN` 或无法识别省略 ECS）；显式公网单播 IPv4/CIDR 钳制至至多 `/24`；任何非空非法、私网、CGNAT、环回、文档保留或 IPv6 值均 **fail-closed** 视为 `{ mode: 'off' }`。

**多国可扩展零子请求 `302` 重定向（`dns302`）**：
默认开启，统一作为第 8 个正交策略组 `'dns302'` 纳入 `DISABLE_GROUPS` 控制（可通过 `DISABLE_GROUPS="dns302"`、别名 `302` 或 `all`/`*` 关闭；不再使用独立 `DNS302` 环境变量）。规则模块 `src/rules/dns302.ts` 以区域中立的 `Dns302Rule` 结构（`countries`、`targetUrl`、可选 `domains` 与 `match` 谓词）定义 `DNS302_RULES`（默认内置 `CN` 规则指向阿里公共 DoH `https://223.5.5.5/dns-query`，二开可直接在 `DNS302_RULES` 中追加其他国家/地区规则或覆写 `config.dns302Rules`）。在管线中位于协议错与本地保留域 `NXDOMAIN` 之后、`if (!isCn)` 之前（非匹配国家访客在国家码比对阶段即 O(1) 返回 `null`，不触发 `DNS302_SUFFIX_BLOB` 惰性初始化）：当 `config.disabledGroups?.has('dns302')` 为假、原始 DNS 报文 `<= 512` 字节、`resolveDns302Target` 返回目标 URL 且查询未命中 `CF_PASSTHROUGH_DOMAINS` 与任何 `SPECIAL_DOMAINS`（即使其余 7 个海外优化组被 `DISABLE_GROUPS` 禁用，避免海外敏感域名泄露至第三方 DNS）时，零上游子请求返回标准 HTTP `302`（空 body、`Location: <targetUrl>?dns=<base64url>`、`Cache-Control: private, no-store`、`Referrer-Policy: no-referrer`、抗 HPACK/QPACK 霍夫曼压缩与动态表复用的 6-bit 随机等长 `X-Padding` 将 `huffman(Location) + huffman(X-Padding)` 精确对齐至 `468B` 整数倍，不含 `Content-Type`/CORS/调试头），内部结构化日志记录 `stage: 'redirect'` 且不泄露域名或 IP。

**地区门控与 CN 四步管线（Region Gate & `CN` 4-Step Pipeline）**：
非 `CN` 客户端或 `areAllGroupsDisabled(config)` 时直接走标准 EDNS + 主备竞速原样透传；`CN` 客户端执行 **`特殊域名 -> ECH 增强 -> IP 优化 -> 原样透传`** 四步管线（`A` / `AAAA` / `HTTPS(65)`）：
1. **特殊域名、强指抢救与分类**：经 `WeakMap` 预编译 `O(1)` 标签遍历匹配器（`src/pipeline/matcher.ts`）按首次匹配 `(ruleIdx, domainIdx)` 优先级判定：`FORCED_ECH_RULES`（`forced` 策略组：`X_DOMAINS` 1 域 `x.com`、`PIXIV_DOMAINS` 4 条 -> `cf`/`v4Only`/`icook.tw`；`TWITTER_MEDIA_DOMAINS` 3 域 -> `cf`/`v4Only`/`cloudflare.182682.xyz`/`alpn: ['h2']`；`FORCED_CF_DOMAINS` 114 条 = 5 后缀 + 109 `=exact` -> `cf`/`v4Only`；`FORCED_VRC_DOMAINS` 2 条 `ddex.io`/`=kards.com` -> `vrc`/`v4Only`/`alpn: ['h2']`）、官方 `VERCEL_DOMAINS`（3 域 `vercel.app`/`vercel.com`/`vercel-dns.com` -> `vrc`/`v4Only`/`alpn: ['h2']`，非 `forced`）与 `META_DOMAINS`（26 域 -> `meta`/`v4Only: true`）在 Step 1 零第一阶段查询短路；`YOUTUBE_GGC_DOMAINS`（2 域：`googlevideo.com`、`c.youtube.com`，优先级高于 `YOUTUBE_HYBRID_DOMAINS`）走无 ECS 纯 IPv6 + H3 通道（`A` 返回空 `NOERROR`，`AAAA` 无 ECS 查询上游并展平 CNAME，`HTTPS(65)` 合成 `1 . alpn="h3,h2" ipv6hint=<v6>`）；`YOUTUBE_HYBRID_DOMAINS`（17 域）、`GOOGLE_RELAY_DOMAINS`（86 条）、`GOOGLE_DIRECT_DOMAINS`（37 域）及其余未列入域名均携带国内 ECS 发起第一阶段查询并先匹配 `CN_CIDRS`（按 `qname|ecs=...` 缓存与去重）：命中 `CN_CIDRS` 国内节点时判定 `'none'` 原样透传并完整保留空 `AAAA`；海外节点时 YouTube Hybrid 走双栈 H3 混合规则（`A -> 8.137.102.117, 47.102.115.14`、`AAAA -> google.spacetime.cc.cd` IPv6、`HTTPS(65) -> 1 . alpn="h3,h2" ipv6hint=<v6>` 无 `ipv4hint`），其余 Google 进入 `GOOGLE_RELAY_DOMAINS`（`8.137.102.117` 主中继 + `47.102.115.14` 备中继，`v4Only: true`）或 `GOOGLE_DIRECT_DOMAINS`（`google.spacetime.cc.cd` 双栈保留 `AAAA`，非 H3 混合 Google 域名 `HTTPS(65)` 返回空 `NOERROR`），其余域名再按 `CF_CIDRS` → `META_CIDRS` → `CFT_CIDRS` → `VRC_CIDRS` → `FASTLY_CIDRS` 分类；仅 `TYPES.A`（含回退 `A` 探测）注册 `classificationInFlight` 并允许缓存 `'none'`，未列入的非 Google 域名若第一阶段 `AAAA` 返回空 `NOERROR` 则保持 `group = 'none'` 原样透传空 `AAAA`，仅 `googleMode !== null` 在空 `AAAA` 时继续查缓存/`classificationInFlight` 或回退 `A` 探测；`HTTPS(65)` 优先扫 `ipv4Hints`/`ipv6Hints`（非 Google 域名仅含 `ipv4Hints` 且无 `ipv6Hints` 时判定 `v4Only = true`），无 hints 且 `googleMode === null` 时先直接从上游应答自带的 ECH `publicName`（`cloudflare-ech.com` → `cf`、`ech-public.atmeta.com` → `meta`、`vercel-ech.com` → `vrc`）**零额外回退 `A` 查询**直判分类，仍未命中再经微任务让出查缓存/`classificationInFlight` 或回退轻量 `A` 探测。
2. **严格 CF / Meta / Vercel ECH 增强**：`cf` 查询 `cloudflare-ech.com` `HTTPS(65)`（5m–2h 动态 TTL，12h 陈旧）；`meta` 动态解析 `www.meta.com` `A` 并行零 PKI TLS 1.3 握手，严格过滤 `publicName === 'ech-public.atmeta.com'`（1h 新鲜 / 12h 陈旧）；`vrc` 动态解析 `vercel-ech.com` `A`（经 `blockedCidrs` 与 `VRC_CIDRS` 过滤）并行零 PKI TLS 1.3 握手，严格过滤 `publicName === 'vercel-ech.com'`（1h 新鲜 / 12h 陈旧）。`cf` 仅在合成响应或上游缺省非空 `alpn` 时注入默认 `['h3', 'h2']`（除非规则显式覆盖如 `twimg.com`/`t.co`/`twitter.com` 的 `['h2']`），`meta` 与 `vrc` 强制锁定 `alpn=['h2']` 并展平 CNAME；冷启动 `A` 与非 `v4Only` `AAAA` 均通过 `syncColdEch` 与并发 `HTTPS(65)` 共享单飞 `getEchConfig` Promise；`HTTPS(65)` 无法取得 ECH 时默认抗降级返回 HTTP `200 OK` + `SERVFAIL(2)`（除非显式开启 `allowPlaintextFallback`）。
3. **统一 `{ v4, v6 }` IP 优化与三记录同步替换**：输出统一 `AddressSet`（`{ v4, v6, ttl }`，`v4Only` 时 `v6 = []` 且 `AAAA` 快速返回空 `NOERROR`；空集合永不缓存）；涵盖优选域名通道（`cf`/`cft`/`vrc` 及其规则级 `preferredDomainOverride`，以及可选 `preferredDomains.meta`，携带国内 ECS 或显式 `0.0.0.0/0`，`CompiledCidrs` 校验，3m–30m / 4h SWR，失败回退第一阶段合规 IP）、Meta 四角色承载与多区 `/24` ECS 聚合通道（`META_ECS_GROUPS` 顺序为 **`jp-iij` → `kr-kt` → `hk-hkt` → `us-sjc`**；组对象声明 `v4: true, v6: true`，默认 `SPECIAL_DOMAINS`/`classify.ts` 设为 `v4Only: true` 即 4 路 `/24` ECS `A` 探测；默认上游 `tls://8.8.8.8:853` 单连接 RFC 7766 DoT 管线化批处理，socket 全失败回退 HTTP 主力 + `p-limit(6)`；`planMetaResolution` 区分 `*.fna.fbcdn.net` 豁免 `META_CIDRS` 与 Role ④ WhatsApp / Role ① IG Web & Threads & `cdninstagram.com` (`z-p42-instagram.c10r.instagram.com`) / Role ③ FB 用户媒体 (`video.xx.fbcdn.net`，排除 `hk-hkt`/`us-sjc` 仅用日/韩 ECS) / Role ② 默认 Meta (`star-mini.c10r.facebook.com`)，`20m` / `4h` SWR，`ttl: 1200`）、Fastly 动态 `/22` POP 前缀提取与 10-bit 证书槽位映射通道（`src/rules/fastly.ts`，默认通过 `worker.fastly.182682.xyz` 携带国内客户端 `/24` ECS 提取三网动态优选 `/22` POP 前缀并叠加 `(s = c & 3, y = d)` 10-bit 槽位，经 `FASTLY_POP_CIDRS` 官方 `/22` 白名单防劫持校验，`3m–30m` / `4h` SWR，异常/被污染/置空时无缝回退静态 `167.82.{0,48,80}` 基址）与 Google Cealing-Host 代理通道（`8.137.102.117` 主中继 + `47.102.115.14` 备中继 / `google.spacetime.cc.cd`，`10m` / `2h` SWR）；同步替换 `A`、`AAAA`（空 `v6` 覆盖为空 `NOERROR`）与 `HTTPS(65)`（更新 `ipv4hint`/`ipv6hint`、移除空提示、联动修剪 `mandatory` `4`/`6` 键、展平 CNAME 至 `qname`；非 ECH 站点无 ServiceMode 时清为空 `NOERROR`）。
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
- **根 Worker 分层运行时模块（`src/`）**：
  - **入口与契约**：
    - `src/index.ts`：极简 Worker 入口（`createWorkerHandler`）、`ENTRANCE` 路由守卫、顶层异常 `SERVFAIL` / 静态 `404` 兜底及单行 JSON 内部日志（`{ region, stage, group, upstream, rcode, ms }`）。
    - `src/entrance.ts`：`DEFAULT_ENTRANCE`（`'/dns-query'`）、`normalizeEntrance`（未配置/空白默认 `/dns-query`，非空非法值 fail-closed）、静态 `404.html` 响应（`serveStatic404`）、严格二进制 RFC 8484 请求解析（`parseBinaryDohRequest` 含 DNS 协议错 `protocolErrorRcode` 识别）及出站响应清洗/468B 填充/`Cache-Control: private` 封装（`createFinalDohResponse`）。
    - `src/config.ts` & `src/types.ts`：纯静态 TypeScript 二开总配置（`DEFAULT_CONFIG`、`UPSTREAMS`、`BLOCKED_CIDRS`、`SPECIAL_DOMAINS`、`PREFERRED_DOMAINS`、`DEFAULT_FASTLY_PREFERRED_DOMAIN`、`DEFAULT_FASTLY_POP_BASES`、`FASTLY_POP_CIDRS`、`parseDisabledGroups`、`applyEnvConfig` / 向后兼容别名 `applyEnvUpstreams`、`resolveMetaUpstream`）与共享领域类型契约。
  - **手写规则与渠道优化层（`src/rules/`，垂直内聚全部手写域名与渠道优化策略，不会被 `scripts/sync-data.mjs` 覆盖）**：
    - `src/rules/index.ts`：渠道优化注册表（`PROVIDERS` / `RULE_RESOLVERS`）、`ALL_OPTIMIZABLE_GROUPS` 与统一分发入口（`resolveAddressSet`），受 `satisfies Record<OptimizableGroup, ProviderResolver>` 穷尽性约束。
    - `src/rules/types.ts`：共享 `ProviderContext` / `ProviderResolver` 契约、JSON-safe `AddressSet` DTO 序列化/反序列化、IP 过滤、TTL 提取与 Stage-1/惰性 `A` 回退辅助。
    - `src/rules/preferred.ts`：优选域名通用优化策略（`cf` / `cft` / `vrc` 及规则级 `preferredDomainOverride` / 可选覆盖），多 IP 池按 `fnv1a32(qname) + floor(Date.now() / 10_000)` 无状态确定性循环左移轮换（单 IP 零分配、不改写缓存原数组）。
    - `src/rules/passthrough.ts`：Cloudflare 非 Web 隧道与 WARP 基础设施豁免表（`CF_PASSTHROUGH_DOMAINS`）及 `WeakMap` 预编译 `O(1)` 匹配器（`isPassthroughDomain`）。
    - `src/rules/dns302.ts`：区域中立、多国可扩展的 `dns302` 零子请求重定向规则（`DEFAULT_DNS302_URL`、`DNS302_RULES`、`isDns302Domain`、`resolveDns302Target`；先做国家码 O(1) 判定，默认 `CN` 规则使用 `DNS302_DIRECT_TLDS` O(1) 快路径 + 惰性 `DNS302_SUFFIX_BLOB` / `DNS302_EXACT_DOMAINS` 集合，开关由 `DISABLE_GROUPS` 的 `dns302` 组控制）。
    - `src/rules/forced-ech.ts`：黑名单扫描强指抢救 ECH 静态规则表（`forced` 策略组：`X_DOMAINS`、`TWITTER_MEDIA_DOMAINS`、`PIXIV_DOMAINS`、`FORCED_CF_DOMAINS` = 5 后缀 + 109 精确、`FORCED_VRC_DOMAINS` 及官方 `VERCEL_DOMAINS`）。
    - `src/rules/meta.ts`：垂直内聚的 Meta 域名集合（`META_DOMAINS`，26 域）、多区 ECS 探测组（`META_ECS_GROUPS`，`jp-iij` → `kr-kt` → `hk-hkt` → `us-sjc`）、Role 1–4 角色承载与 `*.fna.fbcdn.net` 豁免规划（`planMetaResolution`）、`parseEnvUpstreamUrl` / `resolveMetaUpstream` 与多区 ECS 批量探测优化策略（`META_MAX_CONCURRENT = 6`）。
    - `src/rules/google.ts`：Google Cealing-Host 代理优化策略与 YouTube GGC 无 ECS 纯 IPv6 + H3 流程（`resolveYoutubeGgcFlow`）。
    - `src/rules/fastly.ts`：`DEFAULT_FASTLY_PREFERRED_DOMAIN`（`worker.fastly.182682.xyz`）、`DEFAULT_FASTLY_POP_BASES`、官方 `/22` 白名单 `FASTLY_POP_CIDRS`、三网动态 `/22` POP 前缀提取（`extractFastlyPopPrefixes`）与 10-bit 证书槽位合成（`translateFastlyPopPrefixes` / 静态兼容 `translateFastlyIpv4Slots`），3m–30m / 4h SWR 缓存并无缝回退静态 `[0, 48, 80]` 基址。
    - `src/rules/local-reserved.ts`：本地 0 ms `NXDOMAIN` 拦截的系统保留域、内网后缀与私网/环回/ULA 反向 `PTR` 规则（`isLocalReservedDomain`）。
  - **离线同步生成层（`src/data/`，仅放 `scripts/sync-data.mjs` 生成文件，勿直接手改）**：
    - `src/data/cidrs.ts`：仓库提交的离线预编译网段区间（`CN_CIDRS`、`CF_CIDRS`、`CFT_CIDRS`、`VRC_CIDRS`、`META_CIDRS`、`FASTLY_CIDRS`）。
    - `src/data/google-proxy.ts`：Google Cealing-Host 代理规则及 YouTube GGC（2） / Hybrid（17） / Relay（86） / Direct（37）分流常量（主中继 `8.137.102.117` + 备中继 `47.102.115.14`）。
    - `src/data/dns302-domains.ts`：`Loyalsoldier/domain-list-custom` `release/cn.txt` 编译后的默认 `dns302` 离线同步域名常量（`DNS302_DIRECT_TLDS`、`DNS302_EXACT_DOMAINS` 与单一换行分隔字符串 `DNS302_SUFFIX_BLOB`）。
  - **管线与分类层（`src/pipeline/`）**：
    - `src/pipeline/index.ts`：核心请求管线（协议错与本地保留域 `NXDOMAIN` 快速路径、非 `CN` / `DISABLE_GROUPS` 透传与 `CN` 四步管线编排）。
    - `src/pipeline/matcher.ts`：基于 `WeakMap` 预编译的 `O(1)` 标签遍历特殊域名匹配器（`matchSpecialDomain`），严格保留 `(ruleIdx, domainIdx)` 首次匹配优先级。
    - `src/pipeline/classify.ts`：Stage-1 CIDR / ECH `publicName`（`cloudflare-ech.com` / `ech-public.atmeta.com` / `vercel-ech.com`）分类、classify 缓存读写与 `A`-only `classificationInFlight` 单飞锁辅助。
  - **DNS 协议加工与改写层（`src/dns/`）**：
    - `src/dns/edns.ts`：保留原始 `DO` 位的 `prepareQuery`、显式/无 ECS 查询构建（`buildExplicitEcsQuery`、`buildNoEcsQuery`）、上游应答校验与 RFC 6890 / `TC=1` 过滤（`evaluateUpstreamResponse`）、`SERVFAIL`/`EDE` 与 IP 响应线格式构建。
    - `src/dns/ecs-override.ts`：`ECS_OVERRIDE` 隐私脱敏解析（`parseEcsOverride`，fail-closed 至 `off`）、`CN_CARRIER_ECS_TABLE` 省市运营商公网 Local DNS `/24` 替身表与入口收口 `resolveEffectiveClientIp`。
    - `src/dns/ech.ts`：CF（`cloudflare-ech.com`）、Meta（`www.meta.com` + 严格 `ech-public.atmeta.com` 过滤）与 Vercel（`vercel-ech.com` + `VRC_CIDRS` 过滤 + 严格 `vercel-ech.com` 过滤）ECH 获取、单飞 L1/L2 缓存、`20s` 失败负缓存冷却（`ECH_NEGATIVE_TTL_MS`）与冷启动 `A`/`AAAA`/`HTTPS(65)` 同步（`getEchConfig`、`syncColdEch`）。
    - `src/dns/huffman-pad.ts`：RFC 7541 Appendix B（HTTP/2 HPACK & HTTP/3 QPACK 共用）256 字节静态霍夫曼码长表、精确压缩长度计算（`huffmanByteLength`）与基于 16 个 6-bit 安全字符（`HUFFMAN_6BIT_ALPHABET`）的抗压缩斜率及动态表复用随机 `X-Padding` 生成器（`generateHuffmanPadding`）。
    - `src/dns/rewrite.ts`：纯 DNS 线格式单遍改写辅助（`A`/`AAAA`/`HTTPS(65)` 三记录同步替换、CNAME 展平、`alpn` 注入与 `mandatory` 修剪、无 ECH `h3,h2` `ipv6hint` 合成、透传 ID 对齐与上游失败 `SERVFAIL` 结果构造）。
  - **出站传输与竞速层（`src/upstream/`）**：
    - `src/upstream/index.ts`：全 Worker 唯一出站网络传输与竞速门面。
    - `src/upstream/race.ts`：`parseUpstreamUrl`、`queryPrimaryFallback`（10ms 主力宽限窗、0ms 备用切换与同步中止败者）、`querySingleUpstream` 与 `queryBatchUpstream`（DoH 批量基于 `p-limit` 的滑动窗口并发限流，socket 传输委派单连接 RFC 7766 管线化批处理）。
    - `src/upstream/doh-transport.ts`：`https://` DoH 单次有界读取传输实现（零 `Response.clone()`）。
    - `src/upstream/socket-transport.ts`：基于 `cloudflare:sockets` + `@superdoh/dns/tcp` 的 `tls://` / `dot://` DoT 与 `tcp://` DNS-over-TCP 传输及管线化批处理。
  - **基础设施层（`src/infra/`）**：
    - `src/infra/cache.ts`：单飞去重（`getOrStartInFlight`）、基于 `quick-lru` 的 L1 有界 LRU（默认 `512` 项）与 L2 `caches.default`（`readCached`、`writeCached`、`getOrLoadCached`）及 `ctx.waitUntil` SWR 刷新。
    - `src/infra/cidr.ts`：纯运行时原始 IP 字节转换与 `O(log N)` 合并区间二分匹配。
- **离线工具、测试与文档**：
  - `scripts/sync-data.mjs`：按需离线数据同步 CLI（支持 `--proxy` 与代理环境变量），仅写入 `src/data/`。
  - `test/config.test.mjs`：离线配置与预编译区间不变量测试。
  - `test/helpers/{worker-harness.mjs,run-worker-tests.mjs,cidr-test-utils.mjs}`：基于真实 `Miniflare`（`workerd` + Static Assets + `caches.default`）的测试脚手架、并发运行器与 CIDR 测试工具。
  - `test/worker-{entrance,env-config,dns302,transport,ech,cdn,meta,google,fastly}.test.mjs`：按领域拆分的 **9 个**端到端 HTTP/DNS 测试文件。
  - `docs/research-doh-rfc-compliance.md` & `docs/adr/`：DoH / EDNS / SVCB / Chromium 合规性参考手册与架构决策记录（ADR 0001–0007）。

## Invariants

1. **零 `nodejs_compat`、零存储绑定与零构建期联网**：根 Worker 始终运行于 `["no_nodejs_compat", "no_nodejs_compat_v2"]`，不绑定 KV、D1、R2、Durable Objects 或 Cron 触发器；生产源码不含任何 `__reset*ForTests` 测试后门；`npm run build`、`npm run dev`、`wrangler deploy` 与 `npm test` 均不产生任何联网请求或代码生成。
2. **静态伪装与默认/隐蔽入口**：未配置或空白 `ENTRANCE` 时默认回退标准 `/dns-query`；显式配置自定义合法 `ENTRANCE` 时 `/dns-query` 严格返回静态 `404.html`；显式配置非空非法 `ENTRANCE` 时全站 fail-closed 返回静态 `404.html`（防配错泄密）；合法 `ENTRANCE` 仅接受严格的二进制 RFC 8484 `POST`/`GET`/`HEAD` 请求，不暴露 `/health`、`application/dns-json` 或 CORS 头，且 `ENTRANCE` 上任何探针均返回与随机缺失路径字节级一致的静态 `404.html`。
3. **主备竞速、不跨请求合并与及时取消**：`src/upstream/`（`race.ts`、`doh-transport.ts`、`socket-transport.ts`）是唯一允许向上游 DNS 发起网络请求的模块；普通客户端第一阶段查询跨请求永不合并；每次 `queryPrimaryFallback` 最多并发主备 2 路，10ms 主力宽限窗与 0ms 备用切换下在任何结算路径前必须同步 `abort()` 败者控制器并清理定时器。
4. **预编译区间有序不相交**：`CompiledCidrs.v4` 必须为偶数长度且满足 `v4[2*i + 1] + 1 < v4[2*(i + 1)]`；`CompiledCidrs.v6` 必须满足 `v6[i][1] + 1n < v6[i + 1][0]`。
5. **单次有界读取与零 `Response.clone()`**：入站与上游 DoH 响应体均仅读取一次且严格限制为 65,535 字节以内，非 `200` 或超限响应立即取消流。
6. **协议分层状态码、原始 `DO` 透传与抗侧信道响应**：合法查询头的 DNS 协议层错误（`BADVERS=16`/`NOTIMP=4`/`REFUSED=5`/`FORMERR=1`/`SERVFAIL=2`）一律以 HTTP `200 OK` 返回；`prepareQuery` 保留客户端原始 `DO` 位；出站响应经 `sanitizeDohResponseWire` 清洗、按 `468` 字节块对齐填充（有 `OPT` 走 EDNS Option 12，无 `OPT` 走 `X-Padding`）、输出 `Cache-Control: private`、原样透传保留上游 TTL，且严禁暴露 `X-Upstream-Time`、请求追踪头或 CORS 头。
7. **分类安全与跨查询 ECH 同步**：`CN` 管线中仅 `TYPES.A` 注册 `classificationInFlight` 并允许缓存 `'none'`，`TYPES.AAAA` 不得向并发 `HTTPS(65)` 投毒 `'none'`；Meta ECH 必须严格过滤至 `ech-public.atmeta.com`，Vercel ECH 必须经 `VRC_CIDRS` 目标过滤并严格过滤至 `vercel-ech.com`；冷启动 `A` 与并发 `HTTPS(65)` 共享单飞 ECH Promise；`HTTPS(65)` 在 ECH 不可用时默认返回 `SERVFAIL(2)` 防止明文降级；空 `AddressSet` 永不缓存，且 L2 `caches.default` 必须通过 JSON-safe DTO 序列化/反序列化二进制地址字节。
8. **三记录同步与规范名一致性**：`A` / `AAAA` / `HTTPS(65)` 地址替换同步展平 `CNAME` 并将主记录归属至 `qname`、修剪 `mandatory` `4`/`6` 键、在 `v6` 为空时将 `AAAA` 覆盖为空 `NOERROR`，保证浏览器跨查询 `canonical_name` 与地址视图严格一致。
9. **ECH 失败冷却与 `ECS_OVERRIDE` 隐私 Fail-Closed**：ECH 失败在 L1 负缓存冷却 `20s`（SWR 陈旧期内不覆盖已有正向值、仅节流重试）；`ECS_OVERRIDE` 遇到任何非空非法、私网/CGNAT/环回/保留或 IPv6 值均 fail-closed 视为 `{ mode: 'off' }`，`'auto'` 模式绝不读取真实 `CF-Connecting-IP`。
10. **`dns302` 安全隔离与隐私边界**：仅未禁用 `dns302`、`wire.byteLength <= 512`、非协议错、非保留域、命中 `resolveDns302Target` 对应国家/域名规则且未命中 `CF_PASSTHROUGH_DOMAINS` 与 `SPECIAL_DOMAINS`（即使对应组被 `DISABLE_GROUPS` 禁用）的查询可 `302` 重定向至对应规则的目标 DoH（默认 `CN` 为 `https://223.5.5.5/dns-query`）；单标签非直连 gTLD 与海外共享 CDN 后缀在离线同步期剔除；`302` 响应携带 `Referrer-Policy: no-referrer` 与抗 HPACK/QPACK 霍夫曼压缩及动态表复用的 6-bit 随机等长 `X-Padding`（对齐 `huffman(Location) + huffman(X-Padding)` 至 `468B` 整数倍），不带任何调试/CORS/内容类型头，日志不记录 `qname` 或客户端 IP。
