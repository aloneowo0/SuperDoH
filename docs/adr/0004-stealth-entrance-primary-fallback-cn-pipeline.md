# 隐蔽静态伪装入口、主备竞速与 CN 四步 ECH/IP 优化管线架构

Status: accepted

> [!NOTE]
> 本文中关于 `ENTRANCE` 空值回退策略（未配置/空白时默认 `/dns-query`）及运行时策略组开关（`DISABLE_GROUPS`）的决策，已被 [ADR 0005](./0005-default-entrance-and-disabled-groups.md) 局部修订与扩展；此外，Meta、Google、Vercel (`vrc`) 与 Fastly 等渠道实现细节已随演进同步记录于 [`README.md`](../../README.md) 与 [`CONTEXT.md`](../../CONTEXT.md)。

> 与 [ADR 0001](./0001-worker-architecture.md)、[ADR 0002](./0002-pure-api-declarative-profiles.md) 及 [ADR 0003](./0003-rfc-compliance-and-anti-fingerprinting.md) 的关系：延续零 `nodejs_compat`、单次有界读取零 `Response.clone()`、离线预编译 `CompiledCidrs`、动态 TLS 1.3 ECH 探测、`sanitizeDohResponseWire`、468B 双层填充与 `Cache-Control: private`，并**修订/替代**以下四项核心决策：
> 1. **隐蔽静态入口取代公开接口面（修订 ADR 0002 §1、ADR 0003 §4–5）**：移除 `/dns-query` 默认回退、`/health`、`/<ENTRANCE>/health`、`application/dns-json` 与 CORS `OPTIONS`；改由 Cloudflare Workers Static Assets（`public/` + `ASSETS` 绑定）托管无脚本静态伪装站点，`ENTRANCE` 缺失或非法时全面 fail-closed 返回静态 `404.html`，`ENTRANCE` 仅放行严格 RFC 8484 二进制查询，所有探针均返回与随机缺失路径字节级一致的 `404.html`。
> 2. **主备 10ms 宽限竞速与原始 `DO` 位透传（修订 ADR 0002 §2、ADR 0003 §1）**：以 `queryPrimaryFallback`（Google 主力 + Quad9 备用、`primaryGraceMs = 10ms`、主力失效 0 ms 切备用）替代 `60ms` ECS 保护窗双路调度；`prepareQuery` 改为保留客户端原始 `DO` 标志位（`dnssecOk: false`），不再强制置位 `DO=1`。
> 3. **CN 四步专用管线取代通用 `ServiceProfile`（替代 ADR 0002 §3、细化 ADR 0003 §3）**：移除 `src/doh.ts` 与 `src/profile.ts`，收口为 `entrance -> pipeline -> ech / optimize -> upstream`，引入本地保留域 0 ms `NXDOMAIN`、`A`-only `classificationInFlight` 防毒化、严格 `ech-public.atmeta.com` Meta ECH 过滤与抗降级 `SERVFAIL`、以及统一 `{ v4, v6 }` 三记录同步替换。
> 4. **零测试后门与 DTO 化 L2 边缘缓存（细化 ADR 0003 §3）**：禁止在生产源码中导出 `__reset*ForTests`；L2 `caches.default` 统一持久化 `{ ts, freshUntil, staleUntil, value }` JSON 及 `Uint8Array[]` DTO，消除跨 isolate 动态 TTL 丢失与二进制序列化失真；补充单行 JSON 内部结构化日志（`console.log`）。

## 背景

在实践中面向抗审查与浏览器 ECH 优先场景对 SuperDoH 进行全链路审视（对应 GitHub Issue `#41`）时，原有架构暴露出四类亟待解决的问题：
1. **主动探测与伪装指纹面过宽**：`/health`、`/dns-query` 默认回退、`application/dns-json` 参数面以及手写静态 HTML 字符串容易被主动扫描器识别出 DoH 服务特征；同时 `POST`/`PUT` 探针若直接交给默认资产路由可能返回 `405` 而非 `404.html`，形成状态码/包体差异神谕。
2. **并发分类毒化与 Meta ECH 外层名污染**：在 Chromium Happy Eyeballs v3 并发下发 `A`、`AAAA`、`HTTPS(65)` 时，若 IPv4-only 站点的空 `AAAA` `NOERROR` 写入 `'none'` 分类缓存，会直接导致同域名并发或后续 `HTTPS(65)` 跳过 ECH 与 IP 优化；同时部分 Meta 探测 IP 的 TLS `retry_configs` 可能携带 `fbcdn` 等非 `ech-public.atmeta.com` 外层名，需要严格过滤以免 ECH 握手失败。
3. **主备延迟与 DNSSEC `DO` 位副作用**：`60ms` 保护窗在主力正常但略慢于备用时会引入额外固定等待，且强行置位 `DO=1` 会在非 DNSSEC 客户端的中间链路上平白增加 `RRSIG` 负载；此外，Google/Meta/CF 等渠道的 IP 改写若未在 `A`、`AAAA` 与 `HTTPS(65)`（含 `ipv4hint`/`ipv6hint`、`mandatory` 键及 `CNAME` 展平）间保持同步，会导致客户端连接失配或死循环。
4. **运行态干净度与 L2 缓存保真**：L2 `caches.default` 若直接以固定 `max-age` 存入原始值，无法保留 CF ECH（5m–2h）或优选 IP（3m–30m）的动态新鲜期，且 `Uint8Array[]` 无法安全经普通 `JSON.stringify` 往返。

## 决策

1. **Workers Static Assets 静态伪装与 Fail-Closed 严格二进制入口（`src/entrance.ts`、`public/`）**：
   - 将真实无脚本静态站点置于 `public/` 并通过 `wrangler.jsonc` `assets`（`binding: "ASSETS"`、`not_found_handling: "404-page"`）直接由 Cloudflare 边缘托管；静态资产命中不消耗 Worker 调用。
   - `normalizeEntrance` 对 `ENTRANCE` 执行 fail-closed 校验；缺失或非法时所有动态请求返回静态 `404.html`，绝不回退 `/dns-query`。
   - `parseBinaryDohRequest` 仅接受 `ENTRANCE` 上的标准 RFC 8484 二进制 `POST`（`application/dns-message`、空查询串、`Content-Length <= 65535`）与 `GET`/`HEAD`（严格唯一 `?dns=<base64url>`），直接解析 wire 并识别 DNS 协议错（`FORMERR=1`、`BADVERS=16`、`NOTIMP=4`、`REFUSED=5`，均经 HTTP `200 OK` 返回）；任何方法/头/参数/wire 探针均经 `serveStatic404` 以 `GET`/`HEAD` 请求 `env.ASSETS` `/__404__`，确保返回的 `404.html` 与随机缺失路径字节级完全一致。
   - 彻底移除 `/health`、`application/dns-json` 与 CORS 头。

2. **本地保留域 0 ms `NXDOMAIN` 与主备 10 ms 宽限竞速（`src/upstream.ts`、`src/edns.ts`）**：
   - `isLocalReservedDomain` 在进入上游前 0 ms 本地拦截 `use-application-dns.net`、`_dns.resolver.arpa`、`*.resolver.arpa`、`localhost`、`.local`、`.lan`、`.home.arpa`、`wpad` 与私网/环回/链路本地/ULA 反向 `PTR`，返回 `NXDOMAIN(3)`（`syntheticTtl = 300`）。
   - `prepareQuery` 使用 `dnssecOk: false` 调用 `@superdoh/dns` `query.prepare`，严格保留客户端原始 `DO` 位，同时按 `/24`、`/56` 注入公网 `CF-Connecting-IP` ECS 并尊重 `/0` 隐私退出；出站经 `createFinalDohResponse` 执行 `sanitizeDohResponseWire`、468B 块填充（有 `OPT` 走 EDNS Option 12，无 `OPT` 走 `X-Padding`）与 `Cache-Control: private`，仅在内部 `console.log` 输出单行 JSON `{ region, stage, group, upstream, rcode, ms }`。
   - `queryPrimaryFallback` 并发请求主力（Google `https://dns.google/dns-query`）与备用（Quad9 `https://dns12.quad9.net/dns-query`），`primaryGraceMs = 10ms`、`hardTimeoutMs = 2500ms`：主力合法即刻采用并中止备用；备用先到则缓冲至多 `10ms`，主力超时、报错、`TC=1` 或命中 RFC 6890 `BLOCKED_CIDRS` 时 **0 ms** 切换至备用并立即中止主力；普通客户端第一阶段请求跨请求绝不合并。

3. **两级 DTO 边缘缓存与 `CN` 四步管线（`src/cache.ts`、`src/pipeline.ts`、`src/ech.ts`、`src/optimize.ts`）**：
   - **两级按需缓存（零 KV/D1/Cron、零 `__reset*ForTests`）**：`src/cache.ts` 结合 `inFlight` 单飞 `Map`、L1 LRU `Map`（512 项）与 L2 `caches.default`；L2 写入 `{ ts, freshUntil, staleUntil, value }` JSON 并提供 `serialize`/`deserialize` DTO 钩子以无损往返二进制字节与动态 TTL，借助 `ctx.waitUntil` 实现无阻塞 SWR 后台刷新。
   - **Step 1（特殊域名与 `A`-only 分类保护）**：非 `CN` 或非 `A`/`AAAA`/`HTTPS` 类型走普通透传；`CN` 下先零查询匹配 `SPECIAL_DOMAINS`（X/Twitter、Pixiv -> `cf` `v4Only`；`META_DOMAINS` -> `meta` `v4Only`；`GOOGLE_MATCH_DOMAINS` -> `google` `v4Only`），其余域名执行第一阶段主备查询并按 `CompiledCidrs` 分类。仅 `TYPES.A` 注册 `classificationInFlight` 且允许写入 `'none'` 缓存；`TYPES.AAAA` 绝不注册 `classificationInFlight` 或缓存 `'none'`；`HTTPS(65)` 无 `ipv4Hints`/`ipv6Hints` 且未命中缓存时，经微任务让出后再等待 `classificationInFlight` 或执行轻量 `A` 回退探测。
   - **Step 2（严格 CF / Meta ECH 增强与防降级）**：`cf` 查询 `cloudflare-ech.com`（5m–2h 动态 TTL，12h 陈旧）；`meta` 动态解析 `www.meta.com` `A` 并通过 `@superdoh/ech-probe` 探测，经 `filterEchConfigListStrict` 严格仅保留 `publicName === 'ech-public.atmeta.com'`（1h 新鲜 / 12h 陈旧）。`cf` 通告 `alpn = ['h3', 'h2']`（启用 UDP 443 1-RTT HTTP/3 QUIC 并自动回退 TCP `h2`，规避 IPv4 TCP ECH 分段重置），`meta` 锁定 `alpn = ['h2']`，两者均展平 CNAME；冷启动 `A` 经 `syncColdEch` 共享同一单飞 `getEchConfig` Promise 保持 `A` 与 `HTTPS(65)` 时序对齐；当 ECH 完全不可用时，`HTTPS(65)` 默认返回 HTTP `200 OK` + `SERVFAIL(2)`（除非 `allowPlaintextFallback: true`）。
   - **Step 3（统一 `{ v4, v6 }` 优化与三记录同步替换）**：`resolveAddressSet` 统一返回 `{ v4, v6, ttl }`（`v4Only` 时 `v6 = []` 且 `AAAA` 快速空 `NOERROR`；空 `AddressSet` 绝不缓存）：`cf`/`cft`/`vrc`（及可选 `preferredDomains.meta`）解析优选域名（国内 ECS 或显式 `0.0.0.0/0`、`CompiledCidrs` 校验、3m–30m / 4h SWR、失败回退第一阶段合规 IP）；`meta` 默认并发向 `primary` 发起 HK -> TW -> SG 载体 `/24` ECS `A` 查询（单批 `<= 4` 并发），经 `META_CIDRS` 校验并按就近顺序去重（20m / 4h SWR）；`google` 匹配 `GOOGLE_PROXY_RULES`（10m / 2h SWR）。随后由 `applyAddressSetToResponse` 同步重写 `A`、`AAAA`（空 `v6` 覆盖为空 `NOERROR`）与 `HTTPS(65)`（替换 `ipv4hint`/`ipv6hint`、移除空提示、修剪 `mandatory` `4`/`6`、展平 CNAME 至 `qname`，非 ECH 无 ServiceMode 时清为空 `NOERROR`）。
   - **Step 4（原样透传）**：`group === 'none'` 或非 `A`/`AAAA`/`HTTPS` 查询原样保留第一阶段上游响应与原始 TTL。

## 备选方案

- **保留 `/dns-query` 回退、`dns-json` 与 `/health` 端点**：显著增加主动指纹探测与参数解析攻击面，无法满足对隐蔽性要求更高的自用部署需求；已完整移除。
- **延续 `ServiceProfile` 通用解释器并允许 `AAAA` 写入 `'none'` 缓存**：通用配置层在面对冷启动 `A`/`HTTPS(65)` 单飞同步、Meta 多区就近 ECS 与三记录 `mandatory` 键修剪时抽象渗漏严重，且 `AAAA` 写入 `'none'` 会在双栈探测中误伤 `HTTPS(65)` ECH；改为显式的四步 `CN` 管线与严格 `A`-only 分类所有权。
- **在生产源码中保留 `__reset*ForTests` 供单元测试重置内存缓存**：存在测试辅助代码泄露到生产 bundle 的隐患；改为通过真实 `Miniflare`（`workerd` + `ASSETS` + `caches.default`）外部 HTTP 边界与独立隔离测试驱动验证。

## 影响与权衡

- **纯二进制 RFC 8484 客户端约束**：移除 `application/dns-json` 后仅支持标准二进制 RFC 8484 DoH 客户端（所有现代浏览器与主流 DNS 工具均原生支持），换取最小暴露面与零 JSON 解析分支。
- **严格的 ECH 防降级保护**：默认 `allowPlaintextFallback = false` 会在 CF/Meta ECH 全部获取失败且无陈旧缓存时使 `HTTPS(65)` 返回 `SERVFAIL(2)`，避免静默回退明文 SNI；如确需可用性优先，可在 `src/config.ts` 中显式调为 `true`。
- **测试边界更贴近真实生产**：通过 `Miniflare` 完整加载 `public/` Static Assets 与 `caches.default`，直接验证字节级 `404.html` 一致性、10ms 竞速取消语义与跨 isolate 缓存往返，无需任何测试后门。
