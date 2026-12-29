<div align="center">
  <img src="./assets/logo.svg" width="96" height="96" alt="SuperDoH logo" />

  # SuperDoH

  *运行于 Cloudflare Workers 的隐蔽静态伪装、主备竞速与 ECH 优先 DoH 代理服务*

  [![Version](https://img.shields.io/badge/Version-0.2.2-10B981?style=flat-square)](#022-更新要点)
  [![Runtime](https://img.shields.io/badge/Cloudflare_Workers-workerd-F38020?style=flat-square&logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
  [![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
  [![WASM Core](https://img.shields.io/badge/Rust_WASM-domain_0.13-000000?style=flat-square&logo=rust&logoColor=white)](./packages/dns)
  [![Node.js](https://img.shields.io/badge/Node.js-%3E%3D22-3C873A?style=flat-square&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
  [![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square)](./LICENSE)

  [注意事项](#注意事项) • [概览](#概览) • [0.2.2 更新要点](#022-更新要点) • [核心特性](#核心特性) • [工作原理与技术架构](#工作原理与技术架构) • [快速开始](#快速开始) • [路由与调用](#路由与调用) • [配置与扩展](#配置与扩展) • [工作区子包](#工作区子包)
</div>

**SuperDoH** 是一个专为 Cloudflare Workers（原生 `workerd` 运行时，零 `nodejs_compat` 依赖）设计的抗 DNS 干扰、ECH 优先纯二进制 DNS-over-HTTPS（RFC 8484）服务与跨运行时协议工作区。它通过静态站点边缘伪装、可隐藏且 Fail-Closed 的二进制入口、主备上游 10 ms 宽限竞速、`CN` 四步智能分流与严格 CF/Meta/Vercel ECH 注入、统一 `{ v4, v6 }` 三记录同步替换及全栈抗指纹封装，在无需 KV、D1 或 Cron 触发器的前提下提供高隐蔽性、低延迟的边缘解析体验。

> [!TIP]
> 仓库已内置预编译的 Rust/WASM 二进制与离线网段区间常量。本地开发、测试与部署全程**无需安装 Rust 工具链**，也不会在构建期发起任何外部网络请求。

## 注意事项

1. 内置网段与规则快照来自公开上游数据源（如 GeoIP、域名列表与 `Cealing-Host` 等），可通过 `npm run sync-data` 按需同步更新。
2. Worker 升级部署默认启用 `keep_vars` 保留策略，不会覆盖线上已配置的环境变量（如 `ENTRANCE`、`DISABLE_GROUPS` 等），如需调整请在控制台或配置中手动修改。
3. **本项目及所有相关资源仅供 DNS 隐私保护（RFC 8484 / ECH）、抵御网络非法监听以及开展网络安全与 CDN 调度学术研究使用，无意绕过任何国家审查设备的审查，严禁用于任何违反所在地法律法规的用途。**
4. **为避免不必要的麻烦，部署与使用前请仔细阅读 [LICENSE](./LICENSE) 条款；使用者须自行确保合规并承担全部使用风险与法律责任，严禁将本项目用于搭建面向公众的违规公共解析或代理服务，开发者不对任何第三方滥用行为负责。**
5. SuperDoH 仍处于**持续开发与研究阶段**，但每个正式版发布前会尽量确保其**稳定可用**。

## 概览

SuperDoH 采用单一领域上下文的 Monorepo 结构，由顶层无状态 Worker、静态伪装站点与两个完全解耦的跨平台底层协议包组成：

| 路径 | 职责说明 |
| --- | --- |
| [`src/`](./src) | Cloudflare Worker 核心实现：可隐藏且 Fail-Closed 的二进制入口、主备竞速调度、`CN` 四步管线、严格 CF/Meta/Vercel ECH 增强与三记录同步优化 |
| [`public/`](./public) | 经 Workers Static Assets（`ASSETS` 绑定）直接托管的静态伪装站点（`index.html`、`404.html`、`robots.txt`、`style.css`、图标），命中静态资产不触发 Worker |
| [`packages/dns`](./packages/dns) | [`@superdoh/dns`](./packages/dns/README.md) — 基于 Rust `domain 0.13.1` + WASM 的人性化 Sans-I/O DNS 协议工具库 |
| [`packages/ech-probe`](./packages/ech-probe) | [`@superdoh/ech-probe`](./packages/ech-probe/README.md) — 跨运行时零 PKI（及可选 X.509 认证）TLS 1.3 ECH `retry_configs` 探测器 |
| [`scripts/sync-data.mjs`](./scripts/sync-data.mjs) | 按需离线同步 Loyalsoldier GeoIP 网段、Fastly/Vercel 官方网段、Cealing-Host Google 规则与 `Loyalsoldier/domain-list-custom` 国内域名库并预编译为紧凑常量的 CLI 工具 |
| [`CONTEXT.md`](./CONTEXT.md) / [`docs/`](./docs) | 统一领域词汇表、架构决策记录（[`docs/adr/`](./docs/adr)）与 [DoH RFC 合规参考手册](./docs/research-doh-rfc-compliance.md) |

## 0.2.2 更新要点

相比 `v0.2.1`，**`0.2.2` 新增区域中立多国可扩展的零子请求 HTTP `302` 分流（`dns302`）、抗 HPACK/QPACK 霍夫曼压缩侧信道的随机 `X-Padding`、`ECS_OVERRIDE` 隐私脱敏、ECH 负缓存、Cloudflare 隧道/WARP 直通、优选 IP 池轮转，并将全仓许可证切换至 `MITNC-1.0`**：

- **区域中立零子请求 HTTP `302` 分流（`dns302`）**：新增 `src/rules/dns302.ts` 与 `src/data/dns302-domains.ts`（基于 MIT 协议 `Loyalsoldier/domain-list-custom` 折叠 `6,285` 条域名根：`6,273` 条后缀 + `12` 条精确域名，及 6 个 ccTLD/IDN 顶级域，支持通用 WHATWG Punycode 归一化与多国家 `Dns302Rule` 规则扩展）；在豁免 `CF_PASSTHROUGH_DOMAINS` 与保护全部 `SPECIAL_DOMAINS` 后，对命中规则且 `wire.byteLength <= 512` 的查询零上游子请求返回 RFC 8484 Base64URL `302 Found`（默认跳转 `https://223.5.5.5/dns-query`），并作为第 8 个正交策略组（`dns302` / 别名 `302`）合入 `DISABLE_GROUPS`。
- **抗流量分析随机霍夫曼填充与重定向隐私加固**：`302` 响应强制携带 `Referrer-Policy: no-referrer` 与 `Cache-Control: private, no-store`；新增 `src/dns/huffman-pad.ts`，对 `302` 重定向及无 EDNS `OPT` 的 `200` 响应采用 RFC 7541 附录 B 16 符号等长 6-bit 静态霍夫曼字母表 + CSPRNG 随机生成的 `X-Padding`（`>= 16` 字符 / `>= 64-bit` 熵），消除 HPACK/QPACK 压缩斜率差与动态表复用，实现压缩后线长 `468B` 零字节误差对齐。
- **`ECS_OVERRIDE` 隐私脱敏、ECH 负缓存、隧道直通与优选轮转**：新增 `ECS_OVERRIDE` 环境变量（支持 `off`、`auto` 仅基于 `request.cf` 合成电信/联通/移动/教育网省级公共 Local DNS `/24` 替身且不读取真实客户端 IP、以及静态公网 IPv4 `/24`，非法/私网/IPv6 严格 fail-closed 至 `off`）；新增 `20s` ECH 有界 L1 负缓存防上游探测风暴；新增 `CF_PASSTHROUGH_DOMAINS`（豁免 `argotunnel.com`、`cftunnel.com`、`cloudflareclient.com` 控制面，保留 `*.cfargotunnel.com` 优化）；优选多 IP 池支持 `10s` 时间桶 + `fnv1a32(qname)` 无状态确定性循环左移轮转。
- **开源许可证切换至 `MITNC-1.0`（MIT + NO CLAUDE）**：全仓主项目与工作区子包（`@superdoh/dns`、`@superdoh/ech-probe`）统一迁移至 `MITNC-1.0` 许可证。

## 核心特性

- **静态资产伪装与可隐藏二进制入口**：默认通过 Workers Static Assets（`public/`）在边缘直接响应正常静态网页，零 Worker 调用、零 DoH/代理特征；仅当请求精确命中 `ENTRANCE`（未设置或空白时默认为 `/dns-query`）且符合严格的 RFC 8484 二进制格式（`POST` `application/dns-message` 或 `GET`/`HEAD` 唯一参数 `?dns=<base64url>`）时才进入 DoH 流程。**无 `/health`、无 `dns-json`、无 CORS 头**；设置自定义 `ENTRANCE` 后 `/dns-query` 立即隐藏并返回静态 `404.html`，若 `ENTRANCE` 配为非空非法值则全站 fail-closed 锁定为 `404`，任何非入口路径及入口上的非法探针均返回与随机缺失路径字节级一致的静态 `404.html`。
- **本地保留域 0 ms 拦截与合规协议错误响应**：系统保留域（`use-application-dns.net`、`_dns.resolver.arpa`、`*.resolver.arpa`）、内网域（`localhost`、`.local`、`.lan`、`.home.arpa`、`wpad`）与私网/环回/链路本地/ULA 反向 `PTR` 零上游直接返回 `NXDOMAIN(3)`；携带合法查询头的 DNS 协议错（`BADVERS=16`、`NOTIMP=4`、`REFUSED=5`、`FORMERR=1`、`SERVFAIL=2`）一律通过 HTTP `200 OK` 返回标准 DNS 报文。
- **主备上游 10 ms 宽限竞速与全量过滤**：`src/upstream/` 统一支持 **DoH（`https://`）**、**DoT（`tls://` / `dot://`）** 与 **DNS-over-TCP（`tcp://`）**。默认并发竞速主力 Google（`https://dns.google/dns-query`）与备用 Quad9（`https://dns12.quad9.net/dns-query`）：主力合法即刻采纳并同步中止备用；备用先到则缓冲等待至多 `10ms` 宽限窗，主力超时、报错、返回 `TC=1` 或命中 RFC 6890 非公网 `blockedCidrs` 时 **0 ms** 切换至备用并立即中止主力。普通客户端第一阶段请求跨请求不合并。
- **两级按需边缘缓存、`dns302` 多国可扩展零子请求直连与 `CN` 四步智能管线**：零 KV、D1 或 Cron；仅靠 **单飞 `inFlight` + L1 Isolate `QuickLRU`（`quick-lru`，512 项）+ L2 `caches.default`（JSON DTO 持久化动态 TTL + `ctx.waitUntil` SWR）** 运行。`dns302` 策略组默认启用（可通过 `DISABLE_GROUPS="dns302"` / `"302"` 或 `"all"`/`"*"` 关闭），由区域中立的 `src/rules/dns302.ts`（`DNS302_RULES` + `Dns302Rule`）在非 `CN` 门控之前按访客国家码 O(1) 判定：默认内置 `CN` 规则使用 `src/data/dns302-domains.ts`（`6,285` 条：`6,273` 条折叠后缀 + `12` 条精确域名）与 `.cn`/`.中国`/`.中國`/`.政务`/`.网络`/`.公司` 顶级域，在豁免 `CF_PASSTHROUGH_DOMAINS` 与保护全部 `SPECIAL_DOMAINS` 后零子请求 `302` 重定向至阿里公共 DoH（`223.5.5.5`）：`Location: https://223.5.5.5/dns-query?dns=<base64url>`（`wire.byteLength <= 512`，`POST`/`GET`/`HEAD` 均空 body，`Cache-Control: private, no-store`，`Referrer-Policy: no-referrer`，并通过抗 HPACK/QPACK 霍夫曼压缩与动态表复用的 6-bit 随机等长 `X-Padding` 将 `huffman(Location) + huffman(X-Padding)` 精确对齐至 `468` 字节整数倍以抹平域名长度与压缩斜率侧信道）；二开可直接在 `DNS302_RULES` 追加任意其他国家/地区规则。未命中 `dns302` 的非 `CN` 请求走标准 EDNS + 主备透传；其余 `CN` 请求按 `DISABLE_GROUPS` 门控并执行 **`特殊域名 -> ECH 增强 -> IP 优化 -> 原样透传`**：
  - **Step 1 — 特殊域名短路、`forced` 强指抢救与 Stage-1 / `publicName` 分类**：
    - 全部 `SPECIAL_DOMAINS` 由 [`src/pipeline/matcher.ts`](./src/pipeline/matcher.ts) 通过 `WeakMap` 预编译为 `O(1)` 标签遍历匹配器，严格保留 `(ruleIdx, domainIdx)` 首次匹配优先级。
    - **强指抢救规则集（`FORCED_ECH_RULES`，`forced` 策略组）与官方 Vercel 域名**（[`src/rules/forced-ech.ts`](./src/rules/forced-ech.ts)）：
      - `X_DOMAINS`（1 域：`x.com`）与 `PIXIV_DOMAINS`（4 条：`pixiv.net`、`pximg.net`、`=downloads.fanbox.cc`、`=s2.booth.pm`）走 `cf` + `v4Only: true` + `preferredDomain: 'icook.tw'`（继承默认 `['h3', 'h2']`，`forced: true`）；
      - `TWITTER_MEDIA_DOMAINS`（3 域：`twimg.com`、`t.co`、`twitter.com`）走 `cf` + `v4Only: true` + `preferredDomain: 'cloudflare.182682.xyz'` + 强制 `alpn: ['h2']`（`forced: true`），与 `x.com` 的优选池及 ALPN 隔离；
      - `FORCED_CF_DOMAINS`（**114** 条：`FORCED_CF_SUFFIX_DOMAINS` **5** 条后缀安全根域 `notion.com`/`notion.so`/`voanews.com`/`ctinews.com`/`unwire.hk` + `FORCED_CF_EXACT_DOMAINS` **109** 条 `=host` 精确主机）走 `cf` + `v4Only: true`（`forced: true`）；
      - `VERCEL_DOMAINS`（3 域：`vercel.app`、`vercel.com`、`vercel-dns.com`）走官方 `vrc` + `v4Only: true` + `alpn: ['h2']`（**不受 `DISABLE_GROUPS="forced"` 影响**）；`FORCED_VRC_DOMAINS`（2 条：`ddex.io`、`=kards.com`）走 `vrc` + `v4Only: true` + `alpn: ['h2']`（`forced: true`）。
    - **`META_DOMAINS`（26 域，`v4Only: true`）**：零 Stage-1 查询短路进入 `meta` 角色承载多区优化。
    - **Google & YouTube 四模分流**：`YOUTUBE_GGC_DOMAINS`（2 域：`googlevideo.com`、`c.youtube.com`）直走无 ECS 纯 IPv6 + `h3,h2` 通道（`A` 零上游返回空 `NOERROR`，`AAAA` 无 ECS 展平 CNAME，`HTTPS(65)` 合成 `1 . alpn="h3,h2" ipv6hint=<v6>`）；`YOUTUBE_HYBRID_DOMAINS`（17 域）、`GOOGLE_RELAY_DOMAINS`（86 条）、`GOOGLE_DIRECT_DOMAINS`（37 域）与未列入域名先执行 Stage-1 查询并匹配 `CN_CIDRS`：命中国内节点（`'none'`）直接透传（未列入纯 IPv4 域名保留空 `AAAA`）；海外节点分别路由至混合双栈 `h3`（`A` 回落 `8.137.102.117`、`47.102.115.14` 主备中继 + `AAAA` 取 `google.spacetime.cc.cd` IPv6 + `HTTPS(65)` 合成 `1 . alpn="h3,h2" ipv6hint=<v6>` 不含 `ipv4hint`）、中继（`8.137.102.117`、`47.102.115.14` `v4Only`）或直连代理（`google.spacetime.cc.cd` 双栈），非 `ggc`/非 `hybrid` Google 域名 `HTTPS(65)` 输出空 `NOERROR`。
    - **Stage-1 网段归类与冷启动 `HTTPS(65)` `publicName` 直判**：`classifyIpBytes` 按 `CF_CIDRS` → `META_CIDRS` → `CFT_CIDRS` → `VRC_CIDRS` → `FASTLY_CIDRS` 顺序归类；分类结果按 `qname|ecs=...` 缓存（`60s`），仅 `TYPES.A` 注册 `classificationInFlight` 与写入 `'none'` 缓存；冷启动 `HTTPS(65)` 无 `ipv4Hints`/`ipv6Hints` 且 `googleMode === null` 时，直接从上游应答自带的 ECH `publicName`（`cloudflare-ech.com` → `cf`、`ech-public.atmeta.com` → `meta`、`vercel-ech.com` → `vrc`）**零额外回退 `A` 查询**直接完成分类；未命中时才查缓存、等待 `classificationInFlight` 或回退轻量 `A` 探测。非 Google 域名仅含 `ipv4Hints` 且无 `ipv6Hints` 时自动标记 `v4Only: true`。
  - **Step 2 — 严格 CF / Meta / Vercel ECH 增强**：
    - `cf`：查询 `cloudflare-ech.com` `HTTPS(65)`（5m–2h 动态 TTL，12h 陈旧），默认在合成响应或上游缺省 `alpn` 时注入 `['h3', 'h2']`，保留上游 `ServiceMode` `HTTPS(65)` 已声明的非空 `alpn`（`twimg.com`/`t.co`/`twitter.com` 等规则级 `alpn: ['h2']` 除外）；
    - `meta`：动态解析 `www.meta.com` `A`（或可选 `config.metaProbeIps`）并执行零 PKI TLS 1.3 握手，严格过滤 `publicName === 'ech-public.atmeta.com'`（1h 新鲜 / 12h 陈旧），强制锁定 `alpn: ['h2']` 并展平 CNAME；
    - `vrc`：动态解析 `vercel-ech.com` `A`（经 `blockedCidrs` 与 `VRC_CIDRS` 过滤）并执行零 PKI TLS 1.3 握手，严格过滤 `publicName === 'vercel-ech.com'`（1h 新鲜 / 12h 陈旧），强制锁定 `alpn: ['h2']` 并展平 CNAME；
    - 三组均接入 `syncColdEch`（冷启动 `A` 与非 `v4Only` `AAAA` 共享单飞 ECH Promise）；ECH 获取/探测失败触发 `20s` 有界 L1 负缓存冷却防雪崩（`ECH_NEGATIVE_TTL_MS = 20_000`，SWR 陈旧期内保留已有正向值并节流后台重试）；ECH 不可用时 `HTTPS(65)` 默认返回 HTTP `200 OK` + `SERVFAIL(2)` 阻止明文降级。
  - **Step 3 — 统一 `{ v4, v6 }` 优化与三记录同步替换**：
    - **优选域名渠道（`cf` / `cft` / `vrc`）**：`cloudflare.182682.xyz` / `worker.cloudfront.182682.xyz` / `worker.vercel.182682.xyz`、规则级 `icook.tw` / `cloudflare.182682.xyz` 及可选 `preferredDomains.meta`，遵循 `v4Only`，3m–30m / 4h SWR；多 IP 池按 `fnv1a32(qname) + floor(Date.now() / 10_000)` 确定性循环左移轮换（不修改缓存原数组），确保同域名并发 `A`/`AAAA`/`HTTPS(65)` 顺序一致、跨域名自动打散且间隔 10s 重试可避开排第一的失效节点；
    - **Cloudflare 非 Web 隧道与 WARP 基础设施豁免（`CF_PASSTHROUGH_DOMAINS`）**：`argotunnel.com`、`cftunnel.com`、`cloudflareclient.com` 及其任意子域名（大小写不敏感、忽略末尾点）在 `CN` 管线进入 `SPECIAL_DOMAINS` 与分类前直接原样透传（保留上游 CF IP 与原始 TTL，不注入优选 IP 或 ECH；刻意排除 `cfargotunnel.com` 以继续优化普通 Web 站点 CNAME 目标）；
    - **Meta 四角色承载 + 多区 `/24` ECS 聚合（`src/rules/meta.ts`）**：`META_ECS_GROUPS` 顺序为 **`jp-iij` (`210.130.1.0`) → `kr-kt` (`168.126.63.0`) → `hk-hkt` (`218.102.0.0`) → `us-sjc` (`208.67.222.0`)**（组对象声明 `v4: true, v6: true`，默认 `SPECIAL_DOMAINS` 与 `classify.ts` 设为 `v4Only: true`，实际发出 **4 路 IPv4 `/24` ECS** 查询；默认上游 `tls://8.8.8.8:853` 走单连接 RFC 7766 DoT 管线化批处理，socket 全失败自动回退 HTTP 主力上游，DoH 批量探测走 `p-limit(6)` 滑动窗口），按 `planMetaResolution` 分角色收敛并去重（`20m` / `4h` SWR，`ttl: 1200`）：
      - **FNA 运营商边缘缓存（`*.fna.fbcdn.net`）**：保留原域名，豁免 `META_CIDRS`（仍保留 `blockedCidrs` 与 ECH），使用全部 4 区 ECS，允许 Stage-1 回退；
      - **Role ④ WhatsApp（`whatsapp.com`、`whatsapp.net`、`wa.me`）**：仅将 `media-*.cdn.whatsapp.net` 规范化至 `mmx-ds.cdn.whatsapp.net`（其余保持原名），校验 `META_CIDRS`，使用全部 4 区 ECS，允许 Stage-1 回退；
      - **Role ① IG Web / Threads / `cdninstagram.com`**（`instagram.com`、`www.instagram.com`、`m.instagram.com`、`instagr.am`、`ig.me`、`threads.com`、`threads.net`、`cdninstagram.com`）：收敛至 `z-p42-instagram.c10r.instagram.com`（`.34` VIP 池），校验 `META_CIDRS`，使用全部 4 区 ECS，不允许 Stage-1 回退；
      - **Role ③ FB 用户媒体**（非 FNA `*.fbcdn.net` 下 `scontent*`/`video*`/`external*`/`z-m-scontent*`/`z-p<N>-scontent*`）：收敛至 `video.xx.fbcdn.net`（`.129` VIP 池），校验 `META_CIDRS`，**仅用 `jp-iij` / `kr-kt` ECS**（排除 `:443` 黑洞的 `hk-hkt`/`218.102.0.0` 与 `us-sjc`/`208.67.222.0`；若自定义列表过滤为空则回退全量），不允许 Stage-1 回退；
      - **Role ② 默认 Meta**（FB、Messenger、`static*.fbcdn.net`、FBSBX、IG API/auth/chat、Meta/Oculus、未列名 `META_CIDRS`）：收敛至 `star-mini.c10r.facebook.com`（`.1` VIP 池），校验 `META_CIDRS`，使用全部 4 区 ECS，不允许 Stage-1 回退。
    - **Fastly 动态三网 `/22` POP 提取与 10-bit 证书槽位合成（`src/rules/fastly.ts`）**：默认通过 `worker.fastly.182682.xyz` 携带国内客户端 `/24` ECS 提取三网动态优选 `/22` POP 前缀，经官方 `/22` 容量白名单 `FASTLY_POP_CIDRS` 防劫持校验后，叠加目标域名 `(s = c & 3, y = d)` 10-bit 证书槽位（`3m–30m` / `4h` SWR 缓存）；异常、污染或置空时无缝回退静态 `167.82.{0,48,80}` 基址。
    - **Google 代理规则**：匹配 `GOOGLE_PROXY_RULES`（`8.137.102.117` 主中继 + `47.102.115.14` 备中继 / `google.spacetime.cc.cd`），`10m` / `2h` SWR；
    - 统一同步重写 `A`、`AAAA`（`v4Only` 快速空 `NOERROR`）与 `HTTPS(65)`（更新 `ipv4hint`/`ipv6hint`、移除空提示、联动修剪 `mandatory` `4`/`6` 键并展平 CNAME）。
- **`DO` 位透传、双层 468B 填充与零侧信道出站**：保留客户端原始 `DO` 标志位；注入公网 `/24` 与 `/56` ECS（尊重 `/0` 隐私退出）；通过 `sanitizeDohResponseWire` 剥离逐跳选项、未请求回显 `ECS` 与 `DO=0` 冗余 DNSSEC 记录；按 `468B` 对齐（有 `OPT` 走 EDNS Option 12，无 `OPT` 走抗 HPACK/QPACK 霍夫曼压缩与动态表复用的 6-bit 随机等长 `X-Padding`）；输出 `Cache-Control: private` 并仅通过内部 `console.log` 输出单行 JSON 结构化日志，HTTP 响应严禁暴露任何计时、追踪或 CORS 头。

## 工作原理与技术架构

### 1. 请求在 Cloudflare 边缘的完整处理流程

```mermaid
flowchart TD
  ReqIn(["客户端请求 → Cloudflare 边缘节点<br/>Static Assets 优先直出 public/ 静态站点"])
  AssetCheck{"命中静态资源文件?"}
  AssetServe(["边缘直接返回静态资产<br/>0 Worker 调用"])
  WorkerFetch["miss → 进入 Worker.fetch(request, env, ctx)"]

  ReqIn --> AssetCheck
  AssetCheck -->|"是（/, /style.css, /robots.txt 等）"| AssetServe
  AssetCheck -->|"否"| WorkerFetch

  subgraph Gate1["关卡 1：可隐藏且 Fail-Closed 的二进制入口与静态 404 伪装（src/index.ts & src/entrance.ts）"]
    EntCheck{"normalizeEntrance(env.ENTRANCE)<br/>（未配置/空白默认 /dns-query）<br/>非 null 且 pathname === entrance?"}
    ParseBin{"parseBinaryDohRequest<br/>严格校验 POST Wire / GET|HEAD ?dns="}
    Serve404(["serveStatic404<br/>返回与随机缺失路径字节一致的 404.html"])
    EntCheck -->|"否（非空非法 null 或路径不匹配）"| Serve404
    EntCheck -->|"是"| ParseBin
    ParseBin -->|"HTTP 方法/头/Base64url/报文非法"| Serve404
  end

  subgraph Gate2["关卡 2：本地协议错误与保留域拦截（0 上游请求）"]
    ProtoErr{"protocolErrorRcode 非空?"}
    ReplyProto(["本地构造 BADVERS(16) / NOTIMP(4) / FORMERR(1) / REFUSED(5)"])
    Reserved{"isLocalReservedDomain(qname)?"}
    ReplyNx(["0ms 返回本地 NXDOMAIN(3)<br/>syntheticTtl=300"])
    ProtoErr -->|"是"| ReplyProto
    ProtoErr -->|"否"| Reserved
    Reserved -->|"是（use-application-dns.net / .local / 私网 PTR 等）"| ReplyNx
  end

  subgraph Gate3["关卡 3：dns302、地区与策略组门控（src/pipeline/）"]
    Dns302Check{"dns302 未禁用、wire<=512B<br/>命中 DNS302_RULES（国家+域名）<br/>且非 passthrough / 非 SPECIAL_DOMAINS?"}
    Reply302(["0 上游子请求返回 HTTP 302<br/>Location: targetUrl?dns=...<br/>Cache-Control: private, no-store · Referrer-Policy: no-referrer · 随机霍夫曼 X-Padding 468B 对齐"])
    CnGate{"request.cf.country === CN?"}
    AllDisabled{"6 个优化组均被<br/>DISABLE_GROUPS 禁用<br/>（含 all/*）?"}
    SpecialDisabled{"命中特殊规则且<br/>该组或 forced 已禁用?"}
    QtypeCheck{"qtype 为 A / AAAA / HTTPS?"}
    NonCnRace["prepareQuery（保留 DO，注入 /24 与 /56 ECS）<br/>→ queryPrimaryFallback（10ms 宽限竞速）"]
    CnPipeline["进入 CN 四步管线"]
    Dns302Check -->|"是（stage=redirect）"| Reply302
    Dns302Check -->|"否"| CnGate
    CnGate -->|"否（非 CN）"| NonCnRace
    CnGate -->|"是"| AllDisabled
    AllDisabled -->|"是（all/* 禁用）"| NonCnRace
    AllDisabled -->|"否"| SpecialDisabled
    SpecialDisabled -->|"是（单次 Stage-1 原样透传）"| NonCnRace
    SpecialDisabled -->|"否"| QtypeCheck
    QtypeCheck -->|"否（TXT / MX 等）"| NonCnRace
    QtypeCheck -->|"是"| CnPipeline
  end

  subgraph Gate4["关卡 4：CN 四步管线（特殊域名 → 严格 ECH → v4/v6 优化 → 透传）"]
    Step1{"Step 1：WeakMap O(1) 匹配<br/>forced(X/Pixiv/Twitter/114 CF/2 VRC) · VERCEL · META(26) · GGC 短路<br/>或 Stage-1 + CN_CIDRS / 5 类 CIDR / HTTPS publicName 直判"}
    Step2["Step 2（cf / meta / vrc）：getEchConfig<br/>（CF DNS 5m-2h · Meta TLS 严格 ech-public.atmeta.com 1h<br/>· Vercel TLS 严格 vercel-ech.com 1h + VRC_CIDRS 过滤）<br/>syncColdEch 同步冷启动 A/AAAA，HTTPS 注入并展平 CNAME（缺 ECH 默认 SERVFAIL）"]
    Step3["Step 3（group !== none）：v4Only AAAA 快速空 NOERROR；否则 resolveAddressSet<br/>（优选域名 / Meta jp-iij·kr-kt·hk-hkt·us-sjc v4Only Role 1–4 + DoT 管线化或 p-limit(6)<br/>/ Fastly 动态 /22 POP + 10-bit 槽位合成 + 167.82.{0,48,80} 回退<br/>/ Google 8.137.102.117·47.102.115.14）+ 三记录同步替换"]
    Step4["Step 4（group === none）：原样透传 Stage-1 报文与原始 TTL"]
    Step1 -->|"cf / meta / vrc / cft / fastly / google"| Step2
    Step2 --> Step3
    Step1 -->|"none"| Step4
  end

  subgraph Gate5["关卡 5：出站清洗、468B 填充与内部单行日志（createFinalDohResponse）"]
    Egress["sanitizeDohResponseWire → 有 OPT 走 EDNS Pad 468B / 无 OPT 走 X-Padding<br/>→ Cache-Control private → HEAD 空包体"]
    InternalLog["console.log 单行 JSON 日志（region / stage / group / upstream / rcode / ms）"]
    RespOut(["返回 HTTP 200 DoH 二进制响应（零追踪/计时/CORS 头）"])
    Egress --> InternalLog --> RespOut
  end

  WorkerFetch --> EntCheck
  ParseBin -->|"合法查询报文"| ProtoErr
  Reserved -->|"否"| Dns302Check
  ReplyProto --> Egress
  ReplyNx --> Egress
  NonCnRace --> Egress
  CnPipeline --> Step1
  Step3 --> Egress
  Step4 --> Egress
```

### 2. 单次 `CN` 请求内部交互时序（`A` 与并发 `HTTPS(65)`）

```mermaid
sequenceDiagram
  autonumber
  participant Client as 客户端
  participant Worker as Edge Worker
  participant Cache as 两级边缘缓存
  participant Upstream as "主备上游 (Google / Quad9)"
  participant MetaDoT as "Meta DoT (tls://8.8.8.8:853)"
  participant Probe as "TLS 1.3 ECH 探测器 (Meta / Vercel)"

  Client->>Worker: "POST 或 GET ENTRANCE 路径 (application/dns-message)"
  Worker->>Worker: "normalizeEntrance (默认 /dns-query，非法 fail-closed) + parseBinaryDohRequest + resolveEffectiveClientIp"
  Worker->>Worker: "applyEnvConfig 应用 PRIMARY_UPSTREAM / META_UPSTREAM / DISABLE_GROUPS / ECS_OVERRIDE"

  alt "命中 CN 且非 passthrough、非 SPECIAL_DOMAINS、dns302 未禁用、wire<=512B 且命中国内域名"
    Worker-->>Client: "HTTP 302 空体（Location: https://223.5.5.5/dns-query?dns=...，0 上游子请求）"
  else "命中 forced / VERCEL_DOMAINS / META_DOMAINS(26) / YOUTUBE_GGC_DOMAINS（且未禁用）"
    Worker->>Worker: "WeakMap O(1) 确定策略（非 Google 零 Stage-1；GGC 走无 ECS 纯 IPv6 + h3,h2）"
  else "其他 Google/YouTube 规则或普通域名"
    Worker->>Upstream: "prepareQuery (保留 DO) → queryPrimaryFallback (10ms 宽限竞速)"
    Upstream-->>Worker: "主力或备用合法非 bogon 应答胜出并立即 abort 败者（命中 CN_CIDRS 即透传）"
    Note over Worker: "仅 A 记录注册 classificationInFlight 与写入 none；<br/>HTTPS 无 hints 时优先按自带 ECH publicName (cf/meta/vrc) 零回退直判，<br/>未命中再查缓存或轻量 A 探测；非 Google 仅 ipv4hint 自动 v4Only"
  end

  opt "group 为 cf / meta / vrc（且未禁用）"
    Worker->>Cache: "查询 L1 QuickLRU 与 L2 caches.default ECHConfigList（单飞去重 + waitUntil SWR）"
    alt "缓存未命中且 group 为 cf"
      Worker->>Upstream: "无 ECS DO=0 查询 cloudflare-ech.com HTTPS(65)"
      Upstream-->>Worker: "返回 cloudflare-ech.com ECHConfigList"
      Worker->>Cache: "写入 L1 + L2（5m–2h 动态 TTL，12h 陈旧回退）"
    else "缓存未命中且 group 为 meta"
      Worker->>Upstream: "无 ECS DO=0 解析 www.meta.com A"
      Worker->>Probe: "TLS 1.3 握手并校验 publicName === ech-public.atmeta.com"
      Probe-->>Worker: "返回 ech-public.atmeta.com ECHConfigList (alpn: h2)"
      Worker->>Cache: "写入 L1 + L2（1h 新鲜，12h 陈旧回退）"
    else "缓存未命中且 group 为 vrc"
      Worker->>Upstream: "无 ECS DO=0 解析 vercel-ech.com A（经 VRC_CIDRS 过滤）"
      Worker->>Probe: "TLS 1.3 握手并校验 publicName === vercel-ech.com"
      Probe-->>Worker: "返回 vercel-ech.com ECHConfigList (alpn: h2)"
      Worker->>Cache: "写入 L1 + L2（1h 新鲜，12h 陈旧回退）"
    end
    Note over Worker: "冷启动 A 与非 v4Only AAAA 经 syncColdEch 共享单飞 Promise；<br/>HTTPS(65) 缺 ECH 默认返回 SERVFAIL(2)"
  end

  opt "group !== none（且未禁用）"
    Worker->>Cache: "resolveAddressSet 查询优选 / Meta / Fastly 动态 /22 POP / Google 地址集（SWR）"
    alt "缓存未命中且 group 为 meta"
      Worker->>MetaDoT: "planMetaResolution (Role 1–4 + FNA 豁免) → 单连接 RFC 7766 DoT 管线化 4 路 /24 ECS (jp-iij·kr-kt·hk-hkt·us-sjc，Role 3 仅日/韩)"
      MetaDoT-->>Worker: "返回各区 A 应答（socket 全失败自动回退 HTTP 主力 + p-limit(6)）"
    else "缓存未命中且 group 为 fastly"
      Worker->>Upstream: "携带客户端 /24 ECS 查询 worker.fastly.182682.xyz A"
      Upstream-->>Worker: "FASTLY_POP_CIDRS 校验 /22 前缀 + 10-bit 槽位合成（失败回退 167.82.{0,48,80}）"
    else "缓存未命中且 group 为 cf / cft / vrc / google"
      Worker->>Upstream: "查询优选域名或 Google 主备中继 (8.137.102.117 / 47.102.115.14) 及 google.spacetime.cc.cd"
    end
    Worker->>Worker: "applyAddressSetToResponse 同步替换 A / AAAA / HTTPS(65) hints 并修剪 mandatory"
  end

  Worker->>Worker: "sanitizeDohResponseWire + 468B 填充 + Cache-Control private + 单行 JSON 日志"
  Worker-->>Client: "HTTP 200 application/dns-message"
```

## 快速开始

### 环境要求

- [Node.js](https://nodejs.org/) `>= 22`
- [Cloudflare 账号](https://dash.cloudflare.com/)（仅部署至线上时需要）

### 本地开发与验证

```bash
# 1. 克隆仓库并安装工作区依赖
git clone https://github.com/aloneowo0/SuperDoH.git
cd SuperDoH
npm install

# 2. 编译工作区子包并启动本地 workerd 预览服务器
npm run build
npm run dev
```

`wrangler.jsonc` 默认已配置 `assets`（指向 `./public`）与 `"keep_vars": true`（不附带任何默认 `vars`），运行 `npm run dev` 后即可立即在本地通过默认路径 `/dns-query` 测试静态伪装页面与 DoH 二进制端点。

运行完整验证套件（包含子包构建、严格模式类型检查、Rust 单元测试、工作区多运行时测试以及基于真实 `Miniflare` `workerd` + Static Assets + `caches.default` 的 Worker 端到端测试）：

```bash
npm test
```

### 配置 `ENTRANCE` 与部署

SuperDoH 的 `ENTRANCE` 兼顾开箱可用与隐蔽部署安全：
- **默认入口**：未配置或留空 `ENTRANCE`（仓库 `wrangler.jsonc` 默认不携带 `vars` 且开启 `"keep_vars": true`）时，开箱即在 `/dns-query` 提供标准 RFC 8484 二进制 DoH 服务。
- **隐蔽入口与升级保留（推荐生产使用）**：直接在 Cloudflare Dashboard（Variables and Secrets）或通过 `wrangler secret put` 配置自定义 `ENTRANCE`（及 `DISABLE_GROUPS` 等变量）；得益于 `wrangler.jsonc` 的 `"keep_vars": true`，后续同步上游代码或执行 `wrangler deploy` 升级时**不会覆盖或清空**你在后台配置的变量。一旦配置合法自定义路径，`/dns-query` 将严格返回静态 `404.html`。
- **非法值 Fail-Closed**：若将 `ENTRANCE` 配置为非空非法值（如 `/`、包含 `..`/`//`/查询串/空格等），Worker 将 **fail-closed** 对包括 `/dns-query` 在内的所有动态路径返回静态 `404.html`。

```bash
# 1. 登录 Wrangler
npx wrangler login

# 2. （可选但推荐）设置你的私有 DoH 入口路径以隐藏 /dns-query
npx wrangler secret put ENTRANCE
# 例如输入: /my-secret-doh

# 3. 部署 Worker 与 public/ 静态伪装资源（predeploy 会自动构建工作区子包）
npm run deploy
```

> [!IMPORTANT]
> `normalizeEntrance` 对未配置或纯空白值返回 `/dns-query`，对其余非空值仅允许包含 `[A-Za-z0-9._~-/]` 且非 `/`、不含 `..` / `.` 路径段与 `//` 的路径（自动补全前导 `/` 并去除尾部单 `/`）。若生产环境将 `ENTRANCE` 配成非法非空值，Worker 将 **fail-closed** 对全站动态路径（含 `/dns-query`）返回静态 `404.html`，绝不会因配错秘密路径而意外暴露 `/dns-query`。

## 路由与调用

### 端点映射规则

| 请求情形 | HTTP 响应行为 |
| --- | --- |
| 命中 `public/` 静态资源（`GET /`、`/style.css`、`/robots.txt` 等） | 由 Cloudflare Static Assets 直接响应（`200 OK`，不触发 Worker） |
| `ENTRANCE` 未配置或为空白 | 默认挂载于 `/dns-query`，其余非静态路径返回静态 `404.html` |
| `ENTRANCE` 配置为非空非法值 | 所有到达 Worker 的请求（含 `/dns-query`）fail-closed 返回静态 `404.html`（`404`） |
| `ENTRANCE` 配置为自定义合法路径后访问非 `ENTRANCE` 的任意路径（含 `/dns-query`、`/health`、`/<ENTRANCE>/health`） | 返回静态 `404.html`（`404`，与随机缺失路径字节级一致） |
| `ENTRANCE` 上发送非二进制探针（如 `?name=`、`OPTIONS`、缺少 `?dns=`、多参数、错误 `Content-Type`/`Accept`、坏 Base64url、`QR=1`、`QDCOUNT=0`） | 返回静态 `404.html`（`404`，与随机缺失路径字节级一致） |
| `ENTRANCE` 上发送合法 RFC 8484 二进制请求且满足 `CN` + 非 `CF_PASSTHROUGH_DOMAINS` + 非 `SPECIAL_DOMAINS` + `dns302` 未禁用 + `wire.byteLength <= 512` + 命中国内域名/中国顶级域 | 零上游子请求返回 HTTP `302`（空 body、`Location: https://223.5.5.5/dns-query?dns=<base64url>`、`Cache-Control: private, no-store`、`Referrer-Policy: no-referrer`、抗 HPACK/QPACK 霍夫曼压缩与动态表复用的 6-bit 随机等长 `X-Padding` 将 `huffman(Location) + huffman(X-Padding)` 精确对齐至 `468B` 整数倍，不含 `Content-Type`/CORS/调试头） |
| `ENTRANCE` 上发送其余合法 RFC 8484 二进制请求（`POST` `application/dns-message` 或 `GET`/`HEAD ?dns=<base64url>`） | 返回 HTTP `200 OK` + `application/dns-message`（含 DNS 协议错误码 `BADVERS`/`NOTIMP`/`FORMERR`/`REFUSED`/`SERVFAIL`） |

### 调用示例

**1. 使用 `curl` 发起 RFC 8484 `GET` / `POST` 二进制查询**

```bash
# 默认入口（未设置自定义 ENTRANCE 时）
curl -sS -D - -H "Accept: application/dns-message" \
  "https://your-domain.example/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" \
  -o response.bin

# 私有入口（设置 ENTRANCE=/my-secret-doh 后，/dns-query 会返回静态 404.html）
curl -sS -D - -H "Accept: application/dns-message" \
  "https://your-domain.example/my-secret-doh?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" \
  -o response.bin

# POST 二进制 DNS 报文查询（按实际 ENTRANCE 替换路径）
curl -sS -X POST \
  -H "Content-Type: application/dns-message" \
  -H "Accept: application/dns-message" \
  --data-binary @query.bin \
  "https://your-domain.example/my-secret-doh" \
  -o response.bin
```

**2. 在客户端或浏览器中配置安全 DNS**

将浏览器（Chrome / Edge / Firefox“基于 HTTPS 的 DNS”）或系统 DoH 客户端（仅支持标准 RFC 8484 二进制线格式）的自定义模板设置为：

```text
# 默认入口（未设置自定义 ENTRANCE 时）
https://your-domain.example/dns-query

# 自定义私有入口（设置 ENTRANCE=/my-secret-doh 后，末尾不要追加 /dns-query）
https://your-domain.example/my-secret-doh
```

## 配置与扩展

运行期上游、分流规则、超时与回退行为均以纯静态 TypeScript 定义在 [`src/config.ts`](./src/config.ts)，类型契约位于 [`src/types.ts`](./src/types.ts)。

### 运行时环境变量

可通过 `wrangler.jsonc` `vars`、`.dev.vars` 或 `wrangler secret put` 注入，无需重新构建即可覆盖运行行为：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `ENTRANCE` | `"/dns-query"` | DoH 二进制入口路径；未配置或空白时默认 `/dns-query`，配置自定义合法路径后隐藏 `/dns-query`，非空非法值全站 fail-closed 返回静态 `404.html` |
| `PRIMARY_UPSTREAM` | `https://dns.google/dns-query` | 覆盖主力上游端点（支持 `https://`、`tls://`、`dot://`、`tcp://`）；显式配置时 Meta 同步尊重该上游且不绕过 |
| `META_UPSTREAM` | `tls://8.8.8.8:853` | 覆盖 Meta 多区 ECS 探测上游端点（支持 `https://`、`tls://`、`dot://`、`tcp://`）；显式配置时禁用默认回退 HTTP 主力 |
| `DISABLE_GROUPS` | *空（全部启用）* | 逗号/空白分隔的禁用策略组列表（大小写不敏感，未知项静默忽略），提供 **8 个正交策略组** + 全量开关：6 个渠道组（`cf`/`cloudflare`、`cft`/`cloudfront`、`vrc`/`vercel`、`fastly`、`meta`、`google`）、1 个强指抢救组（`forced`/`forced-ech`，一键关闭整张第三方强指抢救表但保留原生 `CF_CIDRS`/`VRC_CIDRS` 与官方 `VERCEL_DOMAINS`）、1 个按国家/域名 `302` 直连组（`dns302`/`302`，关闭后回退标准上游代理）和 `all`/`*`（同时禁用全部 8 个策略组）。命中已禁用规则直接单次 Stage-1 原样透传，不做二次改写或多余回退 `A` 探测；即便关闭除 `dns302` 外的全部 7 个组，命中 `SPECIAL_DOMAINS` 的海外域名仍绝不 `302` |
| `ECS_OVERRIDE` | *空（使用 `CF-Connecting-IP`）* | ECS 隐私脱敏开关：`off`/`none`/`false`/`0` 完全省略 ECS；`auto`/`isp` 不读取真实 `CF-Connecting-IP`（含 IPv6），仅据 `request.cf`（`CN` + `asn`/`asOrganization` + `regionCode`）合成对应省市电信/联通/移动/教育网官方公网 Local DNS `/24` 替身（非 CN 或未识别省略 ECS）；显式公网 IPv4 或 CIDR（如 `221.12.1.0/24`）钳制至不大于 `/24` 网段基址；任何非空非法、私网、CGNAT、环回、文档保留或 IPv6 值均 **fail-closed** 视为 `off` |

### 自定义主备上游、优选域名与默认参数

`UPSTREAMS`、`PREFERRED_DOMAINS` 与 `DEFAULT_CONFIG` 同时支持 `https://` DoH、`tls://` / `dot://` DoT 与 `tcp://` DNS-over-TCP 端点：

```ts
export const UPSTREAMS: UpstreamsConfig = {
  primary: { name: 'google', url: 'https://dns.google/dns-query' },
  fallback: { name: 'quad9', url: 'https://dns12.quad9.net/dns-query' },
  meta: { name: 'google-dot', url: 'tls://8.8.8.8:853' },
  primaryGraceMs: 10,
  hardTimeoutMs: 2500,
};

export const PREFERRED_DOMAINS: PreferredDomainsConfig = {
  cf: 'cloudflare.182682.xyz',
  cft: 'worker.cloudfront.182682.xyz',
  vrc: 'worker.vercel.182682.xyz',
  fastly: DEFAULT_FASTLY_PREFERRED_DOMAIN, // 'worker.fastly.182682.xyz'
};

export const DEFAULT_CONFIG: WorkerConfig = {
  upstreams: UPSTREAMS,
  ecsPrefix4: 24,
  ecsPrefix6: 56,
  preferredTimeoutMs: 1500,
  probeTimeoutMs: 2500,
  allowPlaintextFallback: false,
  blockedCidrs: BLOCKED_CIDRS,
  specialDomains: SPECIAL_DOMAINS,
  metaEcsGroups: META_ECS_GROUPS,
  fastlyPopBases: DEFAULT_FASTLY_POP_BASES, // [0, 48, 80]
  preferredDomains: PREFERRED_DOMAINS,
};
```

> [!NOTE]
> - 将 `allowPlaintextFallback` 保持为 `false` 可在 CF/Meta/Vercel ECH 配置完全不可用时通过 `SERVFAIL(2)` 阻止浏览器降级为明文 SNI。
> - `preferredDomains.meta` 为可选扩展槽位：未设置时默认通过 `META_ECS_GROUPS`（`jp-iij`、`kr-kt`、`hk-hkt`、`us-sjc` 日 → 韩 → 港 → 美西；组对象声明 `v4: true, v6: true`，默认 `SPECIAL_DOMAINS` / `classify.ts` 设为 `v4Only: true` 即 4 路 `/24` ECS `A` 查询，Role ③ 仅用 `jp-iij` / `kr-kt` 2 路）向 `UPSTREAMS.meta`（`tls://8.8.8.8:853` 单连接 RFC 7766 DoT 管线化批处理，socket 全失败回退 HTTP 主力上游 + `p-limit(6)`）查询并按 `planMetaResolution` 四类角色收敛去重输出 `{ v4, v6: [], ttl: 1200 }`；设置后则切换为与 `cf`/`cft`/`vrc` 相同的优选域名通道并同样遵循 `v4Only`。
> - `metaProbeIps` 为可选扩展槽位：未设置时实时解析 `www.meta.com` `A` 记录作为 TLS 1.3 ECH 探测目标。

### 二次开发目录指南与渠道扩展

`src/` 按职责拆分为清晰的分层目录，二次开发时可直接定位到对应模块：

| 常见二开场景 | 对应文件 / 目录 | 说明 |
| --- | --- | --- |
| 改上游、超时、优选域名、Fastly POP 槽位与功能开关 | [`src/config.ts`](./src/config.ts) | 集中维护 `UPSTREAMS`、`DEFAULT_CONFIG`、`PREFERRED_DOMAINS`（含 `fastly: 'worker.fastly.182682.xyz'`）、`DEFAULT_FASTLY_POP_BASES`、`FASTLY_POP_CIDRS`、`parseDisabledGroups`、`applyEnvConfig` |
| 增删手写域名、强指抢救、扩展多国 `dns302` 或单改/新增服务商优化渠道（不会被 `npm run sync-data` 覆盖） | [`src/rules/`](./src/rules) | 垂直内聚 `index.ts`、`types.ts`、`preferred.ts`、`passthrough.ts`、`dns302.ts`、`forced-ech.ts`、`meta.ts`、`google.ts`、`fastly.ts`、`local-reserved.ts` |
| 自动同步的网段、Google 代理与默认 `dns302` 域名数据（勿直接手改） | [`src/data/`](./src/data) | 仅放 `scripts/sync-data.mjs` 离线生成文件：`cidrs.ts`、`google-proxy.ts`、`dns302-domains.ts` |
| 调整分类、特殊域名匹配或 CN 四步管线编排 | [`src/pipeline/`](./src/pipeline) | `index.ts`、`matcher.ts`、`classify.ts` |
| 调整 EDNS、ECS 覆写、ECH 获取、霍夫曼 `X-Padding` 或 DNS 线格式改写 | [`src/dns/`](./src/dns) | `edns.ts`、`ecs-override.ts`、`ech.ts`、`huffman-pad.ts`、`rewrite.ts` |
| 调整出站传输、并发限流与主备宽限竞速 | [`src/upstream/`](./src/upstream) | `index.ts`、`race.ts`、`doh-transport.ts`、`socket-transport.ts` |
| 调整 L1/L2 缓存与 CIDR 二分匹配 | [`src/infra/`](./src/infra) | `cache.ts`、`cidr.ts` |

**扩展多国/自定义 `dns302` `302` 重定向规则：**

[`src/rules/dns302.ts`](./src/rules/dns302.ts) 是区域中立的按国家/域名零子请求 `302` 分流模块，`DNS302_RULES` 默认仅内置 `CN` 规则（指向 `https://223.5.5.5/dns-query`）。二次开发时可直接追加其他国家/地区规则（或覆写 `config.dns302Rules`），`resolveDns302Target` 在 `if (!isCn)` 门控前按国家码 O(1) 判定，不匹配国家零额外开销：

```ts
export const DNS302_RULES: readonly Dns302Rule[] = [
  { countries: ['CN'], targetUrl: DEFAULT_DNS302_URL, match: isDns302Domain },
  {
    countries: ['JP'],
    targetUrl: 'https://dns.example-jp.invalid/dns-query',
    domains: ['jp', 'example.co.jp', '=exact.example.org'],
  },
];
```

**新增自定义优化渠道的 3 步法：**

1. 在 [`src/types.ts`](./src/types.ts) 的 `ServiceGroup` 联合类型中扩展渠道名（例如 `'akamai'`），并按需在 `PreferredDomainsConfig` / [`src/config.ts`](./src/config.ts) 中添加配置项。
2. 新建 `src/rules/<name>.ts` 实现并导出符合 `ProviderResolver` 签名的解析函数（如需 CIDR 分类，同步更新 [`src/pipeline/classify.ts`](./src/pipeline/classify.ts) 与 [`src/rules/types.ts`](./src/rules/types.ts) 的 `cidrsForGroup`）。
3. 在 [`src/rules/index.ts`](./src/rules/index.ts) 的 `PROVIDERS` 注册表及 `ALL_OPTIMIZABLE_GROUPS` 中挂载新渠道（TypeScript `satisfies Record<OptimizableGroup, ProviderResolver>` 会自动校验穷尽性）。

**二开局部快速测试：**

`test/` 已按领域拆分为 `test/config.test.mjs` 与 **9 个**端到端测试文件 `test/worker-{entrance,env-config,dns302,transport,ech,cdn,meta,google,fastly}.test.mjs`，迭代单一渠道时可直接单跑对应文件：

```bash
# 仅跑单个渠道或配置开关的端到端测试
node --test test/worker-fastly.test.mjs
node --test test/worker-meta.test.mjs
node --test test/worker-env-config.test.mjs

# 跑全部 Worker 端到端测试（含 test/config.test.mjs 仓库不变量测试）
npm run test:worker

# 跑全量验收（build + typecheck + test:rust + workspaces + test:worker）
npm test
```

### 离线更新网段与代理规则数据

当需要同步最新的 Loyalsoldier GeoIP 网段（Cloudflare / CloudFront / Meta / CN）、Cealing-Host Google 规则或 `Loyalsoldier/domain-list-custom` 国内域名列表（`release/cn.txt` + `.cn`/`.中国`/`.中國`/`.政务`/`.网络`/`.公司`）时，可手动运行同步脚本并提交更新后的 [`src/data/`](./src/data)：

```bash
# 直接联网同步并重编译区间常量
npm run sync-data

# 通过本地 HTTP/HTTPS 代理同步
npm run sync-data -- --proxy http://127.0.0.1:7889
```

> [!WARNING]
> **已知运行边界**：
> 1. **本地严格 DNSSEC 校验**：`CN` 管线改写 IP 或注入 ECH 参数会自动清除 `AD` 位并剥离对应 RRset 的 `RRSIG`；常规浏览器与系统解析器不受影响，但在本地开启强制 DNSSEC 签名验证的解析器会拒绝被改写的记录；非 `CN` 与未命中分流的透传请求保持上游原貌与原始 `DO` 语义。
> 2. **本地预览地区识别**：本地运行 `npm run dev` 时 `request.cf?.country` 默认为空（走非 `CN` 透传路径）；`test/worker-*.test.mjs` 通过 Miniflare 模拟 `cf.country === 'CN'` 完整覆盖了所有 `CN` 管线场景。此外，线上或测试调试时也可通过 `DISABLE_GROUPS` 动态关闭指定策略组（或 `forced` / `dns302` / `all`）以排查单组影响。
> 3. **Workers 并发连接配额**：Cloudflare Workers Free 计划限制单次请求同时维持最多 6 个出站连接。默认 Meta 多区 ECS 在 `v4Only: true` 下走 4 路（Role ③ 仅日/韩 2 路）并复用 `tls://8.8.8.8:853` 单连接 RFC 7766 DoT 管线化批处理；若回退至 DoH 上游或自定义开启双栈（`v4Only: false`，最多 8 路），则通过 `p-limit(6)` 滑动窗口并发（`META_MAX_CONCURRENT = 6`）将活跃连接严格控制在配额上限内。
> 4. **`dns302` 跨源重定向兼容性**：`dns302` 默认开启并向规则目标 DoH（默认 `CN` 为 `https://223.5.5.5/dns-query?dns=<base64url>`）返回 HTTP `302`。若客户端（如 Firefox TRR 或部分严格本地 DoH 代理）不支持跟随跨源 `302` 重定向，或希望 `g.cn` 等 `.cn` 域名走上游代理，可通过设置 `DISABLE_GROUPS="dns302"`（别名 `302`，或 `all`）关闭该策略组。

## 工作区子包

除顶层 Worker 外，本工作区的两个底层协议库均支持在 **Cloudflare Workers**、**Node.js**、**Bun**、**Deno** 与**浏览器**中独立使用：

### [`@superdoh/dns`](./packages/dns/README.md) — DNS for Humans

类 Python `requests` 风格的零网络 I/O（Sans-I/O）DNS 报文解析、DNSSEC 安全编辑与 DoH 服务端/客户端工具包：

```ts
import * as dns from '@superdoh/dns';

// 4 行完成 DoH 查询构建、发送与惰性线格式检视
const q = dns.query('cloudflare-ech.com', 'HTTPS', { id: 0x1234, clientIp: '203.0.113.8' });
const res = await fetch(dns.doh.request('https://dns.google/dns-query', q));
const pkt = dns.inspect(await dns.doh.read(res), q);
console.log(pkt.ok, pkt.ech, pkt.https().alpn);
```

### [`@superdoh/ech-probe`](./packages/ech-probe/README.md) — 轻量级 TLS 1.3 ECH 探测器

打包体积小于 25 KB 的零 PKI TLS 1.3 握手探测器（同时提供含完整 X.509 信任链校验的 `./verified` 子路径）：

```ts
import { probeEch } from '@superdoh/ech-probe';

const result = await probeEch({
  hostname: '163.70.151.35',
  serverName: 'www.meta.com',
  timeoutMs: 3000,
});
console.log(result.base64, result.configs);
```
