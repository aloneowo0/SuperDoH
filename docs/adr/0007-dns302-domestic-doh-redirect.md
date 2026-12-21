# `DNS302` 国内域名零子请求 DoH `302` 重定向

Status: accepted

> 与 [ADR 0004](./0004-stealth-entrance-primary-fallback-cn-pipeline.md)、[ADR 0005](./0005-default-entrance-and-disabled-groups.md) 与 [ADR 0006](./0006-ech-negative-cache-cf-bypass-rotation-and-ecs-override.md) 的关系：保持 `CF_ALPN = ['h3', 'h2']`、`ECS_PREFIX4 = 24`、`ECS_PREFIX6 = 56`、`no_nodejs_compat`、零存储绑定与无环模块 DAG 不变，在 `CN` 管线入口新增零子请求国内域名直连分流。

## 背景

`CN` 访客发起的大量查询属于明确的中国大陆域名或 `.cn` 顶级域。经海外 Cloudflare Worker 代理至 Google/Quad9 并再次匹配 `CN_CIDRS` 原样透传既增加上游子请求与 RTT 延迟，也无法利用客户端直连国内公共 DoH（`223.5.5.5`）获得最优运营商 CDN 调度。

## 决策

1. **离线数据源与紧凑表示（`scripts/sync-data.mjs`、`src/data/cn-domains.ts`）**：
   - 使用 `Loyalsoldier/domain-list-custom` `release/cn.txt`（MIT 协议）作为核心国内域名库，配合 6 个中国直连顶级域 `CN_DIRECT_TLDS`（`cn`, `xn--fiqs8s`, `xn--fiqz9s`, `xn--zfr164b`, `xn--io0a7i`, `xn--55qx5d`）。
   - 解析器 `extractCnDomains` 执行严格安全清洗：跳过 `regexp:` / `keyword:` 及带 `@ads` / `@telemetry` / `@!cn` 属性的规则；仅保留无单标签 gTLD 误伤的多标签域名；排除落入海外多租户共享 CDN 根域（`cloudflare.net`, `cloudflare.com`, `akamaized.net`, `akamai.net`, `akadns.net`, `cloudfront.net`, `fastly.net`, `vercel.app`, `workers.dev`, `pages.dev`）的条目；执行父后缀折叠去重并剔除已被后缀覆盖的 `full:` 条目。
   - 生成产物使用单一换行分隔字符串常量 `CN_SUFFIX_BLOB`（而非 6,000+ 独立 JS 数组 AST 节点）以降低 V8 冷启动解析开销；`CN_DIRECT_TLDS` 与 `CN_EXACT_DOMAINS` 保持独立只读数组。

2. **O(labels) 惰性匹配器与 `DISABLE_GROUPS` 第 8 组 `dns302`（`src/rules/cn-redirect.ts`、`src/types.ts`、`src/config.ts`）**：
   - `isCnRedirectDomain` 先做 `.cn` 及中国 IDN TLD（含 Unicode 与 Punycode）的 O(1) 快路径判定，无需初始化 `CN_SUFFIX_BLOB` 集合；仅当非直连 TLD 查询到达时惰性构建 `Set<string>` 并沿标签逐级查表。
   - 不新增独立 `DNS302` 环境变量，运行时环境变量保持精简 5 项（`ENTRANCE`、`PRIMARY_UPSTREAM`、`META_UPSTREAM`、`DISABLE_GROUPS`、`ECS_OVERRIDE`）；改为将 `'dns302'` 作为第 8 个正交策略组纳入 `DisableableGroup` 与 `DISABLE_GROUPS`（默认启用，别名 `302`/`cn302`，并随 `all`/`*` 一并禁用）。
   - `DEFAULT_CONFIG.cnRedirectUrl = 'https://223.5.5.5/dns-query'`；`DISABLE_GROUPS` 经 `parseDisabledGroups` 解析并纳入 `applyEnvConfig` `WeakMap` 记忆化缓存键。

3. **流水线优先级与 HTTP `302` 响应边界（`src/pipeline/index.ts`、`src/entrance.ts`）**：
   - 严格按序执行：协议错 -> 本地保留域 `NXDOMAIN` -> 非 `CN` 透传 -> `CF_PASSTHROUGH_DOMAINS` 透传 -> `rawSpecialHit === null` 且 `!(config.disabledGroups?.has('dns302') ?? false)` 且 `wire.byteLength <= 512` 且命中 `isCnRedirectDomain` 时返回 `stage: 'redirect'` -> `areAllGroupsDisabled` 透传 -> 后续四步管线。
   - 即使 `DISABLE_GROUPS="cf,cft,vrc,fastly,meta,google,forced"`（关闭除 `dns302` 以外的全部 7 个优化组），只要命中 `SPECIAL_DOMAINS`，绝不触发 `DNS302`，杜绝敏感海外域名被泄露至国内 DNS；而 `DISABLE_GROUPS="all"`（或 `"*"`）则会同时关闭 `dns302`，所有域名均走纯粹单次 Stage-1 透传。
   - 报文长度限制 `<= 512` 字节，防止超长 EDNS Padding 查询拼接超大 GET URL 触发上游 `414 URI Too Long`。
   - `createFinalDohResponse` 对 `stage === 'redirect'` 返回标准空体 HTTP `302`（`Location: https://223.5.5.5/dns-query?dns=<base64url>`、`Cache-Control: private, no-store`、`Referrer-Policy: no-referrer`、由 `src/dns/huffman-pad.ts` 基于 RFC 7541 Appendix B 静态霍夫曼表与 16 个 6-bit 安全字符生成的随机 `X-Padding`，保底 `>= 16` 字符 / `64 bit` 熵以防 HPACK/QPACK 动态表复用并必触发 `H=1` 霍夫曼编码，将 `huffmanByteLength(Location) + huffmanByteLength(X-Padding)` 零误差对齐至 `468` 字节整数倍以抹平域名长度与压缩斜率侧信道），不附带 `Content-Type`、CORS 或任何内部/调试头；单行结构化日志仅输出 `stage: 'redirect', group: 'none', upstream: 'none', rcode: 0`，不含 `qname` 或客户端 IP。

## 影响与权衡

- **零子请求与更低延迟**：命中列表的国内域名查询 0 上游子请求完成，由客户端直连 `223.5.5.5` 获取精确本地运营商调度结果。
- **兼容性权衡**：部分不支持跨源 DoH `302` 重定向的客户端（如 Firefox TRR 或部分严格本地代理）可通过 `DISABLE_GROUPS="dns302"`（别名 `302` / `cn302`，或 `all`/`*`）无缝回退至标准上游代理模式。
- **`.cn` 行为变化**：如 `g.cn` 这类位于 `.cn` 顶级域且未列入 `SPECIAL_DOMAINS` 的域名在 `dns302` 默认启用时会被重定向至 `223.5.5.5`，通过 `DISABLE_GROUPS="dns302"` 关闭后恢复原先透传路径。
