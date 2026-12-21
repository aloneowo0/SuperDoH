# `dns302` 通用多国可扩展零子请求 DoH `302` 重定向

Status: accepted

> 与 [ADR 0004](./0004-stealth-entrance-primary-fallback-cn-pipeline.md)、[ADR 0005](./0005-default-entrance-and-disabled-groups.md) 与 [ADR 0006](./0006-ech-negative-cache-cf-bypass-rotation-and-ecs-override.md) 的关系：保持 `CF_ALPN = ['h3', 'h2']`、`ECS_PREFIX4 = 24`、`ECS_PREFIX6 = 56`、`no_nodejs_compat`、零存储绑定与无环模块 DAG 不变，在管线前置阶段新增区域中立、支持按国家/地区扩展的 `dns302` 零子请求 `302` 重定向能力。

## 背景

部分访客（默认内置 `CN` 规则集）发起的大量查询属于本地主流域名或对应国家顶级域。经海外 Cloudflare Worker 代理至 Google/Quad9 并再次原样透传既增加上游子请求与 RTT 延迟，也无法利用客户端直连就近公共 DoH（默认 `CN` 目标为 `223.5.5.5`）获得最优运营商 CDN 调度；同时规则模块应保持区域中立与开放扩展，方便二开用户按任意 ISO 国家码追加自定义 `302` 分流规则。

## 决策

1. **离线数据源与紧凑表示（`scripts/sync-data.mjs`、`src/data/dns302-domains.ts`）**：
   - 使用 `Loyalsoldier/domain-list-custom` `release/cn.txt`（MIT 协议）作为默认 `dns302` 离线同步域名集，配合 6 个直连顶级域 `DNS302_DIRECT_TLDS`（`cn`, `xn--fiqs8s`, `xn--fiqz9s`, `xn--zfr164b`, `xn--io0a7i`, `xn--55qx5d`）。
   - 解析器 `extractDns302Domains` 执行严格安全清洗：跳过 `regexp:` / `keyword:` 及带 `@ads` / `@telemetry` / `@!cn` 属性的规则；仅保留无单标签 gTLD 误伤的多标签域名；排除落入海外多租户共享 CDN 根域（`cloudflare.net`, `cloudflare.com`, `akamaized.net`, `akamai.net`, `akadns.net`, `cloudfront.net`, `fastly.net`, `vercel.app`, `workers.dev`, `pages.dev`）的条目；执行父后缀折叠去重并剔除已被后缀覆盖的 `full:` 条目。
   - 生成产物使用单一换行分隔字符串常量 `DNS302_SUFFIX_BLOB`（而非 6,000+ 独立 JS 数组 AST 节点）以降低 V8 冷启动解析开销；`DNS302_DIRECT_TLDS` 与 `DNS302_EXACT_DOMAINS` 保持独立只读数组。

2. **多国可扩展规则结构、`O(labels)` 惰性匹配器与 `DISABLE_GROUPS` 第 8 组 `dns302`（`src/rules/dns302.ts`、`src/types.ts`、`src/config.ts`）**：
   - 在 `src/types.ts` 定义通用 `Dns302Rule` 接口（`countries`、`targetUrl`、可选 `domains` 与可选 `match` 谓词），`WorkerConfig` 提供 `dns302Url` 与 `dns302Rules`。
   - `src/rules/dns302.ts` 导出 `DEFAULT_DNS302_URL = 'https://223.5.5.5/dns-query'`、`isDns302Domain`、`DNS302_RULES`（默认含 `CN` 规则，二开可直接追加如 `JP`/`SG` 等其他国家规则）与 `resolveDns302Target`。
   - `resolveDns302Target` 先按大小写不敏感的国家码（或通配 `'*'`）做 O(1) 判定，国家不匹配立即返回 `null`，绝不触发 `DNS302_SUFFIX_BLOB` 集合的惰性初始化；国家匹配后再校验 `rule.match?.(qname)` 或 `rule.domains`（支持 `=exact` 精确匹配与标签边界后缀匹配）。若使用的是默认 `DNS302_RULES` 且 `config.dns302Url` 被显式覆写，则优先使用 `config.dns302Url`，否则返回 `rule.targetUrl`。
   - 不新增独立 `DNS302` 环境变量，运行时环境变量保持精简 5 项（`ENTRANCE`、`PRIMARY_UPSTREAM`、`META_UPSTREAM`、`DISABLE_GROUPS`、`ECS_OVERRIDE`）；将 `'dns302'` 作为第 8 个正交策略组纳入 `DisableableGroup` 与 `DISABLE_GROUPS`（默认启用，别名 `302`，并随 `all`/`*` 一并禁用）。

3. **流水线优先级与 HTTP `302` 响应边界（`src/pipeline/index.ts`、`src/entrance.ts`）**：
   - 将 `dns302` 检查提升到 `isLocalReservedDomain` 之后、`if (!isCn)` **之前**，使二开为任意国家添加的 `Dns302Rule` 均能直接生效；对默认规则而言，非 `CN` 访客在国家码比对阶段即零额外开销返回 `null`。
   - 严格按序执行：协议错 -> 本地保留域 `NXDOMAIN` -> `dns302` 未禁用且 `wire.byteLength <= 512` 且 `resolveDns302Target !== null` 且未命中 `CF_PASSTHROUGH_DOMAINS` 与 `SPECIAL_DOMAINS` 时返回 `stage: 'redirect'` -> 非 `CN` 透传 -> `CF_PASSTHROUGH_DOMAINS` 透传 -> `areAllGroupsDisabled` 透传 -> 后续四步管线。
   - 即使 `DISABLE_GROUPS="cf,cft,vrc,fastly,meta,google,forced"`（关闭除 `dns302` 以外的全部 7 个优化组），只要命中 `SPECIAL_DOMAINS`，绝不触发 `dns302`，杜绝敏感海外域名被泄露至第三方 DoH；而 `DISABLE_GROUPS="all"`（或 `"*"`）则会同时关闭 `dns302`，所有域名均走纯粹单次 Stage-1 透传。
   - 报文长度限制 `<= 512` 字节，防止超长 EDNS Padding 查询拼接超大 GET URL 触发上游 `414 URI Too Long`。
   - `createFinalDohResponse` 对 `stage === 'redirect'` 返回标准空体 HTTP `302`（`Location: <targetUrl>?dns=<base64url>`、`Cache-Control: private, no-store`、`Referrer-Policy: no-referrer`、由 `src/dns/huffman-pad.ts` 基于 RFC 7541 Appendix B 静态霍夫曼表与 16 个 6-bit 安全字符生成的随机 `X-Padding`，保底 `>= 16` 字符 / `64 bit` 熵以防 HPACK/QPACK 动态表复用并必触发 `H=1` 霍夫曼编码，将 `huffmanByteLength(Location) + huffmanByteLength(X-Padding)` 零误差对齐至 `468` 字节整数倍以抹平域名长度与压缩斜率侧信道），不附带 `Content-Type`、CORS 或任何内部/调试头；单行结构化日志仅输出 `stage: 'redirect', group: 'none', upstream: 'none', rcode: 0`，不含 `qname` 或客户端 IP。

## 影响与权衡

- **零子请求与多国可扩展**：命中规则的查询 0 上游子请求完成，由客户端直连对应目标 DoH 获取精确本地运营商调度结果；二开只需编辑 `DNS302_RULES`（或覆写 `config.dns302Rules`）即可支持任意国家/地区分流。
- **兼容性权衡**：部分不支持跨源 DoH `302` 重定向的客户端（如 Firefox TRR 或部分严格本地代理）可通过 `DISABLE_GROUPS="dns302"`（别名 `302`，或 `all`/`*`）无缝回退至标准上游代理模式。
- **`.cn` 行为变化**：如 `g.cn` 这类位于 `.cn` 顶级域且未列入 `SPECIAL_DOMAINS` 的域名在默认 `dns302` 规则启用时会被重定向至 `223.5.5.5`，通过 `DISABLE_GROUPS="dns302"` 关闭后恢复原先透传路径。
