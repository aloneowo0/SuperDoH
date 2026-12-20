# 默认 `/dns-query` 入口回退与 `DISABLE_GROUPS` 运行时策略组开关

Status: accepted

> 与 [ADR 0004](./0004-stealth-entrance-primary-fallback-cn-pipeline.md) 的关系：延续静态资产伪装、严格二进制 RFC 8484 DoH、主备 10 ms 宽限竞速与 `CN` 四步优化管线，仅作以下两项修订与扩展：
> 1. **修订 ADR 0004 §1 中的 `ENTRANCE` 空值策略**：未配置或空白 `ENTRANCE` 时默认回退至标准路径 `/dns-query`（`DEFAULT_ENTRANCE`），同时从 `wrangler.jsonc` 中移除默认 `vars` 并启用 `"keep_vars": true`，消除公开配置中的个人路径硬编码并确保升级部署不覆盖 Dashboard 环境变量。
> 2. **新增运行时策略组开关 `DISABLE_GROUPS`**：支持通过环境变量按组或 `all` 动态禁用特定 `CN` 优化策略组并无损退回 Stage-1 原样透传。
>
> 注：本文最初定义的 7 个 `DISABLE_GROUPS` 策略组已由 [ADR 0007](./0007-dns302-domestic-doh-redirect.md) 扩展为 8 个正交策略组（新增第 8 组 `dns302`，别名 `302` / `cn302`，并随 `all` / `*` 一并禁用）。

## 背景

1. **开箱体验与公开仓库卫生**：ADR 0004 将未设置 `ENTRANCE` 锁死为全站 `404.html`，同时仓库默认 `wrangler.jsonc` 提交了个人路径 `"/aloneowo"`。对于直接部署或二次开发的 users，前者导致未额外配变量时不可用，后者将维护者个人路径暴露在仓库默认配置中。
2. **细粒度运行时降级与排障**：当某一上游优化策略（例如 Meta 多区 ECS 探测或 Google/YouTube 代理通道）在特定网络环境下需要临时关闭或对照排查时，此前只能修改源码并重新构建部署。

## 决策

1. **`ENTRANCE` 默认 `/dns-query` + 双重安全边界（`src/entrance.ts`、`wrangler.jsonc`）**：
   - 导出常量 `DEFAULT_ENTRANCE = '/dns-query'`。
   - 当 `raw` 为 `undefined`、空串 `''` 或纯空白时，`normalizeEntrance(raw)` 返回 `DEFAULT_ENTRANCE`。
   - **边界 ①（自定义路径完全隐藏默认入口）**：显式配置合法自定义路径（如 `ENTRANCE="/my-secret"`）时，仅该规范化路径响应 DoH，访问 `/dns-query` 走 `pathname !== entrance` 分支返回与随机缺失路径字节级一致的静态 `404.html`。
   - **边界 ②（非空非法值 Fail-Closed）**：显式配置 `'/'`、包含 `//`、`.` / `..` 路径段、查询串/片段或非法字符的非空 `ENTRANCE` 时，一律返回 `null` 并使包括 `/dns-query` 在内的全站动态路径返回静态 `404.html`，避免配错秘密路径时意外暴露 `/dns-query`。
   - 从 `wrangler.jsonc` 中移除默认 `vars` 字段，并显式启用 `"keep_vars": true`，使重新部署或拉取上游升级时保留用户在 Cloudflare Dashboard 中配置的环境变量。

2. **`DISABLE_GROUPS` 运行时策略组禁用开关（`src/types.ts`、`src/rules/forced-ech.ts`、`src/pipeline/matcher.ts`、`src/config.ts`、`src/pipeline/index.ts`）**：
   - 支持以逗号或空白分隔的环境变量 `DISABLE_GROUPS`（大小写不敏感，未知 token 静默忽略），提供 **7 个对称正交的策略组** + 全量开关：
     - 6 个渠道策略组：`cf`/`cloudflare`、`cft`/`cloudfront`、`vrc`/`vercel`、`fastly`、`meta`、`google`；
     - 1 个强指抢救策略组：`forced`/`forced-ech`（一键关闭 `src/rules/forced-ech.ts` 整张第三方强指抢救表：`X_DOMAINS`、`TWITTER_MEDIA_DOMAINS`、`PIXIV_DOMAINS`、`FORCED_CF_DOMAINS`、`FORCED_VRC_DOMAINS`，保留原生 `CF_CIDRS`/`VRC_CIDRS` 与官方 `VERCEL_DOMAINS` 平台域名）；
     - 全量开关：`all`/`*`（同时加入全部 6 个渠道策略组及 `forced`）。
   - 在 `src/config.ts` 新增 `parseDisabledGroups` 与 `applyEnvConfig`（保留 `applyEnvUpstreams` 向后兼容别名），统一合并 `PRIMARY_UPSTREAM`、`META_UPSTREAM` 与 `DISABLE_GROUPS`（编程式 `config.disabledGroups` 与环境变量取并集），并通过 `WeakMap<WorkerConfig, Map<string, WorkerConfig>>`（内层上限 16 条）在 Isolate 内记忆化缓存，常规请求零额外对象分配。
   - 在 `src/pipeline/index.ts` 中确保三道保护：
     - **全组禁用快捷通道**：`areAllGroupsDisabled` 显式校验 6 个核心 `ServiceGroup`（`ALL_OPTIMIZABLE_GROUPS`）是否全部被禁用（而非仅判断集合大小），全禁用时直接走顶部标准 Stage-1 透传分支（零分类、零回退 `A` 探测）。
     - **特殊域名与强指抢救策略组直通**：当 `rawSpecialHit !== null && isSpecialHitDisabled(rawSpecialHit, config)`（`isGroupDisabled(hit.group, config) || (hit.forced === true && config.disabledGroups?.has('forced'))`）时，直接执行单次 Stage-1 查询并立即原样透传返回，确保：① `DISABLE_GROUPS="forced"` 时整张强指抢救表（即便 Stage-1 IP 落入 `FASTLY_CIDRS`/`CF_CIDRS`）不做二次改写；② `DISABLE_GROUPS="meta"`/`"google"` 时不触发 0-Stage-1 短路、GGC 合成或多余回退 `A` 探测；③ 未列名的原生 `CF_CIDRS` 与 `VERCEL_DOMAINS` 网站依然正常运行。
     - **分类缓存与生效解耦**：Stage-1 / ECH `publicName` 分类结果仍按真实类别写入缓存（避免跨请求污染为 `'none'`），仅在赋值给当前请求时通过 `decodeEffectiveKind` 钳制为 `'none'`；`HTTPS(65)` 仅凭 ECH `publicName` 已识别出被禁用组时直接落入 Step 4 原样透传，不触发无谓回退 `A` 探测。

## 影响与权衡

- **默认可部署性与隐私安全兼顾**：新部署开箱即可通过 `/dns-query` 工作，且仓库不再携带个人入口路径；需要隐蔽部署时只需通过 Secret 或 `vars.ENTRANCE` 配置私有路径即可立即完全隐藏 `/dns-query`，且配错值仍 fail-closed。
- **无损回退与零缓存污染**：通过环境变量即可秒级关闭单个或全部 `CN` 优化策略组，且保留原始分类缓存语义与上游 TTL 透传。
- **垂直内聚的 `src/rules/` 与严格无环 DAG**：移除 `src/providers/` 并将各渠道优化实现合并进 `src/rules/`（`index.ts`、`types.ts`、`preferred.ts`、`forced-ech.ts`、`meta.ts`、`google.ts`、`fastly.ts`、`local-reserved.ts`），同时将底层默认常量下沉到 `src/dns/edns.ts`、`src/upstream/race.ts`、`src/rules/fastly.ts` 与 `src/rules/meta.ts`，确保 `src/config.ts` 只向上汇总和 re-export（仅 `src/index.ts` 导入 `src/config.ts`），彻底杜绝 ESM 循环依赖与 TDZ 风险。
- **Fastly 动态 `/22` POP 与 8 文件端到端验证**：Fastly 渠道（`src/rules/fastly.ts`）通过 `worker.fastly.182682.xyz` + 客户端 `/24` ECS + `FASTLY_POP_CIDRS` 官方 `/22` 白名单校验动态合成 `(s = c & 3, y = d)` 10-bit 证书槽位（3m–30m / 4h SWR，异常/污染/置空时无缝回退静态 `167.82.{0,48,80}` 基址）；上述默认 `/dns-query` 入口、`DISABLE_GROUPS` 与各渠道行为由 `test/config.test.mjs` 及 8 个 `test/worker-{entrance,env-config,transport,ech,cdn,meta,google,fastly}.test.mjs` 端到端测试文件共同锁定。
