# ECH 失败负缓存、Cloudflare 隧道/WARP 豁免、优选池一致性轮换与 `ECS_OVERRIDE` 隐私脱敏

Status: accepted

> 与 [ADR 0004](./0004-stealth-entrance-primary-fallback-cn-pipeline.md) 和 [ADR 0005](./0005-default-entrance-and-disabled-groups.md) 的关系：保持既有 `CF_ALPN = ['h3', 'h2']`、`ECS_PREFIX4 = 24`、`ECS_PREFIX6 = 56`、`no_nodejs_compat` 与无环 DAG 约束不变，新增四项正交的性能与隐私加固能力。

## 背景

1. **ECH 探测/获取失败雪崩**：当 `cloudflare-ech.com`、`www.meta.com` 或 `vercel-ech.com` 瞬时不可达或 TLS 探测失败时，冷未命中或 SWR 陈旧期内的并发请求会反复发起上游 DNS / TLS socket 探测，放大延迟与连接消耗。
2. **Cloudflare 非 Web 隧道与 WARP 基础设施域名**：`cloudflared`（7844 端口）与 WARP 客户端连接域名若在 `CN` 管线中被识别为 `CF_CIDRS` 并改写至 Web 优选 IP 或注入 ECH，会破坏非 Web 控制面/隧道连通性；而 `*.cfargotunnel.com` 作为普通 Web 站点的 CNAME 目标，仍应保持优化。
3. **优选域名多 IP 池负载倾斜与重试粘滞**：优选域名返回多个 IP 时，固定顺序会导致所有域名集中在池首节点且单点失效后重试仍命中同一个首地址；同时若独立随机打乱，又会导致同域名并发 `A`/`AAAA`/`HTTPS(65)` 的首选 IP 顺序不一致。
4. **客户端真实子网隐私暴露**：部分部署场景希望不向第三方上游 DNS 与优选域名透传客户端真实 `CF-Connecting-IP`（特别是 IPv6 `/56` 子网），或仅透传运营商/省份级公网 Local DNS 替身 `/24`。

## 决策

1. **ECH 探测/获取失败短暂负缓存（`src/infra/cache.ts`、`src/dns/ech.ts`）**：
   - 在 `GetOrLoadCachedOptions<T>` 新增可选 `negativeTtlMs?: number | undefined`。
   - `src/infra/cache.ts` 维护有界 L1 负缓存 `negativeCache = new QuickLRU<string, number>({ maxSize: 256 })`（值为 `Date.now() + negativeTtlMs`），`writeCached` 写入正向缓存时执行 `negativeCache.delete(fullKey)`。
   - **SWR 陈旧命中分支**：始终立即返回已有陈旧正向缓存，仅当 `!inNegativeCooldown` 时触发后台 `waitUntil(runLoad())`；若失败或返回 `null` 且 `negativeTtlMs > 0`，记录负缓存冷却以节流重试风暴。
   - **冷未命中分支**：若处于冷却窗内直接 `0 ms` 返回 `null`；否则等待单飞 `runLoad()`，失败且 `fallback === null` 时在 `negativeTtlMs > 0` 下写入负缓存。
   - `src/dns/ech.ts` 导出 `ECH_NEGATIVE_TTL_MS = 20_000` 并在 `getEchConfig` 中启用。

2. **Cloudflare 非 Web 隧道与 WARP 基础设施域名豁免（`src/rules/passthrough.ts`、`src/types.ts`、`src/config.ts`、`src/pipeline/index.ts`）**：
   - 定义并从 `src/config.ts` re-export `CF_PASSTHROUGH_DOMAINS = ['argotunnel.com', 'cftunnel.com', 'cloudflareclient.com']`（**刻意排除** `cfargotunnel.com`）。
   - 不加入 `SPECIAL_DOMAINS`；在 `WorkerConfig` 新增可选 `passthroughDomains`（默认 `CF_PASSTHROUGH_DOMAINS`），由 `WeakMap` 预编译 `O(1)` 标签遍历匹配器 `isPassthroughDomain(qname, domains)`（大小写不敏感、忽略末尾点）。
   - 在 `resolveDohFlow` 的 `isCn` 判定之后、进入 `SPECIAL_DOMAINS` 与 Stage-1 分类之前执行直通：单次 `runStage1Query` 并原样返回 `stage: 'passthrough', group: 'none'`（保留原始 IP 与 TTL，不注入 ECH、不写分类缓存）。

3. **优选域名多 IP 池无状态确定性轮换（`src/rules/preferred.ts`）**：
   - 仅在 `resolvePreferredDomain`（`cf` / `cft` / `vrc`）拿到有效 `AddressSet` 且 `v4.length > 1` 或 `v6.length > 1` 时，按 `offset = (fnv1a32(normalizeDomainName(ctx.qname)) + Math.floor(Date.now() / 10_000)) >>> 0` 对副本切片循环左移（`length <= 1` 零分配原样返回，**不修改缓存原数组**，也不影响 `google`、`meta`、`fastly`）。
   - 同一 10 秒时间桶内同域并发 `A`/`AAAA`/`HTTPS(65)` 拿到完全一致的首选 IP 顺序；不同域名自动打散；间隔 10 秒重试自动避开排第一的异常节点。

4. **ECS 隐私脱敏环境变量 `ECS_OVERRIDE`（`src/dns/ecs-override.ts`、`src/types.ts`、`src/config.ts`、`src/index.ts`）**：
   - 保持 `ECS_PREFIX4 = 24` 与 `ECS_PREFIX6 = 56` 默认常量不变。
   - `parseEcsOverride(raw)`：空/未设置返回 `undefined`（保留默认 `CF-Connecting-IP`）；`off`/`none`/`false`/`0` 返回 `{ mode: 'off' }`；`auto`/`isp` 返回 `{ mode: 'auto' }`；显式公网单播 IPv4 或 IPv4 CIDR 钳制至至多 `/24` 并规范化为网段基址（`/0` 视为 `off`）；**隐私 Fail-Closed**：任何其他非空非法、私网、CGNAT、环回、文档保留段或 IPv6 字符串一律返回 `{ mode: 'off' }`。
   - `resolveEffectiveClientIp(rawClientIp, cfInfo, ecsOverride)` 在 `src/index.ts` 入口处统一收口：`'auto'` 模式完全不读取 `rawClientIp`，仅当 `cfInfo.country === 'CN'` 时按 `asn`（优先）与 `asOrganization` 关键词识别电信/联通/移动/教育网，并依 `(carrier, regionCode)` 映射到真实省市运营商官方公网 Local DNS `/24` 基址（`CN_CARRIER_ECS_TABLE`，均经单测校验 `ip.isPublic === true` 且不在 `BLOCKED_CIDRS` 内）；非 `CN` 或未识别时返回 `null`。客户端显式 `/0` opt-out 依然优先。
   - `applyEnvConfig` 将 `env?.ECS_OVERRIDE` 纳入缓存键与合并逻辑，支持环境变量覆盖编程式 `config.ecsOverride`。

## 影响与权衡

- **稳定性与防风暴**：ECH 故障窗口内由 20s 有界负缓存吸收重复探测，SWR 陈旧期内维持已有 ECH 可用性不退化；优选多 IP 池通过无状态轮换提升容错同时保持并发记录一致性。
- **隐私 Fail-Closed**：`ECS_OVERRIDE` 拼写错误或非公网值不会静默泄露客户端真实 IP；`'auto'` 模式可避免 IPv6 连入场景下暴露真实前缀，同时保留国内分省/分运营商 CDN 调度精度。
- **依赖边界清晰**：新增 `src/rules/passthrough.ts` 与 `src/dns/ecs-override.ts` 均为纯底层模块，不反向依赖 `src/config.ts`，严格保持无环 DAG 与零 `nodejs_compat`。
