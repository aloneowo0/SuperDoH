# 纯 API 单路径路由、双路调度与声明式 ServiceProfile 重构

Status: accepted

> 与 [ADR 0001](./0001-worker-architecture.md) 的关系：保留 ADR 0001 的三项核心基础（零 `nodejs_compat` 消费 `@superdoh/dns` 与 `@superdoh/ech-probe`、单次读取零 `Response.clone()` 热路径、动态 TLS 1.3 ECH 探测），并**修订/替代**其中两处实现决策：
> 1. 以离线预编译静态区间常量（`src/data/cidrs.ts`）+ 二分查找（`src/cidr.ts`）替代运行期首次查询才执行的 `LazyCidrMatcher`；
> 2. 以统一最大 2 路并发的 `queryDualPath` 调度器（`src/upstream.ts`）替代原 `concurrentAll` + `autoConcurrency` 多路并发配置。

## 背景

SuperDoH v1 根 Worker 在演进过程中积累了较多面向公开多租户展示与构建期动态拉取的复杂度：包含内置中英文前端与配置向导（`frontend/*`、`src/homepage.ts`）、基于 `ENTRANCE` + `PROXY` 的网站反代伪装（`src/camouflage.ts`）、`/config.json` 与 `/<provider>/dns-query` 暴露面、逐请求构造 JSON 的自定义日志器（`src/logger.ts` + `X-DoH-Request-ID`）、分散在多处的 5 套 `fetch + AbortController` 循环、硬编码在核心引擎中的 `CF`/`CFT`/`VRC`/`META`/`GOOGLE` 分支，以及依赖 `superdoh.config.js` + `scripts/build-config.mjs` 的构建期联网代码生成流程。

为将其精简为稳定优先、可零配置部署于 Cloudflare Workers（如自定义域名 `h.mk01.top`）的个人自用纯 API DoH Worker 样板，需要收口暴露面、消除运行期与构建期隐式开销，并将路由/分流规则重构为可组合的声明式数据模型。

## 决策

1. **纯 API 单路径 `ENTRANCE` 路由与原生 `observability`**：
   - 彻底移除 `frontend/*`、`src/homepage.ts`、`PROXY` 反向代理、`/config.json` 与 `/<provider>/dns-query`。
   - 实行单一路径契约：未设置 `ENTRANCE` 时仅暴露 `/dns-query` 与 `/health`；设置 `ENTRANCE` 时将 DoH 直接挂载于 `/<ENTRANCE>`（不再拼接 `/dns-query`），健康检查挂载于 `/<ENTRANCE>/health`。`normalizeEntrance` 对非空非法值采用 **fail-closed** 策略返回 `null` 并全站返回 `404`，绝不静默降级暴露 `/dns-query`。
   - 移除自定义 `src/logger.ts` 与 `X-DoH-Request-ID` 响应头，改由 `wrangler.jsonc` 原生 `observability`（`enabled: true, head_sampling_rate: 1`）承接请求级观测，源码仅在真实错误或降级回退时输出精简 `console.warn` / `console.error`。

2. **全 Worker 统一的多传输双路轻量上游调度器（`src/upstream.ts`）**：
   - 将所有上游 DNS 请求统一收口至 `queryDualPath`，同时支持 `https://`（DoH `fetch`）、`tls://` / `dot://`（DoT，`cloudflare:sockets` `secureTransport: 'on'` + `@superdoh/dns/tcp`）与 `tcp://`（DNS-over-TCP，`secureTransport: 'off'`），默认最多并发 **2 路**，内置默认配置采用 DoH 双上游（`google` `https://dns.google/dns-query` `ecs: true` + `opendns` `https://dns.opendns.com/dns-query` `ecs: false`，充分利用 Workers 出站 HTTP/1.1 Keep-Alive 连接池）。
   - 保留 `ecsProtectMs`（默认 `60ms`）ECS 优先保护窗：窗口期内 `ecs: true` 上游正向应答零延迟直接胜出，暂存 `ecs: false` 上游的早期正向应答并在 ECS 路径失败或保护窗届满时立即放行。一旦选定胜出者或窗口结束，立即同步 `abort()` 另一路控制器（取消未读响应流或关闭在途 TCP/TLS 套接字）并清理定时器，避免无谓消耗 Cloudflare Workers Free 计划的 6 并发出站连接配额。

3. **声明式 `ServiceProfile` 策略表与 `HTTPS(65)` 地址提示快捷匹配**：
   - 用 `src/config.ts` 中的有序 `SERVICE_PROFILES` 表替代核心引擎内的硬编码服务商判断；`src/profile.ts` 与 `src/ech.ts` 仅根据 `regions`（默认 `['CN']`）、`match`（`domains` / `cidrs`）、`blockIpv6`、`address`（`preferred` 或 `static` `prepend`/`merge-cidr`/`replace`）与 `ech`（`dns` 或 `tls-probe`）执行通用解释。
   - 针对 `HTTPS(65)` ECH 注入，采用三步无冗余分级判定：先匹配 `match.domains`（0 额外查询），再检查上游 `HTTPS` 应答自带的 `ipv4hint` / `ipv6hint`（0 额外查询），仅当两者均未覆盖时才触发带 256 项 LRU + 单飞合并的轻量 `A` 记录探测。

4. **纯静态 TypeScript 配置与按需离线预编译数据链路**：
   - 移除 `superdoh.config.js`、`scripts/build-config.mjs` 与 `src/generated/*`，改为由 `src/config.ts` 直接静态导入类型完备的 `src/data/cidrs.ts` 与 `src/data/google-proxy.ts`。
   - 新增独立按需脚本 `scripts/sync-data.mjs`（`npm run sync-data`，支持 `--proxy` 经 `node:http` `CONNECT` 隧道走本地代理并处理重定向），在离线阶段直接完成 CIDR 合并、排序与十六进制 `Uint32Array` / `BigInt` 区间编译落盘并提交至仓库，确保 `npm run build`、`wrangler dev`、`wrangler deploy` 与 `npm test` 全程零联网请求、零代码生成。

## 备选方案

- **保留运行时 `superdoh.config.js` + 构建期代码生成**：在 Cloudflare Workers Builds 或本地 `wrangler dev` 中容易因远程 GeoIP/GitLab 网络波动导致构建失败，且引入不必要的构建脚本耦合；放弃该方案，改为静态 TypeScript 配置 + 仓库提交预编译 `src/data/`。
- **保留 `LazyCidrMatcher` 在 Worker 冷启动后首次请求编译 CIDR 字符串**：虽然冷启动为 0 ms，但首包请求仍需解析数千条文本 CIDR；改为离线脚本直接输出 `Uint32Array` 与 `BigInt` 字面量，既保持 0 ms 冷启动，又消除首次请求时的 CPU 与内存分配峰值。
- **多路全量竞速（`autoConcurrency = 6`）**：在 `HTTPS(65)` 探测或优选域名二次解析时极易触及 Workers Free 计划 6 并发出站连接上限；收口为最大 2 路并发后，单次客户端请求最坏并发出站数大幅降低且尾延迟更可控。

## 影响与权衡

- **静态配置边界**：修改上游列表或 `ServiceProfile` 规则需编辑 `src/config.ts` 并重新部署，换取了完整 TypeScript 类型检查、Tree-shaking 友好性以及零运行时/构建期不确定性；路径访问隔离仍可通过环境变量 `ENTRANCE` 动态调整。
- **精简默认规则集**：`src/data/cidrs.ts` 仅包含当前 `SERVICE_PROFILES` 实际消费的网段（`CF`、`CFT`、`META`、`VRC`），移除了未使用的第三方 CIDR 集合与 `cn.txt`（区域激活完全依托 `request.cf.country`），显著缩小脚本体积与运行期内存占用。
