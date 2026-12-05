# SuperDoH

运行于 Cloudflare Workers（`workerd`，无需 `nodejs_compat`）的精简纯 API DNS over HTTPS（DoH）代理服务与 TypeScript 工作区，底层基于 [`@superdoh/dns`](./packages/dns/README.md) 与 [`@superdoh/ech-probe`](./packages/ech-probe/README.md) 构建，默认面向自用生产部署（如自定义域名 `h.mk01.top`）及 Workers 最佳实践样板。

## 核心特性

- **极简纯 API 与单路径路由**：无前端页面、无网站反代、无运行期配置生成器。
  - 未设置 `ENTRANCE` 时，仅响应 `/dns-query`（DoH）与 `/health`（运行状态 JSON）。
  - 设置 `ENTRANCE`（如 `s3cr3t` 或 `/s3cr3t`）时，DoH 直接挂载于 `/<ENTRANCE>`（不拼接 `/dns-query`），健康检查挂载于 `/<ENTRANCE>/health`；校验失败时采用 **fail-closed** 策略全部返回 `404`，其余未匹配路径零开销直接返回 `404`。
  - 通过 `wrangler.jsonc` 原生 `observability`（`enabled: true`）进行请求观测，代码中仅在真实异常或降级路径输出精简 `console.warn` / `console.error`，不分配逐请求日志对象。
- **统一多传输双路上游调度器（`src/upstream.ts`）**：
  - 全项目唯一的上游 DNS 传输调度原语（`queryDualPath`），原生支持 **DoH（`https://`）**、**DoT（`tls://` / `dot://`，默认端口 `853`）** 与 **DNS-over-TCP（`tcp://`，默认端口 `53`）**，流式传输底层基于 `@superdoh/dns/tcp`（RFC 1035 双字节长度前缀分片/粘包状态机）与 `cloudflare:sockets` 实现。
  - 每次查询默认最多并发 **2 路**，内置默认采用 DoH 双上游（主力支持 ECS 的 `google` `https://dns.google/dns-query` + 无 ECS 兜底 `opendns` `https://dns.opendns.com/dns-query`，兼容 Workers 出站 HTTP/1.1 Keep-Alive 连接池复用），保留起始 `ecsProtectMs`（默认 `60ms`）ECS 保护窗：窗口期内 `google` 正向应答零延迟立即胜出，暂存 `opendns` 早期正向应答并在 `google` 异常或超时后立即放行。任一路径确定胜出或超时后，立即同步 `abort()` 另一在途请求（释放 DoH 响应流 `cancelDnsResponseBody` 或关闭未完成套接字），全程单次有界读取（上限 65,535 字节），不使用 `Response.clone()`。
- **声明式 `ServiceProfile` 分流引擎（`src/config.ts`、`src/profile.ts`）**：
  - 核心引擎无硬编码服务商分支，所有分流、地址改写与 ECH 行为均由 `SERVICE_PROFILES` 声明式驱动，并在客户端 `request.cf.country` 命中 `regions`（默认 `['CN']`，可设为 `['*']` 全局生效）时激活：
    - `match`：支持域名精确/后缀匹配（`domains`）与预编译 `O(log N)` 合并区间 CIDR 匹配（`cidrs`）。
    - `blockIpv6`：命中域名规则的 `AAAA` 查询直接返回空 `NOERROR`（NODATA），引导双栈客户端优先使用经优化的 IPv4。
    - `address`：支持 `preferred`（经 `foreignOnly: true` 无国内解析器污染的上游解析优选域名，可选通过 `verifyCidrs` 校验返回地址归属，失败自动回退第一阶段结果）与 `static`（支持 `prepend`、`merge-cidr` 与 `replace` 三种模式）。
    - 内置默认画像覆盖 `cf-remap`（`twimg.com`/`twitter.com`/`x.com`/`t.co`/`pixiv.net`）、`meta`、`google`、`cf`、`cft`、`vrc`。
- **策略驱动的动态 `HTTPS(65)` ECH 引擎（`src/ech.ts`）**：
  - **零额外查询优先分类**：处理 `HTTPS(65)` 应答时，依次按域名规则、`ipv4hint` / `ipv6hint` 服务参数（零额外查询）与轻量级缓存 `A` 记录探测（256 项 LRU + 单飞合并）匹配具备 `ech` 策略的画像。
  - **双模式获取 ECH 配置**：支持 `dns` 模式（查询如 `cloudflare-ech.com` 的 `HTTPS` 记录）与 `tls-probe` 模式（调用 `@superdoh/ech-probe` 经 `cloudflare:sockets` 对目标执行零 PKI TLS 1.3 握手提取实时 `retry_configs`），均内置并发单飞合并（in-flight coalescing）与两级缓存（10 分钟新鲜期 / 1 小时故障陈旧回退）。
  - **DNSSEC 与 CNAME 语义安全**：按策略可选剥离 CNAME 链并合成干净 ServiceMode `HTTPS` 记录（`priority = 1, target = "."`），或在保留 CNAME 的同时原地更新 `ech` 参数；编码时清除 `TC` 标志，显式剥离消息认证（`TSIG` / `SIG(0)`），并由 `@superdoh/dns` 仅移除覆盖 `HTTPS(65)` 的 `RRSIG` 及清除 `AD` 标志。
- **协议合规与静态离线数据链路**：
  - 自动附加 EDNS(0)（`UDP payload 4096`、`DO=1`），仅对公网 `CF-Connecting-IP` 按 `/24`（IPv4）与 `/56`（IPv6）截断注入 ECS（自动跳过私网、CGNAT、回环、链路本地及保留地址段）。
  - 响应 IP 黑名单过滤（`BLOCKED_CIDRS`，拦截 `0.0.0.0/32`、`127.0.0.0/8`、`::/128`、`::1/128`）。
  - Chrome DoH Canary 域名（`use-application-dns.net`）`A`/`AAAA` 查询固定返回 `NXDOMAIN`。
  - 完整支持 RFC 8484 二进制线格式（`GET ?dns=`、`POST application/dns-message`）与 `application/dns-json`（`GET ?name=&type=` 或 `Accept: application/dns-json`），支持 `@superdoh/dns` 全部 38 种原生 DNS 记录类型。
  - 纯静态 TypeScript 配置（`src/config.ts`）与仓库提交的预编译区间常量（`src/data/cidrs.ts`、`src/data/google-proxy.ts`），保证 `npm run build`、`wrangler dev`、`wrangler deploy` 与 `npm test` 零联网请求、零前置代码生成即可启动。

## 路由端点

| 环境变量 `ENTRANCE` | DoH 端点 | 健康检查端点 | 其他路径 |
| --- | --- | --- | --- |
| 未设置 / 空 / `/` | `/dns-query` | `/health` | `404` |
| `s3cr3t` 或 `/s3cr3t` | `/s3cr3t` | `/s3cr3t/health` | `404` |
| 非法非空路径（如含 `..` 或空白/非法字符） | —（fail closed） | —（fail closed） | 全部 `404` |

- DoH 响应默认返回 `Cache-Control: no-store`、`Vary: Accept` 与 `X-Upstream-Time`（上游耗时毫秒数）。
- 健康检查返回 `200 application/json`：`{ status: "ok", upstreams, profiles, echEnabled }`。

## 部署与本地开发

### 1. 常用开发、构建与测试命令

```bash
# 安装工作区依赖
npm install

# 仅编译工作区子包（@superdoh/dns、@superdoh/ech-probe）— 零联网、零代码生成
npm run build

# 类型检查（工作区子包 + 根 Worker 严格模式）
npm run typecheck

# 本地启动 workerd 预览（零联网、零代码生成）
npm run dev

# 部署至 Cloudflare Workers（predeploy 会自动执行 npm run build）
npm run deploy

# 运行完整测试套件（子包构建 + 类型检查 + Rust 单元测试 + 子包测试 + Worker/Miniflare 测试）
npm test

# 仅运行根 Worker 与配置/数据测试
npm run test:worker
```

### 2. 按需离线同步 GeoIP 与 Cealing-Host 数据

仓库已内置完整可用的预编译 `src/data/cidrs.ts` 与 `src/data/google-proxy.ts`，常规构建与部署无需运行同步命令。需要更新上游网段或 Google 代理规则时，手动执行 `scripts/sync-data.mjs`：

```bash
# 直接联网同步并预编译区间常量写入 src/data/
npm run sync-data

# 通过本地代理同步（或使用环境变量 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY）
npm run sync-data -- --proxy http://127.0.0.1:7889

# 仅同步 GeoIP CIDR，跳过 Cealing-Host 拉取
npm run sync-data -- --skip-cealing
```

同步脚本会拉取 Loyalsoldier GeoIP（`cloudflare.txt`、`cloudfront.txt`、`facebook.txt`）、合并内置 Vercel 网段以及 Cealing-Host Google/YouTube 规则，离线排序合并为紧凑十六进制 `Uint32Array` / `BigInt` 区间字面量写回 `src/data/`。同步后运行 `npm test` 校验区间不变量并提交更新后的 `src/data/`。

### 3. Cloudflare Workers 生产部署（`h.mk01.top`）

1. 在 Cloudflare Workers 中绑定仓库或通过 `wrangler deploy` 部署（`wrangler.jsonc` 已配置 `build.command: "npm run build:packages"`、`no_nodejs_compat`、`no_nodejs_compat_v2` 与原生 `observability`）。
2. 在 Worker 的 Custom Domains / Routes 中绑定自定义域名（如 `h.mk01.top`）。
3. 如需隐藏公开 `/dns-query` 路径，在 Cloudflare Dashboard 或 Secret 中设置环境变量 `ENTRANCE`（例如 `/your-secret-path`），生效后 DoH 地址即为 `https://h.mk01.top/your-secret-path`。

如需从 Rust 源码重新编译 `@superdoh/dns` 的 WASM 二进制（仓库已内置预编译产物，常规开发无需执行），请安装 `rustc`、`wasm32-unknown-unknown` target 与 `wasm-bindgen-cli` 后运行 `npm run build:wasm`。

## 架构概览与工作区文档

| 模块 / 文档 | 路径 | 说明 |
| --- | --- | --- |
| Worker 入口与单路径路由 | [`src/index.ts`](./src/index.ts) | `normalizeEntrance`（fail-closed）、单路径路由分发、Canary 处理、健康检查 |
| 静态配置与声明式画像 | [`src/config.ts`](./src/config.ts) | `UPSTREAMS`、超时/ECS/黑名单常量与 `SERVICE_PROFILES` 策略表 |
| 预编译离线数据 | [`src/data/`](./src/data) | `cidrs.ts`（`CF`/`CFT`/`META`/`VRC` 合并区间）与 `google-proxy.ts` |
| 双路上游调度器 | [`src/upstream.ts`](./src/upstream.ts) | `parseUpstreamUrl`、`selectDualUpstreams` 与 `queryDualPath`（支持 DoH / DoT / DNS-over-TCP、最大 2 路并发、ECS 保护窗、立即取消/关断套接字） |
| 画像分流解析引擎 | [`src/profile.ts`](./src/profile.ts) | 地区激活、两阶段分流、`HTTPS(65)` 地址提示快捷匹配与 LRU 缓存 `A` 探测 |
| 动态 ECH 引擎 | [`src/ech.ts`](./src/ech.ts) | `dns` / `tls-probe` 策略获取、单飞合并、10m/1h 缓存与 `HTTPS` 记录改写/合成 |
| RFC 8484 DoH 编解码 | [`src/doh.ts`](./src/doh.ts) | Wire / DNS-JSON 解析协商、有界响应流读取（65,535B）与响应构造 |
| EDNS(0) 与安全性 | [`src/edns.ts`](./src/edns.ts) | EDNS(0)/ECS 注入、应答校验与 `blockedCidrs` 过滤、`SERVFAIL`/IP 报文构建 |
| CIDR 区间匹配器 | [`src/cidr.ts`](./src/cidr.ts) | 原始字节到 `uint32`/`bigint` 转换及 `O(log N)` 二分查找 |
| 共享类型定义 | [`src/types.ts`](./src/types.ts) | Worker 配置、画像策略与内部流转类型契约 |
| 离线数据同步脚本 | [`scripts/sync-data.mjs`](./scripts/sync-data.mjs) | 按需拉取 GeoIP 与 Cealing-Host 并编译写入 `src/data/`（支持 `CONNECT` 代理与重定向） |
| [`@superdoh/dns`](./packages/dns/README.md) | [`packages/dns`](./packages/dns) | "DNS for Humans" Sans-I/O 协议工具库（高层动词 `query`/`inspect`/`reply`/`edit`/`serveDoh` + 工具箱 `rr`/`edns`/`svcb`/`ip`/`doh`/`ech`/`tcp`，底层基于 Rust `domain 0.13.1` + WASM） |
| [`@superdoh/ech-probe`](./packages/ech-probe/README.md) | [`packages/ech-probe`](./packages/ech-probe) | 零 PKI TLS 1.3 ECH `retry_configs` 探测器（打包体积约 23 KiB），含可选 X.509 信任链校验子路径 `./verified` 与纯配置解析子路径 `./config` |
| [领域词汇表 (`CONTEXT.md`)](./CONTEXT.md) | [`CONTEXT.md`](./CONTEXT.md) | 工作区与 Worker 统一领域语言、模块边界与核心不变量 |
| [ADR 0001](./docs/adr/0001-worker-architecture.md) | [`docs/adr/0001-worker-architecture.md`](./docs/adr/0001-worker-architecture.md) | 基础 Worker 架构决策（无 `nodejs_compat`、单次解析热路径、动态 Meta ECH 探测） |
| [ADR 0002](./docs/adr/0002-pure-api-declarative-profiles.md) | [`docs/adr/0002-pure-api-declarative-profiles.md`](./docs/adr/0002-pure-api-declarative-profiles.md) | 纯 API 单路径路由、双路调度器、声明式 `ServiceProfile` 与离线预编译数据链路决策 |

## 已知限制

- **DNSSEC 签名剥离**：注入或合成 `HTTPS(65)` ECH 参数以及二阶段地址替换会改写上游原始应答记录，编码时会自动清除 `AD` 标志并剥离覆盖被修改 RRset 的 `RRSIG`。依赖上游递归解析器校验的常规客户端与浏览器不受影响，但在本地执行严格 DNSSEC 验证的 stub resolver 会拒绝被修改的 RRset。
- **Cloudflare Workers Free 计划 6 并发出站连接限制**：Free 计划限制单次请求最多同时维持 6 个出站连接（`fetch` 与 `cloudflare:sockets` 共享配额）。统一双路调度器将单次上游查询收口为最多 2 路并发，在常规二阶段优选解析或 `HTTPS(65)` ECH 探测时仍可保持在配额以内；当 `tls-probe` 冷启动连续尝试多个目标时采用顺序探测与单飞合并以控制并发峰值。
- **地区分流依赖 `request.cf.country`**：`ServiceProfile.regions` 依据 Cloudflare 边缘注入的客户端国家码激活（默认 `['CN']`）。本地运行 `wrangler dev` 时 `request.cf.country` 通常为空，如需在本地或全局测试地区策略，可在 `src/config.ts` 中临时将对应画像的 `regions` 设为 `['*']`。
- **静态配置修改需重新部署**：所有上游端点与 `ServiceProfile` 策略静态定义在 `src/config.ts` 中，变更后需重新执行 `wrangler deploy`（或推送触发 Workers Builds）；若仅需隔离路径访问，可通过运行时环境变量 `ENTRANCE` 控制。

## 许可证

[MIT](./LICENSE)。子包内置编译或引用的第三方组件许可声明位于 `packages/dns/THIRD_PARTY_LICENSES.txt`、`packages/dns/LICENSE.domain` 与 `packages/ech-probe/vendor/licenses/`。
