# SuperDoH

基于 Cloudflare Workers（`workerd`，无需 `nodejs_compat`）的 DNS over HTTPS（DoH）代理服务与 TypeScript 工作区，底层构建于两个跨运行时独立协议包 [`@superdoh/dns`](./packages/dns/README.md) 与 [`@superdoh/ech-probe`](./packages/ech-probe/README.md) 之上。

## 核心特性

- **多上游并发竞速与 ECS 保护窗**：`concurrentAll` 按 `autoConcurrency` 并发请求已启用的 DoH 上游，在起始 `ecsProtectMs`（默认 20ms）窗口内仅允许支持 ECS 的上游正向应答立即胜出，避免略快的无 ECS 公共解析器覆盖就近调度结果；任一上游胜出后立即通过 `AbortController` 取消其余在途请求并释放响应流。
- **两阶段 `auto` 智能解析**：
  - **第一阶段（基准竞速）**：完成多上游并发竞速，单次提取应答中的原始 IPv4/IPv6 字节并直接传递至下一阶段，避免 `Response.clone()` 与二次报文解包。
  - **第二阶段（按归属分流优化）**：当客户端所在地区命中 `regions` 配置时，结合域名规则与延迟编译的 `O(log N)` 合并区间 CIDR 匹配器（Loyalsoldier GeoIP + 内置 Vercel 网段）执行归属分类：
    - **CDN 优选域名替换（`CF` / `CFT` / `VRC`）**：向境外上游（自动排除 `dnspod`、`alidns`、`360`）并发解析配置的优选域名，校验返回地址仍归属同一 CDN 后替换应答记录；无可用地址时自动回退至第一阶段结果。
    - **Meta 静态映射与多上游过滤路由**：对 Meta 系域名（`AAAA` 查询直接返回空 `NOERROR`）合并内置静态可达 IPv4 映射与多上游竞速结果（`metaHardTimeoutMs` 硬超时 + 首包后 `metaCollectWindowMs` 收集窗口），经 Meta GeoIP CIDR 过滤去重后输出最多 `metaMaxIps`（默认 4）条 IPv4 记录。
    - **Cealing-Host Google 代理 IPv4 前置**：构建期按需拉取 Cealing-Host 规则，命中 Google 系域名 `A` 查询时将代理 IPv4 去重前置，并保留第一阶段原始 IPv4 作为尾部回退。
- **动态 `HTTPS(65)` ECH 注入**：
  - **Cloudflare ECH**：通过上游查询 `cloudflare-ech.com` 的 `HTTPS` 记录获取实时 `ECHConfigList` 与 ALPN。
  - **Meta 动态 ECH**：基于 `@superdoh/ech-probe`（底层使用 `cloudflare:sockets`）直接对 Meta 边缘节点发起零 PKI TLS 1.3 握手提取实时 ECH `retry_configs`，替代会随密钥轮换而失效的静态硬编码配置。
  - **缓存、CNAME 剥离与 DNSSEC 失效处理**：内置并发单飞合并（in-flight coalescing）与两级缓存（10 分钟新鲜期 / 1 小时故障陈旧回退）；为 Meta 合成无 CNAME 链的干净 ServiceMode `HTTPS` 记录（`priority=1, target="."`）；改写或合成记录时自动清除 `AD`、`TC` 标志，显式剥离消息认证（`TSIG`/`SIG(0)`）并仅移除覆盖 `HTTPS(65)` 的 `RRSIG`。
- **协议合规与安全过滤**：
  - 自动附加 EDNS(0)（`UDP payload 4096`、`DO=1`）；当客户端查询未携带 ECS 时，从 `CF-Connecting-IP` 提取公网地址并按掩码截断注入 ECS（默认 IPv4 `/24`、IPv6 `/56`，自动跳过私有与保留地址段）。
  - 应答 IP 黑名单过滤（`blockedCidrs`，拦截回环、未指定地址及自定义污染网段）。
  - Chrome DoH Canary 域名（`use-application-dns.net`）`A`/`AAAA` 查询固定返回 `NXDOMAIN`。
  - `remap` 列表内域名的 `AAAA` 查询返回空 `NOERROR`（NODATA），引导双栈客户端优先使用经优选的 IPv4。
  - 完整支持 RFC 8484 二进制线格式（`GET ?dns=`、`POST application/dns-message`）与 `application/dns-json`（`GET ?name=&type=` 或 `Accept: application/dns-json`），依托 `@superdoh/dns` 支持 38 种常见 DNS 记录类型的解析与编码。
- **伪装入口、运行时上游与内置工具页**：
  - **反向代理伪装**：同时设置环境变量 `ENTRANCE`（如 `/secret-path`）与 `PROXY`（如 `https://example.com`）后，DoH、`/health`、`/config.json` 与前端页面仅在 `/<ENTRANCE>` 前缀下响应；其余路径自动剥离敏感头与 `Set-Cookie` 后反向代理至 `PROXY`，且对误发往公开路径的 DoH 请求返回 `404`。
  - **运行时自定义上游**：支持通过环境变量 `CUSTOM_<NAME>=https://...` 动态挂载额外 DoH 上游（默认开启 ECS），无需重新构建。
  - **内置前端页面**：提供轻量中英文首页（`/` 与 `/en`），内置在线 DoH 拨测面板与 `superdoh.config.js` 配置生成器（`configured: 0` 时展示首次配置向导）。

## 路由端点

以下路径在启用伪装入口时均需加上 `/<ENTRANCE>` 前缀：

| 路径 | 说明 |
| --- | --- |
| `/dns-query` | 默认两阶段 `auto` DoH 端点（支持 RFC 8484 `GET`/`POST` 与 `application/dns-json`） |
| `/<provider>/dns-query` | 指定单一上游查询（如 `/google/dns-query`、`/cloudflare_Public/dns-query` 或自定义上游名） |
| `/health` | 运行状态摘要（JSON） |
| `/config.json` | 当前生效的上游列表、超时参数与地区优化配置快照（JSON） |
| `/`、`/en` | 中文 / 英文在线拨测与 `superdoh.config.js` 生成器界面 |

## 部署与本地开发

### 方式一：Fork + Cloudflare Workers Builds（两步配置流程）

1. **首次部署（`configured: 0`）**：Fork 本仓库，在 Cloudflare Dashboard 创建 Worker 并关联 GitHub 仓库（Workers Builds 会按 `wrangler.jsonc` 自动执行 `npm run build`）。仓库默认 `configured: 0`，首次部署后以内置 `google` + `cloudflare_Public` 上游运行，不拉取外部规则。
2. **生成并启用正式配置（`configured: 0 -> 1`）**：访问已部署的 Worker 首页，通过配置向导勾选上游与地区优化项，复制生成的配置代码覆盖仓库根目录 `superdoh.config.js`（此时 `configured: 1`），提交推送即可触发 Workers Builds 拉取远程 GeoIP / Cealing-Host 数据并完成正式部署。
3. **可选环境变量**：在 Cloudflare Worker 的 Variables and Secrets 中可按需配置 `ENTRANCE`、`PROXY` 或 `CUSTOM_<NAME>`。

### 方式二：本地开发与 CLI 部署

编辑 [`superdoh.config.js`](./superdoh.config.js)（正式启用配置需设 `configured: 1`，支持通过根目录 `.env` 覆盖同名构建期参数）：

```bash
# 安装工作区依赖
npm install

# 构建工作区包（@superdoh/dns、@superdoh/ech-probe）并编译生成 src/generated/{config,templates}.ts
npm run build

# 本地启动 workerd 预览
npm run dev

# 部署至 Cloudflare Workers（predeploy 会自动执行 npm run build）
npm run deploy

# 运行完整测试套件（构建 + TypeScript 类型检查 + Rust 单元测试 + 子包 Node/workerd/打包测试 + Worker 测试）
npm test
```

如需从 Rust 源码重新编译 `@superdoh/dns` 的 WASM 二进制（仓库已内置预编译产物，常规构建无需执行），需安装 `rustc`、`wasm32-unknown-unknown` target 与 `wasm-bindgen-cli` 后运行 `npm run build:wasm`。

## 工作区子包与架构文档

| 模块 / 文档 | 路径 | 说明 |
| --- | --- | --- |
| [`@superdoh/dns`](./packages/dns/README.md) | [`packages/dns`](./packages/dns) | Sans-I/O DNS 线格式解析器、DNSSEC 安全编辑器、EDNS(0)/ECS/EDE、SVCB/HTTPS、RFC 8484 DoH、DNS-over-TCP 与 ECHConfigList 工具库（Rust `domain 0.13.1` + WASM） |
| [`@superdoh/ech-probe`](./packages/ech-probe/README.md) | [`packages/ech-probe`](./packages/ech-probe) | 零 PKI TLS 1.3 ECH `retry_configs` 探测器（打包体积约 23 KiB），含可选完整 X.509 信任链校验子路径 `./verified` 与纯配置解析子路径 `./config` |
| [领域词汇表 (`CONTEXT.md`)](./CONTEXT.md) | [`CONTEXT.md`](./CONTEXT.md) | 工作区与 Worker 统一领域术语定义 |
| [ADR 0001](./docs/adr/0001-worker-architecture.md) | [`docs/adr/0001-worker-architecture.md`](./docs/adr/0001-worker-architecture.md) | Worker 架构决策记录（无 `nodejs_compat`、单次解析热路径、动态 Meta ECH 探测） |

## 已知限制

- **DNSSEC 签名剥离**：注入或合成 `HTTPS(65)` ECH 参数会改动上游原始应答记录，编码时会自动清除 `AD` 标志并剥离覆盖 `HTTPS(65)` 的 `RRSIG`。依赖上游递归解析器校验的常规客户端与浏览器不受影响，但在本地执行严格 DNSSEC 验证的 stub resolver 会拒绝被修改的 RRset。
- **Cloudflare Workers Free 计划 6 并发出站连接限制**：Free 计划限制单次请求最多同时维持 6 个出站连接（`fetch` 与 `cloudflare:sockets` 共享配额）。当请求进入第二阶段优选域名解析，或 `HTTPS` 查询遇到 Meta ECH 缓存冷启动触发 TLS 套接字探测时，过高的并发数可能触及上限。Free 计划建议将 `superdoh.config.js` 中的 `autoConcurrency` 调整为 `4`–`5`（默认值为 `6`）。
- **地区分流依赖 `request.cf.country`**：`regions` 依据 Cloudflare 边缘注入的客户端国家码匹配规则。本地运行 `wrangler dev` 时 `request.cf.country` 通常为空，除非在 `regions` 中配置通配键 `'*'`，否则本地环境不会触发地区优选与 ECH 注入。
- **默认公开首页与 `/config.json`**：未同时配置 `ENTRANCE` 与 `PROXY` 伪装入口时，首页、`/health` 与 `/config.json`（包含已启用的上游 URL 列表及运行参数）均对公网可见；如需隐藏服务特征与配置摘要，请启用 `ENTRANCE` + `PROXY`。

## 许可证

[MIT](./LICENSE)。子包内置编译或引用的第三方组件许可声明位于 `packages/dns/THIRD_PARTY_LICENSES.txt`、`packages/dns/LICENSE.domain` 与 `packages/ech-probe/vendor/licenses/`。
