<div align="center">
  <img src="./assets/logo.svg" width="96" height="96" alt="SuperDoH logo" />

  # SuperDoH

  *运行于 Cloudflare Workers 的高性能纯 API DoH 智能分流与动态 ECH 代理服务*

  [![Runtime](https://img.shields.io/badge/Cloudflare_Workers-workerd-F38020?style=flat-square&logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
  [![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
  [![WASM Core](https://img.shields.io/badge/Rust_WASM-domain_0.13-000000?style=flat-square&logo=rust&logoColor=white)](./packages/dns)
  [![Node.js](https://img.shields.io/badge/Node.js-%3E%3D22-3C873A?style=flat-square&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
  [![License](https://img.shields.io/badge/License-MIT-2563EB?style=flat-square)](./LICENSE)

  [概览](#概览) • [核心特性](#核心特性) • [工作原理与技术架构](#工作原理与技术架构) • [快速开始](#快速开始) • [路由与调用](#路由与调用) • [配置与扩展](#配置与扩展) • [工作区子包](#工作区子包)
</div>

**SuperDoH** 是一个专为 Cloudflare Workers（原生 `workerd` 运行时，零 `nodejs_compat` 依赖）设计的无状态 DNS-over-HTTPS（DoH）服务与跨运行时协议工具工作区。它通过双路上游并发竞速、声明式 `ServiceProfile` 地区分流策略、实时 `HTTPS(65)` ECH（Encrypted Client Hello）配置注入以及全栈 RFC 抗侧信道加固，在保持极低延迟的同时提供高隐私边缘解析体验。

> [!TIP]
> 仓库已内置预编译的 Rust/WASM 二进制与离线网段区间常量。本地开发、测试与部署全程**无需安装 Rust 工具链**，也不会在构建期发起任何外部网络请求。

## 概览

SuperDoH 采用单一领域上下文的 Monorepo 结构，由顶层无状态 Worker 与两个完全解耦的跨平台底层协议包组成：

| 路径 | 职责说明 |
| --- | --- |
| [`src/`](./src) | Cloudflare Worker 核心入口：单路径路由、双路上游调度器、`ServiceProfile` 分流、动态 ECH 引擎与抗指纹响应封装 |
| [`packages/dns`](./packages/dns) | [`@superdoh/dns`](./packages/dns/README.md) — 基于 Rust `domain 0.13.1` + WASM 的人性化 Sans-I/O DNS 协议工具库 |
| [`packages/ech-probe`](./packages/ech-probe) | [`@superdoh/ech-probe`](./packages/ech-probe/README.md) — 跨运行时零 PKI（及可选 X.509 认证）TLS 1.3 ECH `retry_configs` 探测器 |
| [`scripts/sync-data.mjs`](./scripts/sync-data.mjs) | 按需离线同步 GeoIP 网段与 Cealing-Host 规则并预编译为紧凑区间常量的 CLI 工具 |
| [`CONTEXT.md`](./CONTEXT.md) / [`docs/`](./docs) | 统一领域词汇表、架构决策记录（[`docs/adr/`](./docs/adr)）与 [DoH RFC 合规参考手册](./docs/research-doh-rfc-compliance.md) |

## 核心特性

- **极简纯 API 与零子请求隐藏入口**：默认仅暴露 `/dns-query` 与 `/health`；配置私有 `ENTRANCE` 时挂载私有端点并对根路径 `GET /` 返回零外部请求的静态 HTML 伪装页（`200 OK`）以抵御主动探测，其余路径统一返回无差别静态 `404`；非法配置自动触发 **fail-closed** 全站 `404` 保护。
- **多协议双路上游并发竞速**：统一调度原语 `queryDualPath` 同时支持 **DoH（`https://`）**、**DoT（`tls://` / `dot://`）** 与 **DNS-over-TCP（`tcp://`）**。每次查询最多并发 2 路，内置 `60ms` ECS 保护窗优先保障就近调度精度，任一路径胜出后立即同步中断其余在途流或套接字。
- **声明式 `ServiceProfile` 分流与 Chromium CNAME 同步**：核心代码无硬编码服务商分支，按 `request.cf.country` 激活策略，支持域名精确/后缀匹配、`O(log N)` 预编译 CIDR 二分查找、`AAAA` 按需屏蔽（`blockIpv6`）、海外优选域名解析（`preferred` + `verifyCidrs` 归属校验）及静态地址策略（`prepend` / `merge-cidr` / `replace`）；在展平 `A`/`AAAA` CNAME 时同步扁平化 `HTTPS(65)` CNAME，确保 Chromium 跨查询 `canonical_name` 对齐而不丢弃 ECH。
- **零额外查询优先的动态 ECH 引擎**：对 `ECHConfigList` 与 `A`/`AAAA` 归属结果均采用 **L1 Isolate 内存 + L2 `caches.default` 同机房跨实例共享缓存**；处理 `HTTPS(65)` 时直接复用并发/缓存的 `A`/`AAAA` 第一阶段结果（L1 / 在途单飞 / L2），未命中再回退 `ipv4hint` / `ipv6hint` 参数与缓存 `A` 探测，实现零冗余二次探测并避免跨实例冷启动超出 Chromium `50ms` 窗口的竞态；支持 `dns` 与 `tls-probe` 两种实时获取源、10 分钟新鲜 / 1 小时陈旧窗口及 `waitUntil` 异步后台刷新。
- **全栈 RFC 合规、抗流量指纹与智能私有缓存**：完整支持 `GET` / `HEAD` / `POST` / CORS `OPTIONS` 与全参数 `application/dns-json`（`name`、`type` 含 `TYPE<N>`、`cd`、`do`、`edns_client_subnet` 含 `0.0.0.0/0` 隐私退出、`ct`、`random_padding`）；单遍剥离逐跳 EDNS 选项、非显式回显 `ECS` 与 `DO=0` 未请求签名记录，实施 **RFC 8467 `468B` EDNS 块填充 + HTTP `X-Padding` 双层抗流量指纹**、**RFC 8484 §5.1 智能 TTL 私有缓存**（`Cache-Control: private, max-age=<N>`）以及全量 **RFC 6890** 防 DNS 重绑定与 `TC=1` 截断过滤。

## 工作原理与技术架构

### 1. 单次请求在 Cloudflare 边缘的完整处理流程图

下面按严格的时间顺序，展示**同一个客户端请求**从抵达 Cloudflare 边缘节点、进入 `Worker.fetch`，历经六道处理关卡，直至边缘节点向客户端发回 HTTP 响应的完整闭环：

```mermaid
flowchart TD
  ReqIn(["客户端发出请求 → 抵达 Cloudflare 边缘节点 (TLS 终结, 注入 CF-Connecting-IP 与 cf.country)"])
  WorkerFetch["进入 Worker.fetch(request, env, ctx)"]
  ReqIn --> WorkerFetch

  subgraph Gate1["关卡 1: 入口路由与抗探测分流 (src/index.ts)"]
    RouteCheck{"校验 ENTRANCE 与请求路径"}
    ReplyDecoy(["边缘直接回复: 200 OK 静态 HTML 伪装页"])
    ReplyHealth(["边缘直接回复: 健康检查 JSON (非 GET/HEAD 回复 405)"])
    Reply404(["边缘直接回复: 404 静态页"])
    ReplyCors(["边缘直接回复: 204 No Content (CORS 预检)"])
    RouteCheck -->|"GET 或 HEAD 根路径 (已配 ENTRANCE)"| ReplyDecoy
    RouteCheck -->|"命中 health 路径"| ReplyHealth
    RouteCheck -->|"非合法 DoH 入口路径"| Reply404
    RouteCheck -->|"OPTIONS 预检请求"| ReplyCors
  end

  subgraph Gate2["关卡 2: DoH 请求解析与本地协议守卫 (0 上游查询)"]
    ParseDoh{"parseClientDohRequest: 解析 POST Wire / GET 或 HEAD ?dns= / dns-json"}
    ReplyHttpErr(["边缘直接回复: HTTP 400 / 405 / 406 / 408 / 413 / 414 / 415"])
    ProtoGuard{"本地协议守卫校验"}
    GuardWire["本地生成标准 DNS 报文 (BADVERS=16 / NOTIMP=4 / REFUSED=5 / NXDOMAIN=3)"]
    ParseDoh -->|"HTTP 方法或格式非法"| ReplyHttpErr
    ParseDoh -->|"合法单问题 DNS 查询"| ProtoGuard
    ProtoGuard -->|"EDNS 非 0 / OPCODE 非 0 / 非 IN 类 / Canary 域"| GuardWire
  end

  subgraph Gate3["关卡 3: 预阶段边缘快速短路 (Pre-Stage-1, 0 第一阶段上游查询)"]
    PreCheck{"按 cf.country 筛选激活 ServiceProfile, 检查预阶段短路"}
    PreBlock["合成空 NOERROR 报文 (TTL 60s)"]
    PreHttpsFetch["读取 L1/L2 或单飞拉取 ECHConfigList"]
    PreHttpsBuild["WASM 直接合成无 CNAME 带 ECH 的 HTTPS 报文"]
    PreStaticSync["A 配有 ECH 时经 syncColdEchForAddress 对齐冷启动时序"]
    PreStaticBuild["WASM 直接合成优选静态 IP 报文"]
    PreDone["预阶段合成报文就绪"]
    PreCheck -->|"AAAA 命中域名 blockIpv6"| PreBlock
    PreCheck -->|"HTTPS(65) 命中域名或 L1/probeInFlight/L2 归属"| PreHttpsFetch
    PreCheck -->|"A / AAAA 命中域名纯静态 replace"| PreStaticSync
    PreHttpsFetch --> PreHttpsBuild
    PreStaticSync --> PreStaticBuild
    PreBlock --> PreDone
    PreHttpsBuild --> PreDone
    PreStaticBuild --> PreDone
  end

  subgraph Gate4["关卡 4: 第一阶段双路上游并发竞速 (prepareQuery + queryDualPath)"]
    PrepWire["prepareQuery: WASM 剥离逐跳 EDNS, 注入 UDP 4096 + DO=1 与掩码 ECS (/24, /56, 尊重 /0)"]
    RegProbe["若为 A 查询同步注册 probeInFlight 供同实例共享"]
    DualRace["queryDualPath: 最多 2 路并发竞速 (ECS 路 60ms 保护窗 + 无 ECS 兜底路, DoH / DoT / TCP)"]
    EvalStage1{"校验响应并立即 abort 败者 (拦截全量 RFC 6890 保留网段与 TC=1 截断)"}
    SfWire["构造 SERVFAIL(2) + EDE(17/22) 报文"]
    ShareIp["唤醒 probeInFlight, 写入 L1 Map 并经 ctx.waitUntil 异步写入同机房 L2 caches.default"]
    PrepWire --> RegProbe
    RegProbe --> DualRace
    DualRace --> EvalStage1
    EvalStage1 -->|"双路均失败或被拦截"| SfWire
    EvalStage1 -->|"正向 A / AAAA 应答"| ShareIp
  end

  subgraph Gate5["关卡 5: 第二阶段按记录类型改写与动态 ECH (Stage 2)"]
    Stage2Route{"按查询记录类型分流"}
    PassWire["原样保留第一阶段应答报文"]
    HttpsMatch["依次匹配: 域名规则 → WASM 扫描 ipv4/v6hint → L1/L2 缓存或单飞 A 探测"]
    HttpsInject["读取 L1/L2 ECHConfigList (10m 新鲜 / 1h ctx.waitUntil SWR), WASM 注入或合成 ECH (stripCname / stripHints)"]
    AddrMatch["匹配域名规则或二分查找 CompiledCidrs (未命中则原样透传)"]
    AddrRewrite["命中执行 blockIpv6 / preferred 海外双路优选 / static (prepend, merge-cidr, replace) + syncColdEchForAddress"]
    Stage2Done["第二阶段处理完成"]
    Stage2Route -->|"MX / TXT / NS / CAA 等或负缓存"| PassWire
    Stage2Route -->|"HTTPS(65) 正向应答"| HttpsMatch
    Stage2Route -->|"A / AAAA 正向应答"| AddrMatch
    HttpsMatch --> HttpsInject
    AddrMatch --> AddrRewrite
    PassWire --> Stage2Done
    HttpsInject --> Stage2Done
    AddrRewrite --> Stage2Done
  end

  subgraph Gate6["关卡 6: 边缘无状态清洗、468B 块填充与回复客户端 (createFinalDohResponse)"]
    Sanitize["WASM sanitizeDohResponseWire: 对齐 ID, 剥离逐跳 EDNS 与非回显 ECS, DO=0 剥离未请求签名, 提取最小 TTL"]
    CacheHdr["设置响应头: Cache-Control: private, max-age=minTtl (错误或零 TTL 为 private, no-store) + Vary: Accept"]
    BlockPad["468B 抗指纹对齐: 带 OPT Wire 注入 EDNS Option 12，无 OPT Wire 或 toDnsJson 附加 X-Padding，HEAD 清空包体保留长度"]
    Sanitize --> CacheHdr
    CacheHdr --> BlockPad
  end

  RespOut(["Cloudflare 边缘节点向客户端发出 HTTP 响应 (完成本次请求闭环)"])

  WorkerFetch --> RouteCheck
  RouteCheck -->|"合法 DoH 查询请求"| ParseDoh
  ProtoGuard -->|"通过协议校验"| PreCheck
  PreCheck -->|"未短路, 进入第一阶段"| PrepWire
  EvalStage1 -->|"正向 HTTPS / 其他类型或负缓存"| Stage2Route
  ShareIp --> Stage2Route
  GuardWire --> Sanitize
  PreDone --> Sanitize
  SfWire --> Sanitize
  Stage2Done --> Sanitize
  BlockPad --> RespOut
```

### 2. 单次 DoH 请求在边缘节点内部的交互时序

从单个请求视角看，请求到达 Cloudflare 边缘 Worker 后在 **Rust WASM 协议引擎**、**两级边缘缓存（`L1 Map` + `L2 caches.default`）** 与 **双路上游 / TLS 探测器** 之间的完整内部调用与返回链路如下：

```mermaid
sequenceDiagram
  autonumber
  participant Client as 客户端
  participant Edge as Cloudflare 边缘 Worker
  participant Wasm as Rust WASM 引擎
  participant Cache as 边缘两级缓存 L1 与 L2
  participant Upstream as 双路上游 DoH/DoT 与探测器

  Client->>Edge: 发送 DoH 请求 (POST Wire / GET ?dns= / dns-json)
  Edge->>Edge: 校验 ENTRANCE 路由并提取 CF-Connecting-IP 与 cf.country
  Edge->>Wasm: parseDohRequest 解析查询并执行协议守卫校验
  Wasm-->>Edge: 返回标准化查询 Wire 与元信息

  alt 命中预阶段短路与 L1 或 L2 caches.default 热缓存 (0 上游网络请求)
    Edge->>Cache: 读取域名归属 IP 与 ECHConfigList (L1 命中或 L2 自动回填 L1)
    Cache-->>Edge: 单毫秒级返回缓存数据
    Edge->>Wasm: 直接合成优选 IP 报文或带 ECH 的无 CNAME HTTPS 报文
    Wasm-->>Edge: 返回合成 DNS 线格式应答
    opt ECHConfigList 处于 10m 至 1h 陈旧可用窗口
      Edge->>Upstream: ctx.waitUntil 异步单飞刷新并回写 L1 与 L2 caches.default
    end
  else 需向上游解析 (第一阶段双路竞速 + 第二阶段策略改写)
    Edge->>Wasm: prepareQuery 剥离逐跳选项并注入 EDNS0 UDP 4096 与掩码 ECS
    Wasm-->>Edge: 返回待转发查询报文 (A 查询同步注册 probeInFlight)
    Edge->>Upstream: queryDualPath 双路并发竞速 (ECS 路 60ms 保护窗 + 无 ECS 兜底路)
    Upstream-->>Edge: 首个合法非黑名单应答胜出并立即 AbortController 取消败者
    opt 第一阶段返回正向 A 或 AAAA 应答
      Edge->>Cache: 唤醒 probeInFlight, 写入 L1 Map 并经 ctx.waitUntil 写 L2 caches.default
    end
    opt 第二阶段命中 ServiceProfile 分流或动态 ECH 策略
      Edge->>Cache: 读取 L1 或 L2 缓存中的 ECHConfigList 或探测 IP
      Edge->>Upstream: 缓存未命中时执行海外双路优选查询或单飞拉取 ECHConfigList
      Upstream-->>Edge: 返回优选 IP 或实时 ECHConfigList (同步写入 L1 与 L2)
      Edge->>Wasm: 重写优选地址或单遍注入 ECH (stripCname 与 stripHints)
      Wasm-->>Edge: 返回策略改写后的 DNS 线格式应答
    end
  end

  Edge->>Wasm: sanitizeDohResponseWire 单遍隐私清洗 + 对齐 ID + 提取最小 TTL
  Wasm-->>Edge: 返回清洗后报文 (带 OPT Wire 同步完成 468B EDNS Option 12 填充)
  Edge->>Edge: 无 OPT 或 dns-json 附加 468B X-Padding 并设置 private, max-age 缓存头
  Edge-->>Client: 返回 HTTP 200 DoH 响应 (完成单次请求闭环)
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

运行完整验证套件（包含子包构建、严格模式类型检查、Rust 单元测试、Node / Browser / `workerd` 多运行时打包测试及 Worker 端到端集成测试）：

```bash
npm test
```

### 部署至 Cloudflare Workers

```bash
# 登录 Wrangler 并一键部署（predeploy 会自动构建工作区子包）
npx wrangler login
npm run deploy
```

如需隐藏默认的 `/dns-query` 公开路径，可在 Cloudflare Dashboard（Workers -> Settings -> Variables and Secrets）或通过 Wrangler 设置 `ENTRANCE`：

```bash
npx wrangler secret put ENTRANCE
# 例如输入: /my-secret-doh
```

> [!IMPORTANT]
> `ENTRANCE` 采用严格 **fail-closed** 校验：仅允许包含字母、数字与 `._~-/` 的合法路径片段。若配置了包含 `..`、空白字符、查询参数等非法非空字符串，Worker 将拒绝服务并对所有路径返回 `404`，不会回退暴露 `/dns-query`。

## 路由与调用

### 端点映射规则

| `ENTRANCE` 配置值 | DoH 端点 | 健康检查端点 | 根路径 `GET /` | 其余未匹配路径 |
| --- | --- | --- | --- | --- |
| 未设置 / 空字符串 / `/` | `/dns-query` | `/health`（完整状态） | `404 Not Found` | `404 Not Found` |
| `s3cr3t` 或 `/s3cr3t` | `/s3cr3t` | `/s3cr3t/health`（最小状态 `{"status":"ok"}`） | 静态伪装页 `200 OK`（零子请求） | 静态 `404 Not Found` |
| 非法非空字符串（如 `../bad`） | —（已阻断） | —（已阻断） | `404 Not Found` | 全部 `404 Not Found` |

### 调用示例

**1. 使用 `curl` 发起 DNS-JSON 查询与健康检查**

```bash
# 检查服务运行状态
curl -s https://your-domain.example/health

# GET DNS-JSON 查询（支持 type / cd / do / edns_client_subnet / ct / random_padding）
curl -s -H "Accept: application/dns-json" \
  "https://your-domain.example/dns-query?name=cloudflare-ech.com&type=HTTPS&do=false"
```

**2. 使用 RFC 8484 二进制线格式查询（`GET` / `HEAD` / `POST`）**

```bash
# GET Base64url 线格式查询（example.com A）
curl -s -H "Accept: application/dns-message" \
  "https://your-domain.example/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" | xxd
```

**3. 在客户端或浏览器中配置安全 DNS**

将浏览器（Chrome / Edge / Firefox“基于 HTTPS 的 DNS”）或系统客户端的自定义 DoH 地址设置为：

```text
https://your-domain.example/dns-query
```

（若设置了 `ENTRANCE=/s3cr3t`，则填写 `https://your-domain.example/s3cr3t`，末尾**不**追加 `/dns-query`。）

## 配置与扩展

所有运行期上游与分流策略均以纯静态 TypeScript 定义在 [`src/config.ts`](./src/config.ts) 中，类型契约位于 [`src/types.ts`](./src/types.ts)。

### 自定义上游端点

`UPSTREAMS` 支持混合配置 DoH、DoT 与 DNS-over-TCP 端点，调度器会自动选取最多 2 路并发（优先搭配 1 个支持 ECS 的主力上游与 1 个无 ECS 兜底上游）：

```ts
export const UPSTREAMS: readonly UpstreamEndpoint[] = [
  { name: 'google', url: 'https://dns.google/dns-query', ecs: true, domestic: false },
  { name: 'opendns', url: 'https://dns.opendns.com/dns-query', ecs: false, domestic: false },
  // 也支持基于 cloudflare:sockets 的流式 DoT / TCP 上游：
  // { name: 'google-dot', url: 'tls://dns.google:853', ecs: true, domestic: false },
  // { name: 'google-tcp', url: 'tcp://8.8.8.8:53', ecs: true, domestic: false },
];
```

> [!NOTE]
> 在 Cloudflare Workers 中，面向第三方公网服务的 `fetch()` 会自动复用底层 HTTP/1.1 Keep-Alive 连接池，通常比每次新建 TCP/TLS 握手的 `cloudflare:sockets` 延迟更低；请确保所选 DoH 上游兼容 HTTP/1.1 请求。

### 声明式 `ServiceProfile`

每个画像通过 `regions`（如 `['CN']` 或全局 `['*']`）与 `match`（域名或预编译 `CompiledCidrs`）激活，并按需组合 `blockIpv6`、`address` 与 `ech` 策略：

```ts
{
  id: 'cf-remap',
  regions: ['CN'],
  match: { domains: ['x.com', 'twitter.com', 'twimg.com', 't.co', 'pixiv.net'] },
  blockIpv6: true,
  address: {
    kind: 'static',
    mode: 'replace',
    rules: [{ domains: ['*'], ips: CF_PREFERRED_IPS }],
    ttl: 300,
  },
  ech: {
    kind: 'dns',
    domain: 'cloudflare-ech.com',
    defaultAlpn: ['h2'],
    stripCname: true,
    stripHints: true,
  },
}
```

### 离线更新网段与代理规则数据

当需要同步最新的 Loyalsoldier GeoIP 网段（Cloudflare / CloudFront / Meta）或 Cealing-Host Google 规则时，可手动运行同步脚本并重新提交生成的 [`src/data/`](./src/data)：

```bash
# 直接联网同步并重编译区间常量
npm run sync-data

# 通过本地 HTTP/HTTPS 代理同步
npm run sync-data -- --proxy http://127.0.0.1:7889
```

> [!WARNING]
> **已知运行边界**：
> 1. **本地严格 DNSSEC 校验**：改写地址或注入 ECH 参数会自动清除 `AD` 位并剥离对应 RRset 的 `RRSIG`；常规浏览器与系统解析器不受影响，但在本地开启强制 DNSSEC 签名验证的解析器会拒绝被改写的记录。
> 2. **本地预览地区识别**：本地运行 `npm run dev` 时 `request.cf.country` 默认为空；如需在本地触发仅限 `['CN']` 的策略，可临时将对应画像的 `regions` 改为 `['*']`。
> 3. **Workers 并发连接配额**：Cloudflare Workers Free 计划限制单次请求同时维持最多 6 个出站连接，自定义扩展时请保持双路上游与顺序探测设计以避免超限。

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
