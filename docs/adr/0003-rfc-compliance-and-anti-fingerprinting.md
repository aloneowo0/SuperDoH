# DoH 全栈 RFC 合规、双层抗特征填充与零子请求入口伪装

Status: accepted

> 与 [ADR 0001](./0001-worker-architecture.md) 及 [ADR 0002](./0002-pure-api-declarative-profiles.md) 的关系：延续 ADR 0001 的零 `nodejs_compat`、单次有界流读取、动态 TLS 1.3 ECH 探测，以及 ADR 0002 的双路上游调度器（`queryDualPath`）、声明式 `ServiceProfile` 与离线预编译区间体系，并**修订/细化**以下三项运行期契约：
> 1. 将统一 `Cache-Control: no-store` 升级为遵循 RFC 8484 §5.1 / RFC 2308 的 `Cache-Control: private, max-age=<N>` 私有缓存，并为 ECH 配置与域名归属引入两级边缘缓存（L1 Isolate 内存 + L2 Cloudflare `caches.default`）及 `ExecutionContext.waitUntil` 异步后台刷新；
> 2. 在展平 `A`/`AAAA` CNAME 的画像上同步启用 `HTTPS(65)` `stripCname: true`，并使并发 `A`/`AAAA` 与 `HTTPS(65)` 直接共享在途探测与两级缓存，消除 Chromium 跨查询规范名失配与 `50ms` 冷启动竞态；
> 3. 在配置合法 `ENTRANCE` 时，为根路径 `GET /` 补充零子请求静态 HTML 伪装响应，其余非入口路径统一返回静态 HTML `404`，且 `${ENTRANCE}/health` 收敛为最小状态响应（仍严格排除第三方 `PROXY` 反代）。

## 背景

在完成纯 API 与声明式 `ServiceProfile` 重构后，结合 IETF RFC 规范、Chromium 安全 DNS 源码与真实线上网络环境审视（详见 [`docs/research-doh-rfc-compliance.md`](../research-doh-rfc-compliance.md)），仍存在五类协议互操作与隐私抗探测短板：
1. **流量与时序侧信道**：未对齐的响应帧长度、回显未请求的 `ECS` / DNSSEC 记录及 `X-Upstream-Time` 响应头，易被用于建立域名长度分类器或枚举本地分流规则；
2. **终端无缓存小包突发**：固定 `Cache-Control: no-store` 迫使浏览器与系统解析器对同一域名高频重发加密小包，既抬高边缘请求量又放大流量特征；
3. **Chromium 跨查询 ECH 丢弃**：对带 CNAME 的子域名（如 `pbs.twimg.com`、`www.instagram.com`）执行静态 IP 替换后，若 `HTTPS(65)` 仍保留上游 CNAME 链，Chromium `DnsTaskResultsManager` 会因 `canonical_name` 失配静默丢弃 ECH 退回明文 SNI；
4. **DoH 边界状态码与参数覆盖**：将 `EDNS version > 0` 或非 `QUERY`/`IN` 请求映射为非 `200` HTTP 状态码会累加 Chromium `ResolveContext` 服务器故障计数并诱发整机明文 DNS 降级，`dns-json` 与防 DNS 重绑定网段亦有缺口；
5. **主动探测面暴露**：开启私有 `ENTRANCE` 时根路径裸返纯文本 `404` 易被扫描器识别为纯接口节点，而旧版动态反代第三方站点又存在滥用风控与时序神谕隐患。

## 决策

1. **单遍 WASM 响应清洗与双层抗特征填充（RFC 7830 / RFC 8467 + HTTP `X-Padding`）**：
   - 携带 `OPT` 的线格式请求经 `@superdoh/dns` `sanitizeDohResponseWire` 单遍剥离双向逐跳选项（`COOKIE`、`TCP_KEEPALIVE`、`PADDING`、`CHAIN`）、清理非显式回显 `ECS`（RFC 7871 §7.2.2，客户端未发 `ECS` 时严禁在响应中回传）与未请求 `RRSIG` / `NSEC` / `NSEC3`（RFC 4035 §3.2.1 `DO=0`），并对齐至 `468` 字节块（受客户端 `OPT` UDP 载荷上限约束，RFC 7830 §4）。
   - 无 `OPT` 线格式请求（严格不伪造注入 `OPT`，遵循 RFC 6891 §6.1.1）与 `application/dns-json` 响应通过 HTTP `X-Padding` 头做 `468B` 块对齐，同时彻底移除 `X-Upstream-Time` 时序侧信道。

2. **RFC 8484 §5.1 / RFC 2308 私有 HTTP 缓存策略**：
   - 按最小正向应答 TTL（严格排除 `OPT` 伪记录）或负缓存（`NXDOMAIN` / `NODATA`）权威段 `SOA` `min(TTL, MINIMUM)` 输出 `Cache-Control: private, max-age=<N>`（配合 `Vary: Accept`）；对错误 RCODE、`TC=1` 或零/缺失 TTL 统一回退 `Cache-Control: private, no-store`。
   - 大幅削减客户端高频重复小包突发，同时借助 `private` 语义避免 CDN 共享缓存跨地区/跨子网串流（RFC 9111 §5.2.2.7）。

3. **Chromium 跨查询同步、两级边缘缓存与并发 `A`/`HTTPS(65)` 共享**：
   - **跨查询 `canonical_name` 对齐**：在地址改写展平 `A`/`AAAA` CNAME 时同步开启 `HTTPS(65)` `stripCname: true`（及 `stripHints: true`），确保并发查询产出的 `canonical_name` 与 `TargetName` 精确对齐，消除 Chromium `DnsTaskResultsManager` 因规范名不一致丢弃 ECH 的缺陷。
   - **两级缓存架构（L1 Isolate 内存 + L2 Cloudflare `caches.default` 同机房跨实例共享缓存）**：对 `ECHConfigList` 与 `A`/`AAAA` 域名归属结果统一采用 L1 Isolate `Map` + L2 `caches.default` 同 PoP 跨实例共享缓存；L1 未命中时优先读取 `caches.default` 回填内存，并在 10 分钟~1 小时 ECH 陈旧可用窗口内优先返回缓存值实现零阻塞响应，经 `ExecutionContext.waitUntil` 异步单飞刷新并同步回写 L1/L2。
   - **并发 `A` 查询与 `HTTPS(65)` 直接共享及冷启动同步**：`A`/`AAAA` 第一阶段结果直接写入 L1 与 L2 `caches.default` 并与 `HTTPS(65)` 共享 `probeInFlight` / `caches.default`，消除 `HTTPS(65)` 串行二次探测开销；同时协调冷启动期并发 `A` 与 `HTTPS(65)` 的返回时序，避免跨实例冷启动或探测延迟超出 Chromium `50ms` `HttpsSvcbExtraTime` 窗口而退回明文 SNI 的竞态。

4. **完整 DoH / EDNS / DNS-JSON 协议面与防重绑定过滤**：
   - 支持 `GET` / `HEAD` / `POST` / CORS `OPTIONS`，对 `EDNS version > 0`、`OPCODE != 0`、`QCLASS != IN` 及结构性 `OPT` 错误统一返回封装于 HTTP `200 OK` 的标准 DNS 错误码（`BADVERS=16`、`NOTIMP=4`、`REFUSED=5`、`FORMERR=1`），守护 Chromium `DnsHTTPAttempt` 服务器健康度。
   - 支持 Google / Cloudflare `dns-json` 全参数（`name`、`type` 含 `TYPE<N>`、`cd`、`do`、`edns_client_subnet` 含 `0.0.0.0/0` 与 `::/0` 隐私退出及 `/24`、`/56` 钳制、`ct`、`random_padding`）；扩展 `BLOCKED_CIDRS` 覆盖全量 RFC 6890 保留地址空间并拦截上游 `TC=1` 截断包。

5. **零子请求抗主动回拨伪装面（当配置 `ENTRANCE` 时）**：
   - 明确不恢复易触发平台滥用风控与差分量测神谕（Timing/Header Oracle）的第三方 `PROXY` 反向代理。
   - 当配置合法 `ENTRANCE` 时，对根路径 `GET /`（及 `HEAD /`）返回零子请求的静态 HTML 页面（`200 OK`），其余非入口路径统一返回无差别的静态 HTML `404`，且 `${ENTRANCE}/health` 仅返回最小 `{"status":"ok"}`，不暴露内部上游与分流拓扑。

## 备选方案

- **对无 `OPT` 请求强行附加 `OPT` 以统一使用 EDNS Padding**：直接违反 RFC 6891 §6.1.1 `MUST NOT` 条款，会导致部分传统/嵌入式解析器将响应判为 `FORMERR` 丢弃；改为在 HTTP 层通过 `X-Padding` 补齐 `468B` 块边界，兼顾协议严格合规与传输层帧长混淆。
- **使用 `Cache-Control: public, max-age=<N>` 启用边缘共享缓存**：因响应依赖客户端连接 IP（ECS 派生）与国家码（`ServiceProfile` 激活），共享缓存会导致跨国/跨网段解析结果互相污染；采用 `private, max-age=<N>` 仅激活终端本地缓存，安全无串流。
- **恢复 `PROXY` 环境变量动态反代外部网站伪装**：每次主动探测均触发 Worker 出站子请求，不仅浪费并发连接配额、易因复刻第三方站点触发 Cloudflare 钓鱼/滥用风控封禁，且反代 RTT 与原生错误页的时序差异反而构成高精度指纹神谕；改为纯内存零子请求静态 HTML 响应。

## 影响与权衡

- **轻微带宽增量换取抗流量指纹能力**：`468` 字节块对齐填充（EDNS Option 12 或 `X-Padding`）使短响应平均增加约 200~400 字节传输负载，但消除了按精确字节长度反推查询域名的侧信道，且客户端私有缓存命中率提升后总体流量与请求数反而显著下降。
- **私有入口健康检查最小化**：未配置 `ENTRANCE` 时 `/health` 仍便于开箱自检，而配置 `ENTRANCE` 后 `${ENTRANCE}/health` 仅输出 `{"status":"ok"}`，内部诊断统一依托 Cloudflare Workers 原生 `observability` 日志完成。
