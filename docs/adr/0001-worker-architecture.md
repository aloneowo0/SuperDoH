# 基于独立协议包的 SuperDoH Worker 架构

Status: accepted

## 背景

SuperDoH 将底层 DNS 线格式编解码与 TLS 1.3 ECH 探测能力拆分为两个跨运行时独立包（`@superdoh/dns` 与 `@superdoh/ech-probe`）后，需要在工作区根目录重新构建完整的 Cloudflare Workers DoH 代理服务，同时兼顾边缘冷启动开销、热路径内存分配、DNSSEC 协议语义安全，以及 Meta ECH 密钥轮换下的长期可用性。

## 决策

1. **无 `nodejs_compat` 的根工作区 TypeScript Worker**：根目录 Worker（`src/index.ts`）通过 `package.json` 的 `"workerd"` 条件导出直接消费 `@superdoh/dns`（`.`、`./doh`、`./ech`）与 `@superdoh/ech-probe`（`.`），完全运行于标准 Web / WinterCG API 与 `cloudflare:sockets` 之上，不启用 `nodejs_compat`。DNS 报文解析、EDNS(0)/ECS/EDE 改写、DNSSEC RRset 失效追踪与 RFC 8484 Wire/JSON 转换全部下沉至 Sans-I/O 的 `@superdoh/dns`，Worker 层仅负责路由、并发编排与缓存策略。
2. **单次解析、零 `Response.clone()` 热路径与延迟区间合并 CIDR 匹配**：
   - 上游响应流仅读取一次为有界 `Uint8Array`（上限 65,535 字节），未采纳或非 200 响应立即调用 `body.cancel()` 释放流，全程不使用 `Response.clone()`。
   - 每个上游响应仅通过 `matchResponse` 与 `extractIps` 校验并提取一次原始 4/16 字节地址；第一阶段竞速结果直接向第二阶段传递 `ExtractedIp[]`，归属分类与地址合并均在原始字节上完成，避免二次解析 DNS 报文或反复格式化 IP 字符串。
   - GeoIP 与 Vercel CIDR 列表采用 `LazyCidrMatcher`（`src/cidr.ts`），在首次查询时才将网段编译为排序且合并的不相交区间（IPv4 使用紧凑 `Uint32Array` 区间对，IPv6 使用 128 位 `bigint` 区间数组），使模块加载与 Worker 冷启动耗时保持 0 ms，单次地址匹配复杂度为 `O(log N)`。
3. **以纯动态 TLS 1.3 ECH 探测替代静态硬编码 `META_ECH_B64`**：
   - Meta 会定期轮换边缘节点的 TLS 1.3 ECH 公钥配置，硬编码在源码或构建产物中的静态 `META_ECH_B64` 必然随时间过期失效。
   - Worker 改为在运行期通过 `@superdoh/ech-probe`（底层经 `cloudflare:sockets` 连接 `META_ECH_PROBE_TARGETS`）执行零 PKI TLS 1.3 握手并提取实时 `retry_configs`，经 `parseEchConfigList` 校验后写入模块级缓存（10 分钟新鲜期、1 小时故障陈旧回退），并对并发刷新请求执行单飞合并（in-flight coalescing）；合成 Meta `HTTPS(65)` 应答时直接构造无 CNAME 链的 ServiceMode 记录（`priority = 1, target = "."`）。

## 影响与权衡

- **WASM 产物体积**：引入 `@superdoh/dns`（Rust `domain` 编译的 WASM 内核）后，Worker 打包体积约为 ~198 KiB（gzip），高于纯手写字节切片解析器，但远低于 Cloudflare Workers Free（3 MB）与 Paid（10 MB）压缩体积上限，换取了完整的压缩指针防环、38 种记录类型支持及自动 `AD` / `RRSIG` 失效处理。
- **Free 计划并发出站连接预算**：Cloudflare Workers Free 计划限制单次入站请求最多同时打开 6 个出站连接（`fetch` 与 `cloudflare:sockets` 共享上限）。当 Meta ECH 缓存冷启动未命中时，动态 TLS 套接字探测会与上游 DoH 查询共享该配额；实现上通过按序尝试探测目标、并发单飞合并与 10m/1h 缓存降低触发频率，Free 计划部署建议将 `autoConcurrency` 调低至 `4`–`5` 以留出连接余量。
