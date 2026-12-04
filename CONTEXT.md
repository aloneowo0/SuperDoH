# SuperDoH

运行于 Cloudflare Workers（`workerd`，无需 `nodejs_compat`）的 DoH 代理服务及跨运行时（Workers、Node.js、Bun、Deno、浏览器）TypeScript 工作区，包含根目录 Worker 与 `@superdoh/dns`、`@superdoh/ech-probe` 两个独立包。

## Language

**Sans-I/O**：不发起任何网络请求（不调用 `fetch()`、不打开套接字）的纯协议编解码与状态转换设计；`@superdoh/dns` 全部子路径均遵循此边界。

**线格式报文（Wire Message）**：符合 RFC 1035/6891 的二进制 DNS 报文（`Uint8Array` / `Bytes`），长度上限 65,535 字节。

**解析报文（ParsedMessage）**：经 `parseMessage` 解码得到的结构化 DNS 对象，携带 `questions`、`answers`、`authority`、`additional` 及只读头部快照字段；默认不生成展示字符串 `data`，需显式传入 `{ includeDisplay: true }`。

**RRset 失效追踪（Invalidated RRsets）**：按规范化域名（ASCII 小写、去末尾点）、记录类型与类别 `(name, rtype, class)` 记录已被修改的资源记录集合；编码时自动清除 `AD` 标志并仅剥离覆盖这些 RRset 的 `RRSIG`（问题段变更时清除 `AD` 与全部 `RRSIG`）。

**消息认证保护（TSIG / SIG(0) Guard）**：对携带 `TSIG`（type 250）或 `SIG(0)`（type 24，type_covered = 0）的报文禁止静默重新编码，必须通过 `strip_message_authentication: true` 显式剥离后才能输出。

**单次块填充（Single-Pass RFC 8467 Padding）**：在单次编码流程中按指定块大小（查询默认 128 字节、响应默认 468 字节）写入 EDNS(0) Option 12 零字节填充，使最终线格式长度精确对齐块边界。

**SVCB / HTTPS 服务参数（SvcParam）**：RFC 9460/9461 服务绑定参数（key `0`–`9` 含 `mandatory`、`alpn`、`no-default-alpn`、`port`、`ipv4hint`、`ech`、`ipv6hint`、`dohpath`、`ohttp`、`tls-supported-groups`，及保留未知参数）；AliasMode（`priority === 0`）不应用 ServiceMode 语义修改。

**ECHConfigList**：RFC 9849 / draft-18 的二进制或 Base64 编码 ECH 配置列表结构；仅解析结构本身不代表服务器身份已认证或服务端会接受 ECH。

**未认证探测（Unauthenticated Probe）**：`@superdoh/ech-probe` 默认入口执行的零 PKI TLS 1.3 探测；始终校验 `CertificateVerify`（叶证书 SPKI，强制规范 DER 与 RSA >= 2048 位）与 `Finished` 并写出客户端 `Finished`，但不验证 X.509 信任链与主机名（返回 `authenticated: false`）。

**认证探测（Verified Probe）**：`@superdoh/ech-probe/verified` 执行的完整 X.509 信任链与主机名探测；基于延迟索引的内置 Mozilla 根证书快照或调用方自定义 `caCertificates` 校验有效期、签名算法、密钥强度、CA 约束、DNS SAN 与 `nameConstraints`（返回 `authenticated: true`）。

**信任锚（Trust Anchors）**：用于认证探测的本地根证书集合（PEM 或规范 DER）；由 `parseTrustAnchors` 进行无网络结构化预检，不涉及在线 OCSP、CRL 或 CT 查询。

**套接字适配器（ProbeSocket / ConnectFn）**：将不同运行时的原生 TCP 传输（Workers `cloudflare:sockets`、Node/Bun/Deno `node:net` 或浏览器自定义连接器）统一为 WHATWG Streams 接口（`opened`、`closed`、`readable`、`writable`、`close()`）的抽象层。

**两阶段自动解析（Two-Stage Auto Flow）**：针对 `A` / `AAAA` 查询的默认自动路由模型；第一阶段经多上游并发竞速取得基准应答与候选地址，第二阶段在地区优化激活时按归属分类择优替换为优选或定制路由应答（未命中或降级时回退至第一阶段结果）。

**ECS 保护窗（ECS Protect Window）**：多上游并发竞速起始阶段的短暂优先窗口；窗口期内仅允许支持客户端子网（ECS）的上游正向应答立即胜出，暂存非 ECS 上游应答以优先保留就近调度精度。

**归属分类（Owner Classification）**：依据域名匹配规则或应答地址所属网络范围，将查询目标识别为特定 CDN 或服务提供方（如 `CF`、`CFT`、`VRC`、`META`、`GOOGLE` 等），作为触发二阶段路由与 ECH 注入的领域判据。

**优选域名替换（Preferred Domain Resolution）**：当目标归属受支持的 CDN（`CF` / `CFT` / `VRC`）且配置了对应优选域名时，向境外上游解析该优选域名并校验返回地址仍归属同一服务方后，以其地址集替换原始应答记录的优化策略。

**伪装入口（Camouflage Entrance）**：将 DoH、健康检查与前端界面统一挂载至私有路径前缀下，并将未命中该前缀的普通请求反向代理至外部源站（同时拒绝误路由至公开路径的 DoH 查询）的隐蔽部署模式。
