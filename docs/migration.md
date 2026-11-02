# 迁移到 Native 配置 v1

Native v1 是新的版本化声明式计划，不是旧 `DNS_RULE_*` JSON 的别名。它不读取旧规则组，不提供兼容层、自动转换器、配置生成器或逐字段 translator。`{ "order": ..., "rules": [...] }` 不是 Native v1；Native 执行入口会将它作为无效配置拒绝，而不是静默启用旧策略。请逐项人工重建、用固定离线测试验收，再按独立入口迁移/发布授权推进。此指南不表示现有 Worker 已切换、配置已部署或公网验收已通过。

- Native 配置参考：[rules.md](rules.md) 与[完整 v1 契约](native-config-v1.md)。
- Native data 能力参考：[native-data.md](native-data.md)。
- 当前生产/测试入口迁移状态必须以独立 HTTP/Worker gate 为准；不要因本地 schema 测试通过就切换线上配置。

## 不做自动翻译

| 旧规则语义 | Native v1 的人工重建方向 | 重要差异 |
| --- | --- | --- |
| `order`、命名 `DNS_RULE_*` 组、`rules` / `when` / `actions` | 组合一个 `{ version: 1, resources, steps }` 计划，按执行顺序列出调用和条件块 | Native 不保留旧环境变量分组/排序格式；不可直接复制旧 JSON |
| 隐式默认上游、策略组、成员优选、failover/race/retry | 在 `resources.dns` 配置命名上游，并在 `steps` 中明确请求；失败后用后续 CEL 条件和显式请求构造顺序回退 | 仅配置上游不会联网；没有隐式默认、自动重试、竞速或 response-adoption 策略 |
| `type` 风格旧动作 | 静态 Native library 调用 `{ library, operation, input }`，或 Native data 步骤 `{ data, input }` | 未知旧动作字段、旧操作名及伪装 `library: "native"` 均拒绝 |
| 旧条件对象 `{ field, op, value }`、集合条件 | 受限 CEL 条件块 `if`，显式读取 `input.query` / `input.response` / `input.results` / `input.lastAction` 等只读投影 | 不是旧条件语法的 1:1 映射；只支持文档列出的 CEL 子集与 map 数据，不执行用户函数 |
| 动作之间隐式共享变量或临时 JS 值 | 通过 `as` 保存明确的业务结果，并在后续输入中用严格 `{ "ref": "results.name.path" }` 读取 | 结果受词法作用域管理，需显式 `exports`；未绑定、未 export 或向前引用预检失败 |
| 旧 `onError` / 可选动作约定 | 省略或 `"throw"` 表示失败终止；仅显式 `"continue"` 可选 | 失败会回滚当前动作候选并保留安全失败 `lastAction`，不会生成命名结果；预算/取消/条件错误仍致命 |
| 域名/IP 列表和地址归属动作 | 使用 `resources.native` 和 `data: "loadList" / "matchDomain" / "matchIp" / "enrichAddress"` | 数据资源与 Native 控制流由 Native 所有，不作为 library registry 操作或用户代码运行 |
| 旧查询重写、响应编辑和 ECH 流程 | 对照 Native 配置参考，使用当前已注册的显式 DNS/ECH 操作与 Native 控制流逐项重建 | 不假设旧字段、模板、参数插值、默认厂商或自动 ECH source 在新 schema 中存在 |
| `transport: "tls"` DNS 上游 | 当前 Native DNS 上游只接受明确支持的 HTTPS 和普通 TCP 项 | 不自动改为 HTTPS/TCP，不降级、不切其他来源；DoT 范围取舍见 [ADR 0001](adr/0001-exclude-dot-from-current-scope.md) |

## 人工重建步骤

1. 盘点旧配置所表达的实际处理顺序、所有显式与隐式网络请求、状态变化、失败分支、列表来源、ECH 数据来源及信任假设。不要只把 JSON key 机械改名。
2. 将敏感 URL/凭据与 JSON 计划分离，使用部署宿主明确支持的 Secret binding 注入；禁止把 Secret 放入仓库、示例、测试固定日志或命令行参数。Native 的 `options.bindings` 只应接收配置显式引用的名称和值，不传入整个环境对象。
3. 写出 `resources.dns` 和 `resources.native` 的资源清单，确认每项能力都是显式配置；未使用资源也必须满足完整静态验证。所有网络工作都应对应一个明确的步骤。
4. 按旧的业务顺序手工组织 `steps`、`if/then/else`、`as` 与 `exports`。先定义正常成功流，再单独表达可选失败后希望执行的下一步；不要把“上游返回合法 SERVFAIL/REFUSED”与“传输或协议失败”混成同一条件。
5. 检查 CEL 中读取的结果别名在每个词法位置已定义/导出；结果引用必须使用单键 `{ "ref": "results.name.path" }`。动态索引、数组或任意对象 path 不属于受支持的 CEL 数据形状。
6. 用保留示例域名与固定 wire bytes 构造本地回归，验证成功响应、无响应、候选回滚、错误 code、步骤路径、网络调用数量及预算。确认所有未选分支的无效配置也会预检失败。
7. 在授权的独立入口/部署 gate 完成前，保持生产配置不变。不要通过运行 Native 单测、构建 registry 或本地 Miniflare 结果推断线上可达性、CPU、账户配额或生产部署状态。

## 明确不兼容的格式

Native 入口只接受 v1 顶层字段 `version`、可选 `resources` 与非空 `steps`；顶层旧 `order`/`rules`、旧组对象、旧 `type` 动作、未知字段或未知引用均不作为旧 schema 回退信号。它们会在 Native 预检时以固定脱敏配置错误拒绝。不存在通过空的旧配置、`onError: "continue"`、不命中分支或嵌套 `return` 绕过预检的路径。

该拒绝规则说明的是 Native v1 的输入契约；它本身不声称仍在单独 gate 中的 HTTP/Worker 旧入口已移除，也不代表用户现有部署会自动转换。迁移前应确认当前部署究竟调用哪个入口，并按独立发布计划安排切换。

## 本地检查

在仓库当前配置允许的情况下，运行 `npm run build:libraries`、`npm run test:native` 与 `npm run typecheck`，再执行明确分配的 Native 离线入口验收。测试不应访问公共 DNS、外部列表、公共 ECH 服务或其他公网目标；使用 `.invalid` 固定端点、注入端口和真实 DNS wire 编解码验证边界。完整测试列表及当前 gate 以代码库脚本和协作验收记录为准。
