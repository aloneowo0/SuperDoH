# Native 规则配置 v1

本文件描述声明式 Native 配置，不再作为旧 `DNS_RULE_*` 环境规则格式的使用指南。Native 接受 JSON 数据，不执行用户 JavaScript/TypeScript，不加载目录插件，也不提供旧格式转换器。旧 `{ order, rules }` 结构不是 Native v1；提交给 Native 执行入口时会因不符合 schema 而失败。此文档和本地测试不代表 Worker 入口切换、生产部署或线上验收已经完成；入口/发布状态以独立迁移 gate 为准。

完整 schema、失败语义、条件限制与实现状态见[Native 配置 v1](native-config-v1.md)。历史环境规则与旧行为的逐项迁移边界见[迁移指南](migration.md)。

## 最小计划

```json
{
  "version": 1,
  "resources": {
    "dns": {
      "upstreams": {
        "primary": { "transport": "https", "url": "https://resolver.example/dns-query" }
      }
    }
  },
  "steps": [
    { "library": "dns", "operation": "query", "input": { "upstream": "primary" } },
    { "if": "input.response.rcode == 0", "then": [
      { "library": "dns", "operation": "setTtl", "input": { "ttl": 60 } }
    ] },
    { "end": "return" }
  ]
}
```

步骤按数组顺序执行。Native 在首个动作前预检整份配置树、条件、引用、资源和每个操作的静态输入；不可达分支和嵌套 `return` 之后的无效配置仍会被拒绝。网络仅由明确配置并执行的操作发起，不会因仅定义上游而访问网络。

## 控制流与结果

条件块采用 `{ "if": "CEL", "then": Step[], "else"?: Step[], "exports"?: string[] }`。then/else 使用独立词法作用域；`as` 将成功操作的业务 `value` 保存为命名结果，调用输入中的严格单键 `{ "ref": "results.name.path" }` 可读取此前可见结果。引用必须在当前位置作用域内绑定；前向引用、shadowing、未 export 的读取均在预检时拒绝。分支导出必须在每条可达正常退出路径上定义。

CEL 读取根为 `input`：`input.results` 是当前可见结果，`input.lastAction` 是最近动作的安全标量状态；DNS 条件投影提供 `input.query`、`input.original`、可用时的 `input.response`，以及受信任的 `input.client` / `input.edge` 属性。支持受限的布尔比较、`size`、存在性检查、普通 map 字段和常量字符串 map-key 索引，例如 `input.results.geo.addresses["192.0.2.9"].asn`。不支持数组、动态索引、用户函数或原型属性访问。CEL 的 `has(input.results.name)` 引用同样参与词法作用域预检。

操作默认必需；`onError` 只接受 `"throw"` 或 `"continue"`。可选动作失败时丢弃该动作候选状态，记录脱敏事件并更新 `lastAction`，但不产生 `as` 结果，也不清除此前已提交状态。任何条件失败、全局 deadline、取消或共享预算耗尽都不能由 `onError: "continue"` 吞掉。`{ "end": "return" }` 可在任意嵌套位置终止整条计划。

## 能力边界

- Library 调用形式为 `{ "library": id, "operation": name, "input": object, "as"?: name, "onError"?: policy }`。库由构建时 manifest 发现并静态注册；未知库/操作拒绝。含结果引用的输入必须有纯同步 `preflight(input, ValidationContext)`，完整校验全部静态字段；运行时先解析 Native 引用再调用正式 `validate`。
- DNS 通过 `resources.dns` 配置命名 HTTPS/TCP 上游、缓存与 ECS 等资源。DNS candidates 由 DNS session adapter 校验并原子提交；不接受 `library: "native"` 伪装 Native 内建能力。
- Native-owned data 配置位于 `resources.native`，步骤形式为 `{ "data": "loadList|matchDomain|matchIp|enrichAddress", "input": object, "as"?: name, "onError"?: policy }`。可通过宿主 options 注入 `embedded` 列表快照与按名 `bindings`；名单/地址归属的网络和缓存 I/O 只在显式 data action 执行时发生。细节见[`native-data.md`](native-data.md)。
- Native dispatcher 与 library 操作共用请求级网络/工作预算、deadline、取消和受控 platform ports。错误仅通过固定 code/message allowlist 暴露；不要记录原始配置、报文、URL、Secret、异常 message 或 stack。

## 错误与验证

静态无效配置使用 `INVALID_CONFIG`；运行期资源超限使用 `RESOURCE_LIMIT`；无效 DNS 查询使用 `INVALID_QUERY`；缺少响应使用 `NO_RESPONSE`；不可用命名结果使用 `NATIVE_RESULT_MISSING`。其余错误码及安全消息见实现和 Native 配置参考。公开 reporter 可保留有界嵌套 `location.steps`，不得据此输出未脱敏原始原因。

仓库聚焦验证命令为 `npm run build:libraries`、`npm run test:native` 和 `npm run typecheck`。相关本地 Workerd/固定端口验收不访问公网；本地通过不等同于生产路由切换、线上可达性、配额或 CPU 验收。不要把“目标架构存在”描述成“所有迁移 slice 已完成”。
