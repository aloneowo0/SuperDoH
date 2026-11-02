# Native 配置 v1（实现状态）

Native v1 是版本化 JSON 对象，不接受旧的 `DNS_RULE_*` 规则组：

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
    {
      "library": "dns",
      "operation": "query",
      "input": { "upstream": "primary" }
    },
    {
      "library": "dns",
      "operation": "addRecords",
      "input": {
        "records": [
          { "name": { "from": "query.name" }, "type": "A", "class": 1, "ttl": 60,
            "rdata": { "A": { "addr": "192.0.2.7" } } }
        ]
      }
    },
    { "end": "return" }
  ]
}
```

`steps` 顺序就是执行顺序。每个 library 调用只包含 `library`、`operation`、`input` 及可选 `as` / `onError`；Native data 步骤使用 `{ "data": "operationName", "input": {}, "as"?: "name", "onError"?: "continue"|"throw" }`。未知字段、库、操作以及无效静态输入均拒绝。配置预检整个步骤数组和全部已声明资源后才执行第一步。含 Native 结果引用的库操作必须实现纯同步 `preflight(input, ValidationContext)`，预检原始动态输入中的所有静态字段；缺少此接口的操作 fail closed。执行时 Native 先解析引用，再调用正常 `validate`。可省略末尾终止步骤，按顺序执行至计划结束；`{ "end": "return" }` 可位于任意嵌套位置并终止整条计划。DNS answer/record 操作的 `record.name` 可使用 `{ "from": "query.name" }` 或 `{ "from": "original.name" }`，静态校验保存引用，实际名称在操作执行时基于当前查询解析。

`resources.dns.upstreams` 是显式命名的 HTTPS/TCP 上游集合；不提供默认上游。定义（包括未被步骤引用的定义）均在执行前校验且不会触网。`dns.query` 必须指定 `{ "upstream": "name" }`；DNS 操作没有隐式网络访问。HTTPS/TCP 和未来接入的网络动作通过 execution-scoped platform ports 共用请求网络预算及取消信号。Worker 缓存读取要求字节上限并支持取消；默认隔离端口拒绝网络与缓存操作。

Native 的通用执行接缝为 `executeNative(queryWire, config, { session, ports, limits, signal, registry? })`，DNS 应用入口 `executeDnsPlan` 绑定 DNS session adapter。Native 不解释 DNS 模型或候选值；session adapter 拥有初始化、只读视图、候选验证/提交及最终编码。库操作通常返回 `{ candidate?, value? }`；Native 只在 session adapter 验证候选后提交。依赖服务继承同一事务、取消、预算及平台端口。预检中的 `resolveResource(libraryId, resourceName, key)` 仅允许自身或已声明依赖的已声明资源，并读取准备好的配置，不执行 I/O。

候选生产操作也可调用 `OperationContext.prepareCandidate(candidate, evidence?)`，并在结果中返回同一个对象身份及其不透明令牌：`{ candidate, preparedCandidate, value? }`。Native 将令牌交还 session，不再重复 prepare；session 令牌绑定精确的前态、事务及 candidate 对象，只能消费一次，拒绝 stale、跨事务、跨状态、换对象和 replay。采用 wire evidence 时 candidate 是不含字段的空对象标识，状态完全来自 evidence：`dns-query-wire` 带 `queryWire`；`dns-response-wire` 带 `responseWire`，可选 `responseIdentity: "current"|"original"` 及 RRset/authentication 失效声明。session 复制并限额校验 wire，检查 DNS query/response identity、EDNS/ECS 和记录数，按声明验证 AD/RRSIG 失效，再解析、冻结一个独立快照。只有 ID、question、RD/CD 和 message-authentication 边界均已与客户端一致时才直接复用 source wire；否则 session 执行客户端身份恢复。未使用 producer callback 的操作仍走兼容候选 prepare 路径。此接缝避免连续记录编辑由 Native 对同一候选再次整包编解码。

`dns.answer` 使用 DNS-WASM 完成记录 RDATA、响应构建与原始查询身份对应；合成响应不会继承查询的 AD 位。`dns.query` 使用命名上游。DNS records 操作为 `addRecords`、`removeRecords`、`replaceRecords`、`setTtl`、`setRecordName` 和 `rewriteQuery`；编辑以候选响应原子提交，CEL selector 通过 Native 的共享 predicate 端口编译和限额求值。记录选择不产生网络副作用。

## 条件块、结果作用域与最近动作（#33）

条件步骤的公开形状固定为 `{ "if": "CEL source", "then": Step[], "else"?: Step[], "exports"?: string[] }`。then/else 各自创建词法子作用域，不提供额外 `scope` 字段。块内调用可用 `as` 绑定 `OperationResult.value`；输入可用严格单键 `{ "ref": "results.name.path" }` 读取此前可见结果。结果必须为有界、深只读的 JSON 标量/普通对象；禁止向前引用、重复绑定、shadowing、原型属性访问及从未 export 的块内读取。子块可读祖先结果，但只能通过 `exports` 向父块发布本块结果。

同一 export 名称可以在互斥的 then/else 分支分别定义；父块已绑定名和保留名不能重复 export。每条可达正常退出路径必须定义声明的 export。`onError` 只允许 `"continue"` 或 `"throw"`，默认 `"throw"`；可选动作失败会回滚该动作的 DNS 候选并记录安全的失败 `lastAction`，不会制造结果值。之后若依赖该缺失结果，执行以明确的 missing-result 错误失败，不当作 `undefined` 继续。

`{ "end": "return" }` 可位于任意嵌套步骤并终止整条计划；无论条件是否选择、或 terminal 是否提前退出，整棵配置树均须在第一项动作前完成结构、引用、CEL 与操作预检。条件 CEL 中 `input.results.<name>` 及 `input.results["name"]` 的结果别名必须在当前位置词法可见；即使位于 `has(...)`、常量永假分支或向前引用，也会在执行前拒绝未绑定/未 export 的名称。分支 CEL 的读取根为 `input`，其中 `input.results` 是当前可见结果，`input.lastAction` 是最近动作的只读标量状态（`success`、`actionType`、可选安全 `code`）；`lastAction` 与 `results` 独立，且不会被未命中分支/纯条件求值更新。DNS session 通过只含标量的条件投影提供 `input.query`、`input.original`、存在响应时的 `input.response`（包括 RCODE），以及可信 `input.client` / `input.edge` 属性。CEL 允许普通 map 字段和常量字符串 map-key 索引，不接受数组、动态索引键或原型属性。全局取消、整体 deadline 与共享资源预算耗尽为致命错误，不能由 `onError:"continue"` 吞掉。

Native-owned data capability 不伪装成库：配置位于 `resources.native`，支持 `loadList`、`matchDomain`、`matchIp`、`enrichAddress`。数据步骤沿用 Native 的别名、结果引用、分支、事务错误与共享网络/缓存预算；可用 `options.embedded` 提供内嵌列表快照，并用 `options.bindings` 传入显式命名的 URL 值。数据结果如 `{ addresses: { "192.0.2.9": { asn: 64512 } } }` 可通过 `input.results.geo.addresses["192.0.2.9"].asn` 条件读取。

## Library declarations

项目库声明放在 `lib/<directory>/manifest.json`，字段为 `id`、严格 `version`、受支持的 `apiVersion`、精确版本 `dependencies`、公开 `operations`、`services` 和 `resources`。构建脚本验证实现导出及声明一致，然后生成静态模块引用和公开 allowlists 到 `src/generated/libraries.js`。运行期不扫描目录或下载代码。生产构建只发现 `lib/` 下的库；Native 测试通过独立生成的测试注册表加载 `test/native/fixtures/` 中的 sample，不将测试操作打进生产 registry。

当前已实现并由本地回归覆盖的切片包括 versioned config、全树预检、事务候选、prepared candidate wire evidence、共享请求预算、命名 DNS upstream、DNS answer/query 和六个 DNS records 操作、结果别名/引用、嵌套分支与 exports、`lastAction`、可选动作失败策略、Native-owned data steps 及只读 CEL 条件投影。候选回归覆盖 stale/cross-state/cross-transaction/candidate-identity/replay/mutation snapshot，以及连续 changed edits 的 prepare 次数与最终 wire reuse；输入名称和扩展 RCODE、改写问题后的 AD/RRSIG 边界也有固定测试。Native 使用静态 library registry，动态结果引用要求纯同步 `preflight`。CEL 仅通过约定的 predicate port 提供；不支持用户代码、数组、动态 map 索引或旧 schema 自动转换。此处不代表 Native epic、Worker/HTTP 入口切换、线上部署或 CPU/公网验收全部完成。
