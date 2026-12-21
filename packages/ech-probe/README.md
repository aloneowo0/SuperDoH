<div align="center">
  <img src="../../assets/logo.svg" width="84" height="84" alt="@superdoh/ech-probe logo" />

  # `@superdoh/ech-probe`

  *面向 Cloudflare Workers、Node.js 与浏览器的轻量级 TLS 1.3 ECH 配置探测器*

  [![Version](https://img.shields.io/badge/version-0.1.0-0EA5E9?style=flat-square)](./package.json)
  [![Bundle Size](https://img.shields.io/badge/zero--PKI_bundle-%3C25_KB-10B981?style=flat-square)](#子路径导出)
  [![Runtimes](https://img.shields.io/badge/runtimes-Workers_%7C_Node_%7C_Deno_%7C_Bun_%7C_Browser-F38020?style=flat-square&logo=cloudflare&logoColor=white)](#子路径导出)
  [![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?style=flat-square&logo=typescript&logoColor=white)](./tsconfig.json)
  [![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square)](./LICENSE)

  [特性](#特性) • [子路径导出](#子路径导出) • [快速上手](#快速上手) • [安全模型](#安全模型) • [源码构建](#源码构建)
</div>

`@superdoh/ech-probe` 通过发起携带受控外部 GREASE / 无效 ECH 扩展的真实 TLS 1.3 握手，从目标边缘节点提取实时下发的 RFC 9849 `retry_configs`（`ECHConfigList`）。默认主入口保持小于 **25 KB** 的极小打包体积，同时提供按需树摇隔离的完整 X.509 信任链校验子路径。

> [!TIP]
> 在需要极小冷启动体积的边缘 Worker 中直接导入 `@superdoh/ech-probe`，约 760 KB 的 PKI 校验器与 Mozilla 根证书快照会被打包器 100% 剔除（Tree-Shaken）。

## 特性

- **零 PKI 轻量主入口（`< 25 KB`）**：基于标准 WebCrypto 与精简 DER SPKI 解析器完成完整 TLS 1.3 握手，强制校验服务端 `CertificateVerify` 签名（RSA-PSS `>= 2048` 位、ECDSA P-256 / P-384 / P-521、Ed25519）与 `Finished` MAC，并返回结构化 `retry_configs`（标记 `authenticated: false`）。
- **按需 X.509 信任链认证（`./verified`）**：内置按签发者主题惰性检索的 Mozilla 根证书库，支持自定义 PEM / DER 根证书（`caCertificates`）、SAN 域名核验与 RFC 5280 `nameConstraints` 校验（标记 `authenticated: true`）。
- **纯离线配置解析器（`./config`）**：零网络、零 PKI 依赖的纯 JS RFC 9849 `ECHConfigList` 二进制与 Base64 解析器（`< 10 KB`）。
- **跨运行时传输适配**：在 Cloudflare Workers（`no_nodejs_compat`）中自动使用 `cloudflare:sockets`，在 Node.js / Bun / Deno 中自动使用 `node:net`，在浏览器或代理隧道中支持通过 `probeWithConnect(connect, options)` 注入任意流式连接器。

## 子路径导出

| 导入路径 | 运行时传输层 | 包含内容 |
| --- | --- | --- |
| `@superdoh/ech-probe` | `workerd` (`cloudflare:sockets`)、`node` (`node:net`)、`browser` (注入式) | `probeEch`、`probeWithConnect`、`parseEchConfigList`、`EchProbeError`（不含 PKI 与根证书库） |
| `@superdoh/ech-probe/verified` | `workerd`、`node`、`browser` | `probeEchVerified`、`probeEch`（多态）、`probeWithConnectVerified`、`parseTrustAnchors`、`parseEchConfigList` |
| `@superdoh/ech-probe/config` | 纯 JS（零网络、零 PKI） | `parseEchConfigList`、`EchProbeError` 及配置结构类型 |

## 快速上手

### 1. Cloudflare Workers 零 PKI 快速探测

适用于仅需低开销获取边缘 CDN 实时轮换公钥的场景（`no_nodejs_compat` 兼容）：

```ts
import { probeEch } from '@superdoh/ech-probe';

export default {
  async fetch(): Promise<Response> {
    const result = await probeEch({
      hostname: 'cloudflare-ech.com',
      alpn: ['h2', 'http/1.1'],
      timeoutMs: 5000,
    });

    return Response.json({
      authenticated: result.authenticated, // false
      base64: result.base64,
      configs: result.configs.length,
    });
  },
};
```

### 2. 开启完整 X.509 证书链与主机名校验（`./verified`）

对目标服务器证书链、有效期、密钥强度与 `subjectAltName` 执行严格认证：

```ts
import { probeEchVerified } from '@superdoh/ech-probe/verified';

export default {
  async fetch(): Promise<Response> {
    const result = await probeEchVerified({
      hostname: 'cloudflare-ech.com',
      timeoutMs: 5000,
    });

    return Response.json({
      authenticated: result.authenticated, // true
      serverName: result.serverName,
      base64: result.base64,
    });
  },
};
```

### 3. Node.js / Bun / Deno 指定直连 IP 与自定义信任锚

支持将连接目标 `hostname`（如优选边缘 IP）与 TLS SNI `serverName` 分离：

```ts
import { probeEch } from '@superdoh/ech-probe';
import { parseTrustAnchors, probeEchVerified } from '@superdoh/ech-probe/verified';

// 1. 向指定边缘 IP 发起握手并提取目标 SNI 的 retry_configs
const fast = await probeEch({
  hostname: '1.1.1.1',
  serverName: 'cloudflare-ech.com',
  port: 443,
  alpn: ['h2'],
});

// 2. 带完整 X.509 信任链认证的探测
const verified = await probeEchVerified({
  hostname: 'cloudflare-ech.com',
  timeoutMs: 8000,
});

// 3. 离线预检内置或自定义 PEM/DER 根证书集合
const roots = parseTrustAnchors();
console.log(fast.base64, verified.authenticated, roots.length);
```

### 4. 纯离线解析 `ECHConfigList`（`./config`）

```ts
import { parseEchConfigList } from '@superdoh/ech-probe/config';

// 2 字节总长度前缀 + 单条或多条 ECHConfig 条目
const wireBytes = new Uint8Array([0x00, 0x06, 0xfe, 0x0e, 0x00, 0x02, 0x01, 0x02]);
const list = parseEchConfigList(wireBytes);
console.log(list.base64, list.configs);
```

## 安全模型

- **未认证探测模式（`@superdoh/ech-probe`）**：始终校验证书叶节点公钥的 TLS 1.3 `CertificateVerify` 签名与服务端 `Finished` MAC（防止被动篡改与非 TLS 1.3 降级），但**不验证** X.509 签发链与主机名归属（结果固定返回 `authenticated: false`）。
- **认证探测模式（`@superdoh/ech-probe/verified`）**：在此基础上额外执行规范 DER 校验、证书有效期窗口、弱签名算法拦截（拒绝 SHA-1 与弱参数 RSA-PSS）、RSA `>= 2048` 位限制、CA `basicConstraints` / `pathLenConstraint` / `keyUsage` / `extendedKeyUsage`、叶证书 DNS `subjectAltName` 匹配及 RFC 5280 `nameConstraints` 检查（结果返回 `authenticated: true`）。

> [!WARNING]
> 为防止误以为已启用证书链验证，若从默认入口 `@superdoh/ech-probe` 调用 `probeEch` 时传入 `verifyCertificate: true` 或 `caCertificates`，函数会立即抛出 `TypeError` 并提示切换至 `@superdoh/ech-probe/verified`。

## 源码构建

```bash
node packages/ech-probe/scripts/build.mjs
```
