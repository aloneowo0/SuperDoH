/**
 * SuperDoH 用户配置文件
 *
 * scripts/build-config.mjs 读取本文件 -> 生成 src/generated/config.ts 与 src/generated/templates.ts -> 打包进 Worker。
 * 修改本文件后重新部署（Workers Builds 会自动触发）生效。
 *
 * configured:
 *   0 = 首次配置模式（使用内置默认 Google + Cloudflare 上游运行，无地区优化，首页显示配置向导）
 *   1 = 正式运行模式（按下方配置生成）
 */
export default {
  configured: 0,

  // ── 上游 ──────────────────────────────────────────
  upstreams: {
    google: true,
    cloudflare_Public: true,
    // quad9: false,
    // adguard: false,
    // opendns: false,
    // yandex: false,
    // dnspod: false,
    // alidns: false,
    // '360': false,
    // nextdns: false,
  },

  // ── ECS / DNS 调优 ────────────────────────────────
  ecsPrefix4: 24,
  ecsPrefix6: 56,
  // 应答 IP 黑名单（CIDR，空格分隔）
  blockedCidrs: '127.0.0.0/8 0.0.0.0/32 ::/128 ::1/128',
  // AUTO 竞速并发上游数（0 = 全部上游；Free 计划建议 4-6）
  autoConcurrency: 6,
  ecsProtectMs: 20,
  hardTimeoutMs: 800,
  metaHardTimeoutMs: 800,
  metaCollectWindowMs: 50,
  metaMaxIps: 4,
  preferredTimeoutMs: 300,
  // 日志级别：debug / info / warn / error / none
  logLevel: 'info',

  // ── 地区优化（键为 ISO 国家码如 CN 或 * 全球通配）──
  regions: {
    // CN: {
    //   preferredCf: 'cf.090227.xyz',
    //   preferredCft: 'worker.cloudfront.182682.xyz',
    //   preferredVrc: 'worker.vercel.182682.xyz',
    //   remap: 'twimg.com twitter.com x.com t.co pixiv.net',
    //   ech: true,
    //   google: true,
    // },
  },

  // ── 构建期远程数据源 ──────────────────────────────
  geoipUrl: 'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/',
  cealingHostUrl: 'https://gitlab.com/SpaceTimee/Cealing-Host/raw/main/Cealing-Host.json',
  fetchGoogleProxy: true,
};
