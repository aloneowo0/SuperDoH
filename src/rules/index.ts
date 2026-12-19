/**
 * CN optimization rule & provider registry.
 *
 * 二开新增渠道的 3 步接入指南：
 * 1. 在 `src/types.ts` 的 `ServiceGroup` 联合类型中新增渠道名（例如 `'akamai'`），并按需在 `PreferredDomainsConfig` / `src/config.ts` 中添加配置项。
 * 2. 在 `src/rules/<name>.ts` 中实现并导出符合 `ProviderResolver` 签名的解析函数（如需 CIDR 分类，同步更新 `src/pipeline/classify.ts` 与 `src/rules/types.ts` 的 `cidrsForGroup`）。
 * 3. 在下方 `PROVIDERS` 注册表及 `ALL_OPTIMIZABLE_GROUPS` 中挂载新渠道（TypeScript `satisfies Record<OptimizableGroup, ProviderResolver>` 会自动校验穷尽性）。
 */

import type { AddressSet } from '../types.js';
import { fastlyProvider, translateFastlyIpv4Slots } from './fastly.js';
import { googleProvider } from './google.js';
import { metaProvider } from './meta.js';
import { createPreferredProvider } from './preferred.js';
import {
  extractValidRecordTtl,
  type OptimizableGroup,
  type ProviderContext,
  type ProviderLookupRequest,
  type ProviderResolver,
} from './types.js';

export const ALL_OPTIMIZABLE_GROUPS: readonly OptimizableGroup[] = [
  'cf',
  'cft',
  'vrc',
  'meta',
  'google',
  'fastly',
];

export const PROVIDERS = {
  cf: createPreferredProvider('cf'),
  cft: createPreferredProvider('cft'),
  vrc: createPreferredProvider('vrc'),
  meta: metaProvider,
  google: googleProvider,
  fastly: fastlyProvider,
} satisfies Record<OptimizableGroup, ProviderResolver>;

export const RULE_RESOLVERS = PROVIDERS;

/**
 * Resolve unified `{ v4, v6, ttl }` optimized addresses for a classified `CN` service group.
 * Never caches empty address sets; returns `null` when optimization fails without fallback.
 */
export async function resolveAddressSet(
  req: ProviderLookupRequest,
): Promise<AddressSet | null> {
  const { group, ...ctx } = req;
  return PROVIDERS[group](ctx);
}

export {
  extractValidRecordTtl,
  translateFastlyIpv4Slots,
  type OptimizableGroup,
  type ProviderContext,
  type ProviderLookupRequest,
  type ProviderResolver,
};
