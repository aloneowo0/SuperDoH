/**
 * Privacy-preserving ECS desensitization (`ECS_OVERRIDE`):
 * - `undefined` (unset / blank): default behavior using client `CF-Connecting-IP`
 * - `'off'` / `'none'` / `'false'` / `'0'`: omit ECS completely
 * - `'auto'` / `'isp'`: synthesize a real Chinese ISP/province Local DNS `/24` surrogate
 *   solely from `request.cf` (`country`, `asn`, `asOrganization`, `regionCode`) without ever
 *   reading `CF-Connecting-IP` (prevents IPv4/IPv6 client subnet leakage)
 * - explicit public unicast IPv4 or IPv4 CIDR: clamp to at most `/24` network address
 *
 * Fail-closed privacy invariant: any malformed, private, CGNAT, loopback, reserved, or IPv6
 * string resolves to `{ mode: 'off' }` rather than silently leaking the real client IP.
 */

import { ip } from '@superdoh/dns';
import { matchCompiledBytes } from '../infra/cidr.js';
import type { ClientCfInfo, EcsOverrideConfig } from '../types.js';
import { BLOCKED_CIDRS, ECS_PREFIX4, formatIpv4, maskIpBytes } from './edns.js';

export type CnCarrier = 'ct' | 'cu' | 'cm' | 'edu';

export interface CarrierEcsTable {
  readonly default: string;
  readonly regions: Readonly<Record<string, string>>;
}

const OFF_TOKENS = new Set(['off', 'none', 'false', '0']);
const AUTO_TOKENS = new Set(['auto', 'isp']);

const CT_ASNS = new Set([
  4134, 4809, 4811, 4812, 4813, 4816, 4835, 4847, 17638, 17962, 17964, 17968, 23724, 24138, 38283,
  58461, 58466, 58519, 58542, 58543, 58563, 134764, 134770, 136195, 137693, 137718, 137753,
]);

const CU_ASNS = new Set([
  4837, 9929, 17621, 17622, 17623, 17816, 24139, 134542, 134543, 138421,
]);

const CM_ASNS = new Set([
  9808, 24400, 24547, 56040, 56041, 56042, 56044, 56046, 56047, 56048, 132525, 134810,
]);

const EDU_ASNS = new Set([4538, 23910, 24355]);

/**
 * Official public Local DNS `/24` base prefixes grouped by mainland China carrier and ISO-3166-2
 * province/municipality region code (with carrier-wide fallback in `default`).
 */
export const CN_CARRIER_ECS_TABLE: Readonly<Record<CnCarrier, CarrierEcsTable>> = {
  ct: {
    default: '202.96.128.0',
    regions: {
      AH: '61.132.163.0',
      BJ: '219.141.136.0',
      CQ: '61.128.128.0',
      FJ: '218.85.157.0',
      GD: '202.96.128.0',
      GX: '202.103.224.0',
      HA: '222.88.88.0',
      HB: '202.103.24.0',
      HE: '222.222.222.0',
      HN: '222.246.129.0',
      JS: '218.2.135.0',
      JX: '202.101.224.0',
      LN: '219.148.204.0',
      SC: '61.139.2.0',
      SD: '219.146.1.0',
      SH: '202.96.209.0',
      SN: '218.30.19.0',
      TJ: '219.150.32.0',
      ZJ: '202.101.172.0',
    },
  },
  cu: {
    default: '123.125.81.0',
    regions: {
      AH: '218.104.78.0',
      BJ: '202.106.0.0',
      CQ: '221.5.203.0',
      FJ: '58.22.96.0',
      GD: '210.21.196.0',
      HA: '202.102.224.0',
      HB: '218.104.111.0',
      HE: '202.99.160.0',
      HL: '202.97.224.0',
      HN: '58.20.127.0',
      JL: '202.98.0.0',
      JS: '221.6.4.0',
      LN: '202.96.69.0',
      SC: '119.6.6.0',
      SD: '202.102.128.0',
      SH: '210.22.70.0',
      SN: '221.11.1.0',
      TJ: '202.99.96.0',
      ZJ: '221.12.1.0',
    },
  },
  cm: {
    default: '211.136.192.0',
    regions: {
      AH: '211.138.180.0',
      BJ: '211.136.20.0',
      CQ: '211.139.5.0',
      FJ: '211.138.151.0',
      GD: '211.136.192.0',
      GX: '211.138.240.0',
      HA: '211.138.24.0',
      HB: '211.137.58.0',
      HE: '211.138.13.0',
      HN: '211.142.210.0',
      JS: '221.131.143.0',
      JX: '211.141.90.0',
      LN: '211.137.32.0',
      SC: '211.137.96.0',
      SD: '211.137.191.0',
      SH: '211.136.112.0',
      SN: '211.137.130.0',
      TJ: '211.137.160.0',
      ZJ: '211.140.13.0',
    },
  },
  edu: {
    default: '202.112.0.0',
    regions: {
      BJ: '166.111.8.0',
      GD: '202.112.14.0',
      HB: '202.114.0.0',
      JS: '202.119.32.0',
      SC: '202.115.64.0',
      SD: '202.194.15.0',
      SH: '202.120.2.0',
      SN: '202.117.0.0',
      ZJ: '210.32.32.0',
    },
  },
};

function detectCnCarrier(cfInfo: ClientCfInfo): CnCarrier | null {
  if (typeof cfInfo.asn === 'number' && Number.isInteger(cfInfo.asn)) {
    if (CT_ASNS.has(cfInfo.asn)) return 'ct';
    if (CU_ASNS.has(cfInfo.asn)) return 'cu';
    if (CM_ASNS.has(cfInfo.asn)) return 'cm';
    if (EDU_ASNS.has(cfInfo.asn)) return 'edu';
  }

  if (typeof cfInfo.asOrganization === 'string') {
    const org = cfInfo.asOrganization.trim().toLowerCase();
    if (org.includes('chinanet') || org.includes('telecom')) return 'ct';
    if (org.includes('unicom') || org.includes('cncgroup')) return 'cu';
    if (org.includes('mobile') || org.includes('cmnet') || org.includes('tietong')) return 'cm';
    if (org.includes('cernet') || org.includes('education')) return 'edu';
  }

  return null;
}

/**
 * Parse runtime `ECS_OVERRIDE` environment variable into an `EcsOverrideConfig`.
 * Fails closed to `{ mode: 'off' }` on any non-empty invalid, non-public, or IPv6 value.
 */
export function parseEcsOverride(raw: string | undefined): EcsOverrideConfig | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return undefined;

  const lower = trimmed.toLowerCase();
  if (OFF_TOKENS.has(lower)) return { mode: 'off' };
  if (AUTO_TOKENS.has(lower)) return { mode: 'auto' };

  const slashIdx = trimmed.indexOf('/');
  let addrPart = trimmed;
  let prefix: number | undefined;
  if (slashIdx !== -1) {
    if (trimmed.indexOf('/', slashIdx + 1) !== -1) {
      return { mode: 'off' };
    }
    addrPart = trimmed.slice(0, slashIdx).trim();
    const prefixStr = trimmed.slice(slashIdx + 1).trim();
    if (!/^(?:0|[1-9][0-9]?)$/.test(prefixStr)) {
      return { mode: 'off' };
    }
    const parsedPrefix = Number(prefixStr);
    if (!Number.isInteger(parsedPrefix) || parsedPrefix < 0 || parsedPrefix > 32) {
      return { mode: 'off' };
    }
    if (parsedPrefix === 0) {
      return { mode: 'off' };
    }
    prefix = parsedPrefix;
  }

  if (!ip.isPublic(addrPart)) {
    return { mode: 'off' };
  }
  const rawBytes = ip.parseBytes(addrPart);
  if (!rawBytes || rawBytes.byteLength !== 4) {
    return { mode: 'off' };
  }

  const effectivePrefix = Math.min(ECS_PREFIX4, prefix ?? ECS_PREFIX4);
  const masked = maskIpBytes(rawBytes, effectivePrefix);
  if (matchCompiledBytes(masked, BLOCKED_CIDRS)) {
    return { mode: 'off' };
  }
  const normalized = formatIpv4(masked);
  if (!ip.isPublic(normalized)) {
    return { mode: 'off' };
  }
  return { mode: 'static', ip: normalized };
}

/**
 * Resolve the effective client IP passed to the DNS pipeline after applying `ECS_OVERRIDE`.
 * In `'auto'` mode, `rawClientIp` is never read.
 */
export function resolveEffectiveClientIp(
  rawClientIp: string | null | undefined,
  cfInfo: ClientCfInfo | undefined,
  ecsOverride: EcsOverrideConfig | undefined,
): string | null | undefined {
  if (ecsOverride === undefined) {
    return rawClientIp;
  }
  if (ecsOverride.mode === 'off') {
    return null;
  }
  if (ecsOverride.mode === 'static') {
    return ecsOverride.ip;
  }

  if (cfInfo?.country?.trim().toUpperCase() !== 'CN') {
    return null;
  }
  const carrier = detectCnCarrier(cfInfo);
  if (carrier === null) {
    return null;
  }

  const table = CN_CARRIER_ECS_TABLE[carrier];
  const region = cfInfo.regionCode?.trim().toUpperCase() ?? '';
  return Object.prototype.hasOwnProperty.call(table.regions, region)
    ? table.regions[region]!
    : table.default;
}
