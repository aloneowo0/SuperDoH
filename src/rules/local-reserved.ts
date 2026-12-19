/**
 * 本地 0ms `NXDOMAIN` 拦截的系统保留域、内网后缀与私网/环回/ULA 反向 `PTR` 规则。
 */

import { normalizeDomainName } from '@superdoh/dns';

const SYSTEM_AND_PRIVATE_SUFFIXES: readonly string[] = [
  'use-application-dns.net',
  'resolver.arpa',
  'localhost',
  'local',
  'lan',
  'home.arpa',
  'wpad',
];

const RESERVED_PTR_V4_SUFFIXES: readonly string[] = [
  '10.in-addr.arpa',
  '127.in-addr.arpa',
  '254.169.in-addr.arpa',
  '168.192.in-addr.arpa',
  '16.172.in-addr.arpa',
  '17.172.in-addr.arpa',
  '18.172.in-addr.arpa',
  '19.172.in-addr.arpa',
  '20.172.in-addr.arpa',
  '21.172.in-addr.arpa',
  '22.172.in-addr.arpa',
  '23.172.in-addr.arpa',
  '24.172.in-addr.arpa',
  '25.172.in-addr.arpa',
  '26.172.in-addr.arpa',
  '27.172.in-addr.arpa',
  '28.172.in-addr.arpa',
  '29.172.in-addr.arpa',
  '30.172.in-addr.arpa',
  '31.172.in-addr.arpa',
];

const RESERVED_PTR_V6_SUFFIXES: readonly string[] = [
  '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa',
  '8.e.f.ip6.arpa',
  '9.e.f.ip6.arpa',
  'a.e.f.ip6.arpa',
  'b.e.f.ip6.arpa',
  'c.f.ip6.arpa',
  'd.f.ip6.arpa',
];

function matchesDomainOrSubdomain(normalized: string, suffix: string): boolean {
  return normalized === suffix || normalized.endsWith(`.${suffix}`);
}

/**
 * Match system-reserved, private-network, and private/loopback/link-local/ULA reverse PTR domains.
 */
export function isLocalReservedDomain(qname: string): boolean {
  const normalized = normalizeDomainName(qname);
  if (normalized === '.' || normalized === '') return false;

  for (let i = 0; i < SYSTEM_AND_PRIVATE_SUFFIXES.length; i++) {
    if (matchesDomainOrSubdomain(normalized, SYSTEM_AND_PRIVATE_SUFFIXES[i]!)) {
      return true;
    }
  }

  if (normalized.endsWith('.in-addr.arpa')) {
    for (let i = 0; i < RESERVED_PTR_V4_SUFFIXES.length; i++) {
      if (matchesDomainOrSubdomain(normalized, RESERVED_PTR_V4_SUFFIXES[i]!)) {
        return true;
      }
    }
    return false;
  }

  if (normalized.endsWith('.ip6.arpa')) {
    for (let i = 0; i < RESERVED_PTR_V6_SUFFIXES.length; i++) {
      if (matchesDomainOrSubdomain(normalized, RESERVED_PTR_V6_SUFFIXES[i]!)) {
        return true;
      }
    }
    return false;
  }

  return false;
}
