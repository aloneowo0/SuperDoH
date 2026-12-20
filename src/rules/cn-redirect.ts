/**
 * Domestic CN domain matcher and `DNS302` environment flag parser for
 * zero-subrequest HTTP 302 redirection to Alibaba Public DoH (`223.5.5.5`).
 */

import { CN_DIRECT_TLDS, CN_EXACT_DOMAINS, CN_SUFFIX_BLOB } from '../data/cn-domains.js';

export const DEFAULT_CN_REDIRECT_URL = 'https://223.5.5.5/dns-query';

const DIRECT_TLD_SET: ReadonlySet<string> = new Set([
  ...CN_DIRECT_TLDS,
  '中国',
  '中國',
  '政务',
  '网络',
  '公司',
]);

let lazyExactSet: Set<string> | null = null;
let lazySuffixSet: Set<string> | null = null;

function ensureDomainSets(): { exact: Set<string>; suffix: Set<string> } {
  if (lazyExactSet === null || lazySuffixSet === null) {
    lazyExactSet = new Set(CN_EXACT_DOMAINS);
    lazySuffixSet = new Set(
      CN_SUFFIX_BLOB.length > 0 ? CN_SUFFIX_BLOB.split('\n') : [],
    );
  }
  return { exact: lazyExactSet, suffix: lazySuffixSet };
}

/**
 * Return `true` when `rawQname` matches a Chinese direct TLD (O(1) fast path,
 * avoiding lazy initialization of the suffix set) or any entry in
 * `CN_EXACT_DOMAINS` / `CN_SUFFIX_BLOB`.
 */
export function isCnRedirectDomain(rawQname: string): boolean {
  let end = rawQname.length;
  while (end > 0 && rawQname.charCodeAt(end - 1) === 46 /* '.' */) {
    end--;
  }
  let start = 0;
  while (start < end && rawQname.charCodeAt(start) === 46 /* '.' */) {
    start++;
  }
  if (start >= end) {
    return false;
  }

  const clean = rawQname.slice(start, end).toLowerCase();
  const lastDot = clean.lastIndexOf('.');
  if (lastDot === -1) {
    return false;
  }

  const tld = clean.slice(lastDot + 1);
  if (DIRECT_TLD_SET.has(tld)) {
    return true;
  }

  const { exact, suffix } = ensureDomainSets();
  if (exact.has(clean)) {
    return true;
  }

  let pos = 0;
  while (pos < lastDot) {
    if (suffix.has(clean.slice(pos))) {
      return true;
    }
    const nextDot = clean.indexOf('.', pos);
    if (nextDot === -1 || nextDot >= lastDot) {
      break;
    }
    pos = nextDot + 1;
  }
  return false;
}

/**
 * Parse runtime `DNS302` boolean toggle. Returns `undefined` when unset, empty,
 * or unrecognized so callers fall back to `DEFAULT_CONFIG.dns302`.
 */
export function parseDns302(raw: string | boolean | undefined): boolean | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw === 'boolean') return raw;
  if (typeof raw !== 'string') return undefined;

  const normalized = raw.trim().toLowerCase();
  if (normalized === '') return undefined;

  if (
    normalized === 'true' ||
    normalized === '1' ||
    normalized === 'on' ||
    normalized === 'yes' ||
    normalized === 'enable' ||
    normalized === 'enabled'
  ) {
    return true;
  }

  if (
    normalized === 'false' ||
    normalized === '0' ||
    normalized === 'off' ||
    normalized === 'no' ||
    normalized === 'none' ||
    normalized === 'disable' ||
    normalized === 'disabled'
  ) {
    return false;
  }

  return undefined;
}
