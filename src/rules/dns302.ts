/**
 * Region-neutral, multi-country extensible domain matcher for zero-subrequest
 * HTTP 302 DoH redirection (`dns302` policy group in `DISABLE_GROUPS`).
 *
 * Forks can append additional country/region rules directly to `DNS302_RULES`
 * (or override `config.dns302Rules`), for example:
 *
 * ```ts
 * {
 *   countries: ['JP'],
 *   targetUrl: 'https://dns.quad9.net/dns-query',
 *   domains: ['jp', 'example.co.jp', '=exact.example.org'],
 * }
 * ```
 */

import {
  DNS302_DIRECT_TLDS,
  DNS302_EXACT_DOMAINS,
  DNS302_SUFFIX_BLOB,
} from '../data/dns302-domains.js';
import type { Dns302Rule, WorkerConfig } from '../types.js';

export const DEFAULT_DNS302_URL = 'https://223.5.5.5/dns-query';

const DIRECT_TLD_SET: ReadonlySet<string> = new Set(DNS302_DIRECT_TLDS);

let lazyExactSet: Set<string> | null = null;
let lazySuffixSet: Set<string> | null = null;

function ensureDomainSets(): { exact: Set<string>; suffix: Set<string> } {
  if (lazyExactSet === null || lazySuffixSet === null) {
    lazyExactSet = new Set(DNS302_EXACT_DOMAINS);
    lazySuffixSet = new Set(
      DNS302_SUFFIX_BLOB.length > 0 ? DNS302_SUFFIX_BLOB.split('\n') : [],
    );
  }
  return { exact: lazyExactSet, suffix: lazySuffixSet };
}

function normalizeDomain(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw.charCodeAt(end - 1) === 46 /* '.' */) {
    end--;
  }
  let start = 0;
  while (start < end && raw.charCodeAt(start) === 46 /* '.' */) {
    start++;
  }
  if (start >= end) {
    return '';
  }
  const sliced = raw.slice(start, end);
  for (let i = 0; i < sliced.length; i++) {
    if (sliced.charCodeAt(i) >= 0x80) {
      try {
        return new URL(`http://${sliced}`).hostname.toLowerCase();
      } catch {
        return sliced.toLowerCase();
      }
    }
  }
  return sliced.toLowerCase();
}

/**
 * Return `true` when `rawQname` matches a direct TLD in `DNS302_DIRECT_TLDS`
 * (O(1) fast path, avoiding lazy initialization of the suffix set) or any
 * entry in `DNS302_EXACT_DOMAINS` / `DNS302_SUFFIX_BLOB`.
 */
export function isDns302Domain(rawQname: string): boolean {
  const clean = normalizeDomain(rawQname);
  if (clean.length === 0) {
    return false;
  }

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
 * Default `dns302` redirection rules.
 *
 * Add entries for other ISO 3166-1 alpha-2 country codes (or `'*'` for all)
 * to redirect matching queries to country-specific GET-capable DoH endpoints:
 *
 * ```ts
 * export const DNS302_RULES: readonly Dns302Rule[] = [
 *   { countries: ['CN'], targetUrl: DEFAULT_DNS302_URL, match: isDns302Domain },
 *   { countries: ['JP'], targetUrl: 'https://example-jp.invalid/dns-query', domains: ['jp', 'example.co.jp'] },
 * ];
 * ```
 */
export const DNS302_RULES: readonly Dns302Rule[] = [
  {
    countries: ['CN'],
    targetUrl: DEFAULT_DNS302_URL,
    match: isDns302Domain,
  },
];

function matchesRuleCountry(ruleCountries: readonly string[], country: string): boolean {
  for (let i = 0; i < ruleCountries.length; i++) {
    const entry = ruleCountries[i]!.trim().toUpperCase();
    if (entry === '*' || (country.length > 0 && entry === country)) {
      return true;
    }
  }
  return false;
}

function matchesRuleDomains(qname: string, patterns: readonly string[]): boolean {
  for (let i = 0; i < patterns.length; i++) {
    const rawPattern = patterns[i]!;
    if (rawPattern.startsWith('=')) {
      const exact = normalizeDomain(rawPattern.slice(1));
      if (exact.length > 0 && qname === exact) {
        return true;
      }
      continue;
    }
    const suffix = normalizeDomain(rawPattern);
    if (suffix.length === 0) {
      continue;
    }
    if (qname === suffix) {
      return true;
    }
    if (
      qname.length > suffix.length &&
      qname.endsWith(suffix) &&
      qname.charCodeAt(qname.length - suffix.length - 1) === 46 /* '.' */
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Resolve the target DoH endpoint URL for a `dns302` HTTP 302 redirect.
 *
 * Evaluates `config.dns302Rules ?? DNS302_RULES` in order. Country codes are
 * checked first in O(1) so non-matching visitors never trigger lazy domain-set
 * initialization. When using the default `DNS302_RULES` table, an explicit
 * `config.dns302Url` overrides the rule's `targetUrl`.
 */
export function resolveDns302Target(
  rawQname: string,
  clientCountry: string,
  config: WorkerConfig,
): string | null {
  const rules = config.dns302Rules ?? DNS302_RULES;
  if (rules.length === 0) {
    return null;
  }

  const country = clientCountry.trim().toUpperCase();
  let qname: string | null = null;

  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]!;
    if (!matchesRuleCountry(rule.countries, country)) {
      continue;
    }
    if (qname === null) {
      qname = normalizeDomain(rawQname);
      if (qname.length === 0) {
        return null;
      }
    }
    const matched =
      rule.match?.(qname) === true ||
      (rule.domains !== undefined && matchesRuleDomains(qname, rule.domains));
    if (matched) {
      return rules === DNS302_RULES && config.dns302Url !== undefined
        ? config.dns302Url
        : rule.targetUrl;
    }
  }

  return null;
}
