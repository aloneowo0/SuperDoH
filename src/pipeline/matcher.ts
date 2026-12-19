/**
 * WeakMap-precompiled O(1) label-walk special-domain matcher preserving
 * first-match `(ruleIdx, domainIdx)` priority semantics.
 */

import { normalizeDomainName } from '@superdoh/dns';
import type { ServiceGroup, SpecialDomainRule } from '../types.js';

export type GoogleMode = 'ggc' | 'hybrid' | 'relay' | 'direct';

export interface MatchedSpecialDomain {
  readonly group: Exclude<ServiceGroup, 'none'>;
  readonly v4Only: boolean;
  readonly googleMode?: GoogleMode | undefined;
  readonly preferredDomain?: string | undefined;
  readonly alpn?: readonly string[] | undefined;
  readonly forced?: boolean | undefined;
}

interface CompiledSpecialEntry {
  readonly order: number;
  readonly match: MatchedSpecialDomain;
}

interface CompiledSpecialMatcher {
  readonly exactMap: Map<string, CompiledSpecialEntry>;
  readonly suffixMap: Map<string, CompiledSpecialEntry>;
}

const compiledSpecialMatcherCache = new WeakMap<
  readonly SpecialDomainRule[],
  CompiledSpecialMatcher
>();

function compileSpecialMatcher(rules: readonly SpecialDomainRule[]): CompiledSpecialMatcher {
  const cached = compiledSpecialMatcherCache.get(rules);
  if (cached !== undefined) {
    return cached;
  }

  const exactMap = new Map<string, CompiledSpecialEntry>();
  const suffixMap = new Map<string, CompiledSpecialEntry>();
  let order = 0;

  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i]!;
    const match: MatchedSpecialDomain = {
      group: rule.group,
      v4Only: rule.v4Only,
      googleMode: rule.googleMode,
      preferredDomain: rule.preferredDomain,
      alpn: rule.alpn,
      forced: rule.forced,
    };

    for (let j = 0; j < rule.domains.length; j++) {
      const trimmed = rule.domains[j]!.trim();
      const isExact = trimmed.startsWith('=');
      const rawName = isExact ? trimmed.slice(1) : trimmed;
      const clean = normalizeDomainName(rawName).replace(/^\.+/, '');
      if (clean.length === 0 || clean === '.') {
        order++;
        continue;
      }

      const targetMap = isExact ? exactMap : suffixMap;
      if (!targetMap.has(clean)) {
        targetMap.set(clean, { order, match });
      }
      order++;
    }
  }

  const compiled: CompiledSpecialMatcher = { exactMap, suffixMap };
  compiledSpecialMatcherCache.set(rules, compiled);
  return compiled;
}

/**
 * O(1) label-walk lookup over precompiled exact and suffix maps, preserving
 * first-match `(ruleIdx, domainIdx)` priority semantics of `rules`.
 */
export function matchSpecialDomain(
  normalizedQname: string,
  rules: readonly SpecialDomainRule[],
): MatchedSpecialDomain | null {
  if (normalizedQname.length === 0 || normalizedQname === '.') {
    return null;
  }

  const { exactMap, suffixMap } = compileSpecialMatcher(rules);
  let best: CompiledSpecialEntry | undefined = exactMap.get(normalizedQname);

  let suffix = normalizedQname;
  for (;;) {
    const candidate = suffixMap.get(suffix);
    if (candidate !== undefined && (best === undefined || candidate.order < best.order)) {
      best = candidate;
    }
    const dotIdx = suffix.indexOf('.');
    if (dotIdx === -1) {
      break;
    }
    suffix = suffix.slice(dotIdx + 1);
  }

  return best !== undefined ? best.match : null;
}
