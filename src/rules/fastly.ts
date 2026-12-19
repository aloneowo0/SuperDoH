/**
 * Fastly Anycast IPv4 `/22` certificate-slot translation rule (with optional preferred-domain override).
 */

import { TYPES, normalizeDomainName, type ExtractedIp } from '@superdoh/dns';
import { FASTLY_CIDRS } from '../data/cidrs.js';
import { bytesToHex } from '../dns/edns.js';
import { matchCompiledBytes } from '../infra/cidr.js';
import type { AddressSet, CompiledCidrs } from '../types.js';
import { queryPrimaryFallback } from '../upstream/index.js';
import { resolvePreferredDomain } from './preferred.js';
import {
  buildClientEcsQuery,
  extractValidRecordTtl,
  type ProviderContext,
  type ProviderResolver,
} from './types.js';

export const DEFAULT_FASTLY_POP_BASES: readonly number[] = [0, 48, 80];

/**
 * Translate Fastly Anycast IPv4 addresses (`146.75.0.0/16`, `151.101.0.0/16`, `199.232.0.0/16`)
 * onto domestic POP prefixes (`167.82.<base + s>.<y>`) while preserving each address's
 * 10-bit `/22` certificate slot `(s = c & 3, y = d)`.
 */
export function translateFastlyIpv4Slots(
  ipBytesList: readonly (readonly number[] | Uint8Array)[],
  popBases: readonly number[] = DEFAULT_FASTLY_POP_BASES,
  blockedCidrs?: CompiledCidrs,
): Uint8Array[] {
  const validBases: number[] = [];
  for (let i = 0; i < popBases.length; i++) {
    const base = popBases[i]!;
    if (Number.isInteger(base) && base >= 0 && base <= 252 && (base & 3) === 0) {
      validBases.push(base);
    }
  }

  const slots: Array<{ s: number; y: number }> = [];
  const seenSlots = new Set<number>();
  const otherV4: Uint8Array[] = [];

  for (let i = 0; i < ipBytesList.length; i++) {
    const raw = ipBytesList[i]!;
    if (raw.length !== 4) continue;
    if (matchCompiledBytes(raw, FASTLY_CIDRS)) {
      const s = raw[2]! & 3;
      const y = raw[3]!;
      const slotKey = (s << 8) | y;
      if (!seenSlots.has(slotKey)) {
        seenSlots.add(slotKey);
        slots.push({ s, y });
      }
    } else if (blockedCidrs === undefined || !matchCompiledBytes(raw, blockedCidrs)) {
      otherV4.push(raw instanceof Uint8Array ? raw : Uint8Array.from(raw));
    }
  }

  const out: Uint8Array[] = [];
  const seenIps = new Set<string>();

  for (let i = 0; i < slots.length; i++) {
    const { s, y } = slots[i]!;
    for (let j = 0; j < validBases.length; j++) {
      const base = validBases[j]!;
      const candidate = new Uint8Array([167, 82, base + s, y]);
      if (blockedCidrs !== undefined && matchCompiledBytes(candidate, blockedCidrs)) {
        continue;
      }
      const key = bytesToHex(candidate);
      if (!seenIps.has(key)) {
        seenIps.add(key);
        out.push(candidate);
      }
    }
  }

  for (let i = 0; i < otherV4.length; i++) {
    const bytes = otherV4[i]!;
    const key = bytesToHex(bytes);
    if (!seenIps.has(key)) {
      seenIps.add(key);
      out.push(bytes);
    }
  }

  return out;
}

function extractMinIpv4Ttl(
  ips: readonly ExtractedIp[] | undefined,
  groupCidrs: CompiledCidrs | null,
  blockedCidrs: CompiledCidrs,
): number | null {
  if (!ips || ips.length === 0) return null;
  let minTtl = Number.POSITIVE_INFINITY;
  for (let i = 0; i < ips.length; i++) {
    const item = ips[i]!;
    if (item.rtype !== TYPES.A || item.bytes.length !== 4) continue;
    if (matchCompiledBytes(item.bytes, blockedCidrs)) continue;
    if (groupCidrs !== null && !matchCompiledBytes(item.bytes, groupCidrs)) continue;
    if (item.ttl < minTtl) {
      minTtl = item.ttl;
    }
  }
  return Number.isFinite(minTtl) ? minTtl : null;
}

async function resolveFastlySlots(ctx: ProviderContext): Promise<AddressSet | null> {
  const { qname, clientIP, clientEcsOptOut, stage1Ips, config, env } = ctx;
  const popBases = config.fastlyPopBases ?? DEFAULT_FASTLY_POP_BASES;
  const stage1V4Bytes: Uint8Array[] = [];
  let hasFastlyStage1V4 = false;

  if (stage1Ips && stage1Ips.length > 0) {
    for (let i = 0; i < stage1Ips.length; i++) {
      const item = stage1Ips[i]!;
      if (item.rtype !== TYPES.A || item.bytes.length !== 4) continue;
      stage1V4Bytes.push(item.bytes);
      if (matchCompiledBytes(item.bytes, FASTLY_CIDRS)) {
        hasFastlyStage1V4 = true;
      }
    }
  }

  if (hasFastlyStage1V4) {
    const v4 = translateFastlyIpv4Slots(stage1V4Bytes, popBases, config.blockedCidrs);
    if (v4.length > 0) {
      const ttl =
        extractMinIpv4Ttl(stage1Ips, FASTLY_CIDRS, config.blockedCidrs) ??
        extractMinIpv4Ttl(stage1Ips, null, config.blockedCidrs) ??
        300;
      return { v4, v6: [], ttl };
    }
  }

  const normalizedQname = normalizeDomainName(qname);
  const q4Wire = buildClientEcsQuery(normalizedQname, TYPES.A, clientIP, clientEcsOptOut, config);
  const res4 = await queryPrimaryFallback(q4Wire, config.upstreams, {
    timeoutMs: config.upstreams.hardTimeoutMs,
    primaryGraceMs: config.upstreams.primaryGraceMs,
    blockedCidrs: config.blockedCidrs,
    connectFn: env?.__DNS_CONNECT__,
  });

  if (res4.ok && res4.classification === 'positive') {
    const fetchedV4Bytes: Uint8Array[] = [];
    for (let i = 0; i < res4.ips.length; i++) {
      const item = res4.ips[i]!;
      if (item.rtype === TYPES.A && item.bytes.length === 4) {
        fetchedV4Bytes.push(item.bytes);
      }
    }
    const v4 = translateFastlyIpv4Slots(fetchedV4Bytes, popBases, config.blockedCidrs);
    if (v4.length > 0) {
      const ttl =
        extractValidRecordTtl(
          res4.wire,
          q4Wire,
          TYPES.A,
          FASTLY_CIDRS,
          config.blockedCidrs,
          res4.ips,
        ) ??
        extractValidRecordTtl(res4.wire, q4Wire, TYPES.A, null, config.blockedCidrs, res4.ips) ??
        300;
      return { v4, v6: [], ttl };
    }
  }

  if (stage1V4Bytes.length > 0) {
    const v4 = translateFastlyIpv4Slots(stage1V4Bytes, popBases, config.blockedCidrs);
    if (v4.length > 0) {
      const ttl = extractMinIpv4Ttl(stage1Ips, null, config.blockedCidrs) ?? 300;
      return { v4, v6: [], ttl };
    }
  }

  return null;
}

export const fastlyProvider: ProviderResolver = (ctx) => {
  const preferredFastly =
    ctx.preferredDomainOverride && ctx.preferredDomainOverride.trim().length > 0
      ? ctx.preferredDomainOverride
      : ctx.config.preferredDomains.fastly;
  if (preferredFastly && preferredFastly.trim().length > 0) {
    return resolvePreferredDomain('fastly', preferredFastly, ctx);
  }
  return resolveFastlySlots(ctx);
};
