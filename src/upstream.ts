/**
 * Single unified dual-path DoH upstream scheduler with ECS protect window and immediate cancellation.
 */

import type { ExtractedIp } from '@superdoh/dns';
import { BLOCKED_CIDRS, ECS_PROTECT_MS, HARD_TIMEOUT_MS } from './config.js';
import { DNS_FETCH_HEADERS, cancelDnsResponseBody, readDnsResponseBody } from './doh.js';
import { evaluateUpstreamResponse } from './edns.js';
import type { CompiledCidrs, EvaluatedUpstreamResponse, UpstreamEndpoint } from './types.js';

export interface DualPathOptions {
  readonly timeoutMs?: number | undefined;
  readonly ecsProtectMs?: number | undefined;
  readonly blockedCidrs?: CompiledCidrs | undefined;
  readonly foreignOnly?: boolean | undefined;
  /** Optional predicate to validate a positive response before accepting it as a winner. */
  readonly accept?: ((evalRes: EvaluatedUpstreamResponse, wire: Uint8Array) => boolean) | undefined;
}

export type DualPathResult =
  | {
      readonly ok: true;
      readonly wire: Uint8Array;
      readonly time: number;
      readonly classification: 'positive' | 'negative';
      readonly rcode: number;
      readonly answerCount: number;
      readonly ips: readonly ExtractedIp[];
    }
  | {
      readonly ok: false;
      readonly time: number;
      readonly filtered: boolean;
    };

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
}

/**
 * Select at most 2 upstream endpoints, preferring 1 ECS-capable + 1 non-ECS fallback.
 */
export function selectDualUpstreams(
  upstreams: readonly UpstreamEndpoint[],
  foreignOnly: boolean = false,
): readonly UpstreamEndpoint[] {
  const pool = foreignOnly ? upstreams.filter((u) => !u.domestic) : upstreams;
  if (pool.length <= 2) return pool;

  let ecsPick: UpstreamEndpoint | undefined;
  let nonEcsPick: UpstreamEndpoint | undefined;

  for (let i = 0; i < pool.length; i++) {
    const u = pool[i]!;
    if (u.ecs && ecsPick === undefined) {
      ecsPick = u;
    } else if (!u.ecs && nonEcsPick === undefined) {
      nonEcsPick = u;
    }
    if (ecsPick !== undefined && nonEcsPick !== undefined) {
      return [ecsPick, nonEcsPick];
    }
  }

  return pool.slice(0, 2);
}

/**
 * Query up to 2 upstream DoH endpoints concurrently with ECS priority window and immediate abort.
 */
export async function queryDualPath(
  queryWire: Uint8Array,
  upstreams: readonly UpstreamEndpoint[],
  options?: DualPathOptions,
): Promise<DualPathResult> {
  const foreignOnly = options?.foreignOnly ?? false;
  const selected = selectDualUpstreams(upstreams, foreignOnly);
  if (selected.length === 0) {
    return { ok: false, time: 0, filtered: false };
  }

  const timeoutMs = options?.timeoutMs ?? HARD_TIMEOUT_MS;
  const ecsProtectMs = options?.ecsProtectMs ?? ECS_PROTECT_MS;
  const blockedCidrs = options?.blockedCidrs ?? BLOCKED_CIDRS;
  const accept = options?.accept;

  const startedAt = Date.now();
  const controllers = selected.map(() => new AbortController());
  const pathDone = selected.map(() => false);
  const hasEcs = selected.some((u) => u.ecs);
  const hasNonEcs = selected.some((u) => !u.ecs);

  let protectActive = selected.length === 2 && hasEcs && hasNonEcs && ecsProtectMs > 0;
  let ecsSettled = !hasEcs;
  let pendingCount = selected.length;
  let heldPositive: Extract<DualPathResult, { ok: true }> | null = null;
  let heldNegative: Extract<DualPathResult, { ok: true }> | null = null;
  let heldNegativeIsEcs = false;
  let filtered = false;
  let settled = false;

  return new Promise<DualPathResult>((resolve) => {
    let hardTimer: ReturnType<typeof setTimeout> | undefined;
    let protectTimer: ReturnType<typeof setTimeout> | undefined;

    const finish = (result: DualPathResult): void => {
      if (settled) return;
      settled = true;
      if (hardTimer !== undefined) clearTimeout(hardTimer);
      if (protectTimer !== undefined) clearTimeout(protectTimer);

      for (let i = 0; i < controllers.length; i++) {
        if (!pathDone[i]) {
          try {
            controllers[i]!.abort();
          } catch {
            // Ignore abort errors on already-closed controllers.
          }
        }
      }
      resolve(result);
    };

    hardTimer = setTimeout(() => {
      if (settled) return;
      if (heldPositive !== null) {
        finish(heldPositive);
        return;
      }
      if (heldNegative !== null) {
        finish(heldNegative);
        return;
      }
      const elapsed = Date.now() - startedAt;
      console.warn(
        `[upstream] query timed out after ${elapsed}ms across ${selected.length} path(s)${filtered ? ' (filtered)' : ''}`,
      );
      finish({ ok: false, time: elapsed, filtered });
    }, Math.max(0, timeoutMs));

    if (protectActive) {
      protectTimer = setTimeout(() => {
        if (settled) return;
        protectActive = false;
        if (heldPositive !== null) {
          finish(heldPositive);
        }
      }, Math.max(0, ecsProtectMs));
    }

    for (let idx = 0; idx < selected.length; idx++) {
      const endpoint = selected[idx]!;
      const ctrl = controllers[idx]!;

      void (async () => {
        try {
          const res = await fetch(endpoint.url, {
            method: 'POST',
            headers: DNS_FETCH_HEADERS,
            body: toBodyInit(queryWire),
            signal: ctrl.signal,
          });

          if (settled) {
            cancelDnsResponseBody(res);
            return;
          }

          if (res.status !== 200) {
            cancelDnsResponseBody(res);
            return;
          }

          const respWire = await readDnsResponseBody(res);
          if (settled) return;

          const evalRes = evaluateUpstreamResponse(respWire, queryWire, blockedCidrs);
          if (!evalRes.passed) {
            if (evalRes.reason === 'blocked_ip') {
              filtered = true;
            }
            return;
          }

          if (evalRes.classification === 'positive') {
            if (accept && !accept(evalRes, respWire)) {
              filtered = true;
              return;
            }

            const posResult: Extract<DualPathResult, { ok: true }> = {
              ok: true,
              wire: respWire,
              time: Date.now() - startedAt,
              classification: 'positive',
              rcode: evalRes.rcode,
              answerCount: evalRes.answerCount,
              ips: evalRes.ips,
            };

            if (endpoint.ecs || !protectActive || ecsSettled) {
              pathDone[idx] = true;
              if (endpoint.ecs) ecsSettled = true;
              finish(posResult);
              return;
            }

            heldPositive = posResult;
          } else {
            const negResult: Extract<DualPathResult, { ok: true }> = {
              ok: true,
              wire: respWire,
              time: Date.now() - startedAt,
              classification: 'negative',
              rcode: evalRes.rcode,
              answerCount: evalRes.answerCount,
              ips: evalRes.ips,
            };
            if (heldNegative === null || (endpoint.ecs && !heldNegativeIsEcs)) {
              heldNegative = negResult;
              heldNegativeIsEcs = endpoint.ecs;
            }
          }
        } catch {
          // Network, abort, or bounded body read failure: let sibling/timeout handle it.
        } finally {
          pathDone[idx] = true;
          if (endpoint.ecs) ecsSettled = true;
          pendingCount--;

          if (!settled) {
            if (ecsSettled && heldPositive !== null) {
              finish(heldPositive);
            } else if (pendingCount === 0) {
              if (heldPositive !== null) {
                finish(heldPositive);
              } else if (heldNegative !== null) {
                finish(heldNegative);
              } else {
                const elapsed = Date.now() - startedAt;
                console.warn(
                  `[upstream] all ${selected.length} path(s) failed in ${elapsed}ms${filtered ? ' (filtered)' : ''}`,
                );
                finish({ ok: false, time: elapsed, filtered });
              }
            }
          }
        }
      })();
    }
  });
}
