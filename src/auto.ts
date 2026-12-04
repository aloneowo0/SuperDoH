/**
 * Multi-upstream racing, ECS protect window, CDN-preferred routing, Meta resolution,
 * Google proxy IP prepending, ECH post-processing, and single-upstream execution.
 */

import { FLAGS, TYPES, type ExtractedIp, type ParsedMessage } from '@superdoh/dns';
import {
  classifyIps,
  detectOwnerBytes,
  isCFDomain,
  isMetaDomain,
  matchGoogleProxy,
  probeOwner,
  type IpCdnOwner,
} from './cdn.js';
import { parseIpv4ToUint32 } from './cidr.js';
import { DNS_FETCH_HEADERS, cancelDnsResponseBody, readDnsResponseBody } from './doh.js';
import { fetchCfEch, fetchMetaEch, injectHttpsEch } from './ech.js';
import {
  buildIpResponseWire,
  buildServfailWire,
  evaluateUpstreamResponse,
  prepareQuery,
} from './edns.js';
import {
  AUTO_CONCURRENCY,
  BLOCKED_RANGES,
  ECS_PREFIX4,
  ECS_PREFIX6,
  ECS_PROTECT_MS,
  HARD_TIMEOUT_MS,
  META_COLLECT_WINDOW_MS,
  META_HARD_TIMEOUT_MS,
  META_MAX_IPS,
  PREFERRED_TIMEOUT_MS,
} from './generated/config.js';
import { logEvent, recordFallback } from './logger.js';
import { resolveMetaFromMap } from './meta-route.js';
import type {
  CdnOwner,
  DnsFlowResult,
  EchOwner,
  Env,
  GoogleProxyEntry,
  ParsedClientDohRequest,
  RegionEntry,
  RequestContext,
  RuntimeUpstreams,
  UpstreamQueryResult,
} from './types.js';

export interface ConcurrentFlowResult extends DnsFlowResult {
  readonly ips: readonly ExtractedIp[];
}

export interface ConcurrentAllOptions {
  readonly skipPostProcess?: boolean | undefined;
  readonly acceptFilter?: ((result: UpstreamQueryResult) => boolean) | undefined;
  readonly env?: Env | undefined;
}

export interface AutoFlowOptions {
  readonly regionActive: boolean;
  readonly echActive: boolean;
  readonly regionCfg?: RegionEntry | undefined;
  readonly env?: Env | undefined;
}

function randomQueryId(): number {
  const arr = new Uint16Array(1);
  crypto.getRandomValues(arr);
  return arr[0]!;
}

function ipBytesKey(bytes: readonly number[] | Uint8Array): string {
  if (bytes.length === 4) {
    return `${bytes[0]!}.${bytes[1]!}.${bytes[2]!}.${bytes[3]!}`;
  }
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += String.fromCharCode(bytes[i]! & 0xff);
  }
  return s;
}

function ipv4StringToBytes(ip: string): Uint8Array | null {
  if (!ip || ip.indexOf(':') !== -1) return null;
  const num = parseIpv4ToUint32(ip);
  if (num === null) return null;
  return new Uint8Array([
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ]);
}

function readWireCounts(wire: Uint8Array): { rcode: number; answerCount: number } {
  if (wire.byteLength < 12) return { rcode: 0, answerCount: 0 };
  return {
    rcode: wire[3]! & 0x0f,
    answerCount: (wire[6]! << 8) | wire[7]!,
  };
}

/** Query a single DoH upstream URL and evaluate the DNS wire response. */
export async function queryUpstream(
  url: string,
  queryWire: Uint8Array,
  started: number,
  signal: AbortSignal,
  upstreamName: string,
  ctx: RequestContext | null = null,
): Promise<UpstreamQueryResult> {
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: DNS_FETCH_HEADERS,
      body: queryWire,
      signal,
    });
    if (response.status !== 200) {
      cancelDnsResponseBody(response);
      return {
        wire: null,
        time: Date.now() - started,
        valid: false,
        classification: 'invalid',
        rcode: -1,
        answerCount: 0,
        ips: [],
      };
    }

    const responseWire = await readDnsResponseBody(response);
    const evalRes = evaluateUpstreamResponse(responseWire, queryWire, BLOCKED_RANGES);
    return {
      wire: responseWire,
      time: Date.now() - started,
      valid: evalRes.passed && evalRes.classification !== 'invalid',
      classification: evalRes.classification,
      rcode: evalRes.rcode,
      answerCount: evalRes.answerCount,
      ips: evalRes.ips,
    };
  } catch (err) {
    if ((err as { name?: unknown } | null)?.name !== 'AbortError') {
      logEvent('error', 'auto_error', ctx, {
        stage: 'queryUpstream',
        domain: ctx?.qname ?? '',
        upstream: upstreamName || 'unknown',
        errorName: err instanceof Error ? err.name : 'Error',
        errorMessage: err instanceof Error ? err.message : String(err),
      });
    }
    return {
      wire: null,
      time: Date.now() - started,
      valid: false,
      classification: 'invalid',
      rcode: -1,
      answerCount: 0,
      ips: [],
    };
  }
}

/** Post-process HTTPS(65) responses to inject or synthesize CF/Meta ECH configs when active. */
export async function postProcessHttps(
  flow: DnsFlowResult,
  clientReq: ParsedClientDohRequest,
  runtimeUpstreams: RuntimeUpstreams,
  echActive: boolean,
  env: Env | undefined,
  ctx: RequestContext | null = null,
): Promise<DnsFlowResult> {
  if (!echActive || clientReq.qtype !== TYPES.HTTPS) {
    return flow;
  }

  try {
    let owner: EchOwner | null = null;
    let source = '';

    if (clientReq.forcedOwner) {
      owner = clientReq.forcedOwner;
      source = 'domain_rule';
    } else if (isMetaDomain(clientReq.qname)) {
      owner = 'META';
      source = 'domain_rule';
    } else {
      const probed = await probeOwner(clientReq.qname, runtimeUpstreams, ctx);
      owner = probed.owner;
      source = 'probe';
    }

    if (!owner) return flow;

    if (ctx) {
      ctx.owner = owner;
      ctx.classificationSource = source;
    }

    const echConfig =
      owner === 'CF'
        ? await fetchCfEch(runtimeUpstreams, ctx)
        : await fetchMetaEch(env, ctx);

    if (!echConfig) {
      if (ctx) {
        ctx.echInjected = false;
        ctx.echStatus = 'degraded';
      }
      recordFallback(ctx, {
        stage: owner === 'CF' ? 'cf_ech' : 'meta_ech',
        domain: clientReq.qname,
        owner,
        reason: 'fresh_and_stale_unavailable',
        from: 'ech_optimized',
        to: 'original_https_response',
      });
      return flow;
    }

    const injected = injectHttpsEch(
      flow.wire,
      clientReq.query,
      clientReq.wire,
      owner,
      echConfig,
      ctx,
    );

    if (injected.changed) {
      if (ctx) {
        ctx.echInjected = true;
        ctx.echStatus = echConfig.stale
          ? 'stale'
          : injected.status === 'built'
            ? 'built'
            : 'fresh';
      }
      const counts = readWireCounts(injected.wire);
      return {
        wire: injected.wire,
        ...(flow.upstreamTime !== undefined ? { upstreamTime: flow.upstreamTime } : {}),
        rcode: counts.rcode,
        answerCount: counts.answerCount,
      };
    }

    if (ctx) {
      ctx.echInjected = false;
      ctx.echStatus = 'degraded';
    }
    recordFallback(ctx, {
      stage: 'ech_injection',
      domain: clientReq.qname,
      owner,
      reason: `ech_not_applied_${injected.status}`,
      from: 'ech_optimized',
      to: 'original_https_response',
    });
    return flow;
  } catch (err) {
    if (ctx) {
      ctx.echInjected = false;
      ctx.echStatus = 'failed';
    }
    logEvent('error', 'auto_error', ctx, {
      stage: 'postProcessHttps',
      domain: clientReq.qname,
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
      fallbackAction: 'return_original_response',
    });
    return flow;
  }
}

interface PendingUpstreamRaceItem {
  readonly ecs: boolean;
  readonly ctrl: AbortController;
  readonly promise: Promise<{
    readonly item: PendingUpstreamRaceItem;
    readonly ecs: boolean;
    readonly result: UpstreamQueryResult;
  }>;
}

/**
 * Race configured upstreams concurrently with an ECS protect window and hard timeout.
 * Preserves extracted IPs on the winning result so callers never re-parse Stage 1 answers.
 */
export async function concurrentAll(
  clientReq: ParsedClientDohRequest,
  clientIP: string | null,
  runtimeUpstreams: RuntimeUpstreams,
  echActive: boolean,
  options?: ConcurrentAllOptions,
  ctx: RequestContext | null = null,
): Promise<ConcurrentFlowResult> {
  const started = Date.now();
  const deadline = started + HARD_TIMEOUT_MS;
  const protectEnd = started + ECS_PROTECT_MS;

  const preparedWire = prepareQuery(
    clientReq.query,
    clientReq.wire,
    clientIP,
    ECS_PREFIX4,
    ECS_PREFIX6,
  );

  let keys = runtimeUpstreams.upstreamKeys;
  if (AUTO_CONCURRENCY > 0 && AUTO_CONCURRENCY < keys.length) {
    keys = keys.slice(0, AUTO_CONCURRENCY);
  }

  const pending: PendingUpstreamRaceItem[] = [];
  for (let i = 0; i < keys.length; i++) {
    const name = keys[i]!;
    const cfg = runtimeUpstreams.upstreams[name];
    if (!cfg) continue;
    const ctrl = new AbortController();
    const item: PendingUpstreamRaceItem = {
      ecs: cfg.ecs,
      ctrl,
      promise: queryUpstream(cfg.url, preparedWire, started, ctrl.signal, name, ctx).then(
        (result) => ({
          item,
          ecs: cfg.ecs,
          result,
        }),
      ),
    };
    pending.push(item);
  }

  const held: Array<{ readonly ecs: boolean; readonly result: UpstreamQueryResult }> = [];

  function abortPending(): void {
    for (let i = 0; i < pending.length; i++) {
      try {
        pending[i]!.ctrl.abort();
      } catch {
        // ignore
      }
    }
  }

  function sortHeld(): void {
    held.sort((a, b) => {
      const ap = a.result.classification === 'positive' ? 0 : 1;
      const bp = b.result.classification === 'positive' ? 0 : 1;
      if (ap !== bp) return ap - bp;
      return a.result.time - b.result.time;
    });
  }

  async function finishResult(winner: UpstreamQueryResult): Promise<ConcurrentFlowResult> {
    abortPending();
    const base: ConcurrentFlowResult = {
      wire: winner.wire!,
      upstreamTime: winner.time,
      rcode: winner.rcode,
      answerCount: winner.answerCount,
      ips: winner.ips,
    };
    if (options?.skipPostProcess) {
      return base;
    }
    const processed = await postProcessHttps(
      base,
      clientReq,
      runtimeUpstreams,
      echActive,
      options?.env,
      ctx,
    );
    return {
      ...processed,
      ips: winner.ips,
    };
  }

  const acceptFilter = options?.acceptFilter;

  while (pending.length > 0 && Date.now() < deadline) {
    const inProtect = Date.now() < protectEnd;

    if (!inProtect && held.some((h) => h.result.classification === 'positive')) {
      sortHeld();
      const bestHeld = held[0]!;
      if (acceptFilter && !acceptFilter(bestHeld.result)) {
        held.shift();
        continue;
      }
      return finishResult(bestHeld.result);
    }

    const remaining = (inProtect ? protectEnd : deadline) - Date.now();
    if (remaining <= 0) {
      if (!inProtect && held.length === 0) break;
      continue;
    }

    let timerId: ReturnType<typeof setTimeout> | undefined;
    const sleepPromise = new Promise<null>((resolve) => {
      timerId = setTimeout(() => resolve(null), remaining);
    });

    const settled = await Promise.race([...pending.map((p) => p.promise), sleepPromise]);
    if (timerId !== undefined) clearTimeout(timerId);

    if (!settled) {
      continue;
    }

    const idx = pending.indexOf(settled.item);
    if (idx !== -1) pending.splice(idx, 1);

    const stillInProtect = Date.now() < protectEnd;
    const res = settled.result;

    if (stillInProtect) {
      if (settled.ecs && res.valid && res.wire !== null && res.classification === 'positive') {
        if (acceptFilter && !acceptFilter(res)) {
          continue;
        }
        return finishResult(res);
      }
      if (res.valid && res.wire !== null) {
        held.push({ ecs: settled.ecs, result: res });
      }
      continue;
    }

    if (res.valid && res.wire !== null && res.classification === 'positive') {
      if (held.some((h) => h.result.classification === 'positive')) {
        held.push({ ecs: settled.ecs, result: res });
        continue;
      }
      if (acceptFilter && !acceptFilter(res)) {
        continue;
      }
      return finishResult(res);
    }

    if (res.valid && res.wire !== null && res.classification === 'negative') {
      held.push({ ecs: settled.ecs, result: res });
    }
  }

  if (held.length > 0) {
    sortHeld();
    while (held.length > 0) {
      const bestHeld = held[0]!;
      if (acceptFilter && !acceptFilter(bestHeld.result)) {
        held.shift();
        continue;
      }
      return finishResult(bestHeld.result);
    }
  }

  abortPending();
  const sfWire = buildServfailWire(
    clientReq.query,
    clientReq.wire,
    22,
    'No reachable upstream',
    clientReq.clientHadOpt,
  );
  return {
    wire: sfWire,
    upstreamTime: Date.now() - started,
    rcode: 2,
    answerCount: 0,
    ips: [],
  };
}

/**
 * Resolve a preferred CDN domain across `foreignUpstreams` within `PREFERRED_TIMEOUT_MS`,
 * deduplicating raw IP byte arrays and filtering by `expectedOwner`.
 */
export async function resolvePreferred(
  domain: string,
  qtype: number,
  expectedOwner: IpCdnOwner | null,
  clientIP: string | null,
  runtimeUpstreams: RuntimeUpstreams,
  ctx: RequestContext | null = null,
): Promise<Uint8Array[]> {
  let foreignKeys = runtimeUpstreams.foreignUpstreams;
  if (AUTO_CONCURRENCY > 0 && AUTO_CONCURRENCY < foreignKeys.length) {
    foreignKeys = foreignKeys.slice(0, AUTO_CONCURRENCY);
  }
  if (foreignKeys.length === 0) return [];

  let preparedWire: Uint8Array;
  try {
    const syntheticQuery: ParsedMessage = {
      id: randomQueryId(),
      flags: FLAGS.RD,
      is_response: false,
      opcode: 0,
      rcode: 0,
      truncated: false,
      questions: [{ name: domain, rtype: qtype, class: 1 }],
      answers: [],
      authority: [],
      additional: [],
    };
    preparedWire = prepareQuery(
      syntheticQuery,
      new Uint8Array(0),
      clientIP,
      ECS_PREFIX4,
      ECS_PREFIX6,
    );
    if (preparedWire.byteLength < 12) return [];
  } catch (err) {
    logEvent('error', 'dns_error', ctx, {
      stage: 'resolvePreferred_buildQuery',
      domain,
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
    });
    return [];
  }

  const deadline = Date.now() + PREFERRED_TIMEOUT_MS;
  const controllers: AbortController[] = [];
  const collected: Uint8Array[] = [];
  let aborted = false;

  function abortAll(): void {
    aborted = true;
    for (let i = 0; i < controllers.length; i++) {
      try {
        controllers[i]!.abort();
      } catch {
        // ignore
      }
    }
  }

  const expectedByteLen = qtype === TYPES.A ? 4 : qtype === TYPES.AAAA ? 16 : 0;

  const promises: Promise<null>[] = [];
  for (let i = 0; i < foreignKeys.length; i++) {
    const key = foreignKeys[i]!;
    const upstream = runtimeUpstreams.upstreams[key];
    if (!upstream) continue;

    const ctrl = new AbortController();
    controllers.push(ctrl);

    promises.push(
      fetch(upstream.url, {
        method: 'POST',
        headers: DNS_FETCH_HEADERS,
        body: preparedWire,
        signal: ctrl.signal,
      })
        .then(async (res) => {
          if (aborted || res.status !== 200) {
            cancelDnsResponseBody(res);
            return null;
          }
          const respWire = await readDnsResponseBody(res);
          if (aborted) return null;
          const evalRes = evaluateUpstreamResponse(respWire, preparedWire, BLOCKED_RANGES);
          if (!evalRes.passed || evalRes.classification !== 'positive') return null;

          for (let j = 0; j < evalRes.ips.length; j++) {
            const ip = evalRes.ips[j]!;
            if (ip.rtype !== qtype) continue;
            if (expectedByteLen > 0 && ip.bytes.length !== expectedByteLen) continue;
            if (ip.bytes.length !== 4 && ip.bytes.length !== 16) continue;
            collected.push(Uint8Array.from(ip.bytes));
          }
          return null;
        })
        .catch((err: unknown) => {
          if (!aborted && (err as { name?: unknown } | null)?.name !== 'AbortError') {
            logEvent('error', 'dns_error', ctx, {
              stage: 'resolvePreferredIPs_fetch',
              domain,
              errorName: err instanceof Error ? err.name : 'Error',
              errorMessage: err instanceof Error ? err.message : String(err),
            });
          }
          return null;
        }),
    );
  }

  if (promises.length === 0) return [];

  let timerId: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<void>((resolve) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      abortAll();
      resolve();
      return;
    }
    timerId = setTimeout(() => {
      abortAll();
      resolve();
    }, remaining);
  });

  await Promise.race([Promise.all(promises), timeoutPromise]);
  if (timerId !== undefined) clearTimeout(timerId);
  abortAll();

  const seen = new Set<string>();
  const deduped: Uint8Array[] = [];
  for (let i = 0; i < collected.length; i++) {
    const ipBytes = collected[i]!;
    const key = ipBytesKey(ipBytes);
    if (seen.has(key)) continue;
    seen.add(key);
    if (expectedOwner !== null && detectOwnerBytes(ipBytes) !== expectedOwner) {
      continue;
    }
    deduped.push(ipBytes);
  }

  return deduped;
}

async function preferredAnswer(
  ctx: RequestContext,
  clientReq: ParsedClientDohRequest,
  prefDomain: string,
  ttl: number,
  expectedOwner: IpCdnOwner,
  clientIP: string | null,
  runtimeUpstreams: RuntimeUpstreams,
): Promise<DnsFlowResult | null> {
  const ips = await resolvePreferred(
    prefDomain,
    clientReq.qtype,
    expectedOwner,
    clientIP,
    runtimeUpstreams,
    ctx,
  );
  ctx.preferred = {
    owner: expectedOwner,
    candidateCount: ips.length,
    fallback: ips.length === 0,
  };
  if (ips.length > 0) {
    ctx.optimizationApplied = true;
    const wire = buildIpResponseWire(clientReq.query, clientReq.qtype, ips, ttl, 0);
    return {
      wire,
      rcode: 0,
      answerCount: ips.length,
    };
  }
  recordFallback(ctx, {
    stage: 'preferred_answer',
    domain: clientReq.qname,
    owner: expectedOwner,
    reason: 'no_reachable_ips',
    from: 'preferred',
    to: 'first_result',
  });
  return null;
}

/**
 * Resolve Meta A/AAAA queries using static verified-reachable class IPs + 800ms race + 50ms collect window.
 */
export async function metaResolve(
  ctx: RequestContext,
  clientReq: ParsedClientDohRequest,
  clientIP: string | null,
  runtimeUpstreams: RuntimeUpstreams,
): Promise<DnsFlowResult> {
  if (clientReq.qtype === TYPES.AAAA) {
    const wire = buildIpResponseWire(clientReq.query, TYPES.AAAA, [], 60, 0);
    return { wire, rcode: 0, answerCount: 0 };
  }

  const startedAt = Date.now();
  const hardDeadline = startedAt + META_HARD_TIMEOUT_MS;
  const expectedLen = clientReq.qtype === TYPES.A ? 4 : -1;
  const candidates: Uint8Array[] = [];
  const staticKeys = new Set<string>();

  const allRouteIPs = resolveMetaFromMap(clientReq.qname);
  if (allRouteIPs && allRouteIPs.length > 0) {
    for (let i = 0; i < allRouteIPs.length; i++) {
      const ip = allRouteIPs[i]!;
      if (ip.length === expectedLen) {
        candidates.push(ip);
        staticKeys.add(ipBytesKey(ip));
      }
    }
  }

  const preparedWire = prepareQuery(
    clientReq.query,
    clientReq.wire,
    clientIP,
    ECS_PREFIX4,
    ECS_PREFIX6,
  );

  let upstreamKeys = runtimeUpstreams.upstreamKeys;
  if (AUTO_CONCURRENCY > 0 && AUTO_CONCURRENCY < upstreamKeys.length) {
    upstreamKeys = upstreamKeys.slice(0, AUTO_CONCURRENCY);
  }

  const controllers: AbortController[] = [];
  const tagged: Array<Promise<{ readonly idx: number; readonly result: UpstreamQueryResult }>> = [];
  const done: boolean[] = [];

  for (let i = 0; i < upstreamKeys.length; i++) {
    const name = upstreamKeys[i]!;
    const upstream = runtimeUpstreams.upstreams[name];
    if (!upstream) continue;
    const idx = tagged.length;
    const ctrl = new AbortController();
    controllers.push(ctrl);
    done.push(false);
    tagged.push(
      queryUpstream(upstream.url, preparedWire, startedAt, ctrl.signal, name, ctx).then(
        (result) => ({ idx, result }),
      ),
    );
  }

  function abortAll(): void {
    for (let i = 0; i < controllers.length; i++) {
      try {
        controllers[i]!.abort();
      } catch {
        // ignore
      }
    }
  }

  async function raceNext(
    deadline: number,
  ): Promise<{ readonly idx: number; readonly result: UpstreamQueryResult } | null> {
    const active: Array<Promise<{ readonly idx: number; readonly result: UpstreamQueryResult }>> =
      [];
    for (let i = 0; i < tagged.length; i++) {
      if (!done[i]) active.push(tagged[i]!);
    }
    if (active.length === 0) return null;

    const remaining = deadline - Date.now();
    if (remaining <= 0) return null;

    let timerId: ReturnType<typeof setTimeout> | undefined;
    const timeoutPromise = new Promise<null>((resolve) => {
      timerId = setTimeout(() => resolve(null), remaining);
    });

    const winner = await Promise.race([...active, timeoutPromise]);
    if (timerId !== undefined) clearTimeout(timerId);
    return winner;
  }

  let firstValid: UpstreamQueryResult | null = null;

  while (Date.now() < hardDeadline) {
    const winner = await raceNext(hardDeadline);
    if (!winner) break;
    done[winner.idx] = true;

    if (winner.result.valid) {
      let added = 0;
      for (let j = 0; j < winner.result.ips.length; j++) {
        const ip = winner.result.ips[j]!;
        if (ip.rtype === clientReq.qtype && ip.bytes.length === expectedLen) {
          candidates.push(Uint8Array.from(ip.bytes));
          added++;
        }
      }
      if (added > 0) {
        firstValid = winner.result;
        break;
      }
    }
  }

  if (firstValid !== null) {
    const collectDeadline = Math.min(Date.now() + META_COLLECT_WINDOW_MS, hardDeadline);
    while (Date.now() < collectDeadline) {
      const winner = await raceNext(collectDeadline);
      if (!winner) break;
      done[winner.idx] = true;

      if (winner.result.valid) {
        for (let j = 0; j < winner.result.ips.length; j++) {
          const ip = winner.result.ips[j]!;
          if (ip.rtype === clientReq.qtype && ip.bytes.length === expectedLen) {
            candidates.push(Uint8Array.from(ip.bytes));
          }
        }
      }
    }
  }

  abortAll();

  if (candidates.length === 0) {
    const sf = buildServfailWire(
      clientReq.query,
      clientReq.wire,
      22,
      'No reachable Meta IP',
      clientReq.clientHadOpt,
    );
    return { wire: sf, rcode: 2, answerCount: 0 };
  }

  const seen = new Set<string>();
  const filtered: Uint8Array[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const ip = candidates[i]!;
    if (expectedLen > 0 && ip.length !== expectedLen) continue;
    const key = ipBytesKey(ip);
    if (seen.has(key)) continue;
    seen.add(key);

    if (!staticKeys.has(key) && detectOwnerBytes(ip) !== 'META') {
      continue;
    }
    filtered.push(ip);
    if (filtered.length >= META_MAX_IPS) break;
  }

  if (filtered.length === 0) {
    const sf = buildServfailWire(
      clientReq.query,
      clientReq.wire,
      22,
      'No reachable Meta IP',
      clientReq.clientHadOpt,
    );
    return { wire: sf, rcode: 2, answerCount: 0 };
  }

  ctx.meta = {
    firstValidMs: firstValid !== null ? firstValid.time : META_HARD_TIMEOUT_MS,
    candidateCount: candidates.length,
    reachableCount: filtered.length,
    staticCandidateCount: allRouteIPs ? allRouteIPs.length : 0,
  };
  ctx.optimizationApplied = true;

  const wire = buildIpResponseWire(clientReq.query, clientReq.qtype, filtered, 300, 0);
  return {
    wire,
    rcode: 0,
    answerCount: filtered.length,
  };
}

/**
 * Full two-stage `auto` resolution flow:
 * - Non-A/AAAA -> `concurrentAll` with HTTPS ECH post-processing
 * - A/AAAA -> Stage 1 `concurrentAll` + zero-reparse CDN classification + Stage 2 optimization
 */
export async function autoFlow(
  ctx: RequestContext,
  clientReq: ParsedClientDohRequest,
  clientIP: string | null,
  runtimeUpstreams: RuntimeUpstreams,
  options: AutoFlowOptions,
): Promise<DnsFlowResult> {
  if (clientReq.qtype !== TYPES.A && clientReq.qtype !== TYPES.AAAA) {
    return concurrentAll(
      clientReq,
      clientIP,
      runtimeUpstreams,
      options.echActive,
      { env: options.env },
      ctx,
    );
  }

  const startedAt = Date.now();
  const stage1 = await concurrentAll(
    clientReq,
    clientIP,
    runtimeUpstreams,
    false,
    { skipPostProcess: true, env: options.env },
    ctx,
  );
  ctx.auto1 = {
    elapsedMs: Date.now() - startedAt,
    rcode: stage1.rcode,
    answerCount: stage1.answerCount,
  };

  if (!options.regionActive || stage1.rcode !== 0) {
    return stage1;
  }

  const regionCfg = options.regionCfg;
  const remapList = regionCfg?.remap;
  const googleConf = regionCfg?.google;

  let owner: CdnOwner | null = null;
  let classifySource = '';
  let googleMatch: GoogleProxyEntry | null = null;

  if (isCFDomain(clientReq.qname, remapList)) {
    owner = 'CF';
    classifySource = 'domain_rule';
  } else if (isMetaDomain(clientReq.qname)) {
    owner = 'META';
    classifySource = 'domain_rule';
  }

  if (!owner && googleConf && clientReq.qtype === TYPES.A) {
    googleMatch = matchGoogleProxy(clientReq.qname, googleConf);
    if (googleMatch && googleMatch.ips.length > 0) {
      owner = 'GOOGLE';
      classifySource = 'domain_rule';
    }
  }

  if (!owner) {
    owner = classifyIps(stage1.ips);
    classifySource = 'response_ip';
  }

  ctx.owner = owner;
  ctx.classificationSource = classifySource;

  if (!owner) {
    return stage1;
  }

  if (owner === 'META') {
    return metaResolve(ctx, clientReq, clientIP, runtimeUpstreams);
  }

  ctx.optimizationTarget =
    owner === 'CF'
      ? 'cf_preferred'
      : owner === 'CFT'
        ? 'cft_preferred'
        : owner === 'VRC'
          ? 'vrc_preferred'
          : 'meta_original';

  if (owner === 'CF') {
    const preferredCf = regionCfg?.preferredCf ?? '';
    if (!preferredCf) return stage1;
    return (
      (await preferredAnswer(
        ctx,
        clientReq,
        preferredCf,
        60,
        'CF',
        clientIP,
        runtimeUpstreams,
      )) ?? stage1
    );
  }

  if (owner === 'CFT') {
    const preferredCft = regionCfg?.preferredCft ?? '';
    if (!preferredCft) return stage1;
    return (
      (await preferredAnswer(
        ctx,
        clientReq,
        preferredCft,
        60,
        'CFT',
        clientIP,
        runtimeUpstreams,
      )) ?? stage1
    );
  }

  if (owner === 'VRC') {
    const preferredVrc = regionCfg?.preferredVrc ?? '';
    if (!preferredVrc) return stage1;
    return (
      (await preferredAnswer(
        ctx,
        clientReq,
        preferredVrc,
        60,
        'VRC',
        clientIP,
        runtimeUpstreams,
      )) ?? stage1
    );
  }

  if (owner === 'GOOGLE' && googleMatch && googleMatch.ips.length > 0) {
    const proxyBytes: Uint8Array[] = [];
    for (let i = 0; i < googleMatch.ips.length; i++) {
      const parsed = ipv4StringToBytes(googleMatch.ips[i]!);
      if (parsed !== null) proxyBytes.push(parsed);
    }

    if (proxyBytes.length > 0) {
      const existingIps: Uint8Array[] = [];
      for (let i = 0; i < stage1.ips.length; i++) {
        const ip = stage1.ips[i]!;
        if (ip.rtype === TYPES.A && ip.bytes.length === 4) {
          existingIps.push(Uint8Array.from(ip.bytes));
        }
      }

      const seen = new Set<string>();
      const combined: Uint8Array[] = [];
      for (let i = 0; i < proxyBytes.length; i++) {
        const b = proxyBytes[i]!;
        const key = ipBytesKey(b);
        if (!seen.has(key)) {
          seen.add(key);
          combined.push(b);
        }
      }
      for (let i = 0; i < existingIps.length; i++) {
        const b = existingIps[i]!;
        const key = ipBytesKey(b);
        if (!seen.has(key)) {
          seen.add(key);
          combined.push(b);
        }
      }

      const mergedWire = buildIpResponseWire(clientReq.query, TYPES.A, combined, 300, 0);
      ctx.googleProxy = {
        mixed: existingIps.length,
        proxy: proxyBytes.length,
        total: combined.length,
      };
      ctx.optimizationApplied = true;
      return {
        wire: mergedWire,
        rcode: 0,
        answerCount: combined.length,
      };
    }
  }

  return stage1;
}

/**
 * Forward a DoH query to a single named upstream provider with response validation and optional ECH injection.
 */
export async function singleUpstream(
  ctx: RequestContext,
  provider: string,
  clientReq: ParsedClientDohRequest,
  clientIP: string | null,
  runtimeUpstreams: RuntimeUpstreams,
  echActive: boolean,
  env?: Env,
): Promise<DnsFlowResult> {
  const upstream = runtimeUpstreams.upstreams[provider];
  if (!upstream) {
    const sf = buildServfailWire(
      clientReq.query,
      clientReq.wire,
      undefined,
      undefined,
      clientReq.clientHadOpt,
    );
    return { wire: sf, rcode: 2, answerCount: 0 };
  }

  const queryWire = prepareQuery(
    clientReq.query,
    clientReq.wire,
    clientIP,
    ECS_PREFIX4,
    ECS_PREFIX6,
  );
  const started = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => {
    try {
      ctrl.abort();
    } catch {
      // ignore
    }
  }, HARD_TIMEOUT_MS);

  try {
    const response = await fetch(upstream.url, {
      method: 'POST',
      headers: DNS_FETCH_HEADERS,
      body: queryWire,
      signal: ctrl.signal,
    });
    if (response.status !== 200) {
      cancelDnsResponseBody(response);
      const sf = buildServfailWire(
        clientReq.query,
        clientReq.wire,
        17,
        'Filtered',
        clientReq.clientHadOpt,
      );
      return { wire: sf, upstreamTime: Date.now() - started, rcode: 2, answerCount: 0 };
    }

    const responseWire = await readDnsResponseBody(response);
    const elapsed = Date.now() - started;
    const originalEval = evaluateUpstreamResponse(responseWire, queryWire, BLOCKED_RANGES);
    if (!originalEval.passed || originalEval.classification === 'invalid') {
      const sf = buildServfailWire(
        clientReq.query,
        clientReq.wire,
        17,
        'Filtered',
        clientReq.clientHadOpt,
      );
      return { wire: sf, upstreamTime: elapsed, rcode: 2, answerCount: 0 };
    }

    let flow: DnsFlowResult = {
      wire: responseWire,
      upstreamTime: elapsed,
      rcode: originalEval.rcode,
      answerCount: originalEval.answerCount,
    };

    if (echActive && clientReq.qtype === TYPES.HTTPS) {
      flow = await postProcessHttps(
        flow,
        clientReq,
        runtimeUpstreams,
        echActive,
        env,
        ctx,
      );
    }

    return flow;
  } catch (err) {
    logEvent('error', 'single_upstream_error', ctx, {
      stage: 'singleUpstream',
      domain: clientReq.qname || ctx.qname,
      provider,
      errorName: err instanceof Error ? err.name : 'Error',
      errorMessage: err instanceof Error ? err.message : String(err),
    });
  } finally {
    clearTimeout(timer);
  }

  const sf = buildServfailWire(
    clientReq.query,
    clientReq.wire,
    undefined,
    undefined,
    clientReq.clientHadOpt,
  );
  return { wire: sf, rcode: 2, answerCount: 0 };
}
