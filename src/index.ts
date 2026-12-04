/**
 * SuperDoH Cloudflare Worker entry point — HTTP routing, camouflage, and DoH orchestration.
 */

import { TYPES, normalizeDomainName } from '@superdoh/dns';
import { autoFlow, singleUpstream } from './auto.js';
import {
  isMisroutedDoh,
  mergeUpstreams,
  proxyFetch,
  resolveCamouflage,
  resolveRoute,
} from './camouflage.js';
import { isCFDomain, isMetaDomain } from './cdn.js';
import {
  JSON_HEADERS,
  createFinalDohResponse,
  finishHttpError,
  jsonError,
  parseClientDohRequest,
} from './doh.js';
import { buildIpResponseWire, buildServfailWire } from './edns.js';
import {
  AUTO_CONCURRENCY,
  AUTO_PROVIDER,
  CONFIGURED,
  ECS_PREFIX4,
  ECS_PREFIX6,
  ECS_PROTECT_MS,
  HARD_TIMEOUT_MS,
  LOG_LEVEL,
  META_COLLECT_WINDOW_MS,
  META_HARD_TIMEOUT_MS,
  META_MAX_IPS,
  PREFERRED_TIMEOUT_MS,
  REGION,
  REGION_CONFIG,
} from './generated/config.js';
import { CSS, JS, WIZARD_JS } from './generated/templates.js';
import { serveHomepage, serveHomepageEn } from './homepage.js';
import { createRequestContext, logRequestEnd, setLogLevel } from './logger.js';
import type { DnsFlowResult, Env, ParsedClientDohRequest } from './types.js';

setLogLevel(LOG_LEVEL);

const CANARY_DOMAIN = 'use-application-dns.net';

function serveHealth(upstreamNames: readonly string[], requestId: string): Response {
  const payload = {
    status: 'ok',
    configured: CONFIGURED,
    upstreams: upstreamNames,
    hardTimeoutMs: HARD_TIMEOUT_MS,
    ecsProtectMs: ECS_PROTECT_MS,
    region: REGION || null,
    regionConfig: REGION_CONFIG,
    echEnabled: Object.values(REGION_CONFIG).some((cfg) => cfg.ech),
  };
  const resp = new Response(JSON.stringify(payload), { status: 200, headers: JSON_HEADERS });
  resp.headers.set('X-DoH-Request-ID', requestId);
  return resp;
}

function serveStaticAsset(asset: 'css' | 'js' | 'wizard', requestId: string): Response {
  if (asset === 'css') {
    return new Response(CSS, {
      status: 200,
      headers: {
        'Content-Type': 'text/css;charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-DoH-Request-ID': requestId,
      },
    });
  }
  const scriptBody = asset === 'js' ? JS : WIZARD_JS;
  return new Response(scriptBody, {
    status: 200,
    headers: {
      'Content-Type': 'application/javascript;charset=utf-8',
      'Cache-Control': 'no-cache',
      'X-DoH-Request-ID': requestId,
    },
  });
}

const worker = {
  async fetch(
    request: Request,
    env?: Env,
    _execCtx?: ExecutionContext,
  ): Promise<Response> {
    const ctx = createRequestContext();
    let parsedReq: ParsedClientDohRequest | null = null;

    try {
      const runtimeUpstreams = mergeUpstreams(env);
      const camouflage = resolveCamouflage(env);
      const route = resolveRoute(request, camouflage.entrance, runtimeUpstreams.validProviders);
      const upstreamNames = [AUTO_PROVIDER, ...runtimeUpstreams.upstreamKeys];

      if (route.kind === 'home') {
        const resp = route.en
          ? serveHomepageEn(
              request,
              runtimeUpstreams.upstreams,
              upstreamNames,
              CONFIGURED,
              camouflage.entrance,
            )
          : serveHomepage(
              request,
              runtimeUpstreams.upstreams,
              upstreamNames,
              CONFIGURED,
              camouflage.entrance,
            );
        resp.headers.set('X-DoH-Request-ID', ctx.requestId);
        return resp;
      }

      if (route.kind === 'health') {
        return serveHealth(upstreamNames, ctx.requestId);
      }

      if (route.kind === 'configJson') {
        const cfg = {
          configured: CONFIGURED,
          upstreams: runtimeUpstreams.upstreamKeys.map((name) => {
            const u = runtimeUpstreams.upstreams[name]!;
            return { name, url: u.url, ecs: u.ecs };
          }),
          foreignUpstreams: runtimeUpstreams.foreignUpstreams,
          autoConcurrency: AUTO_CONCURRENCY,
          ecsProtectMs: ECS_PROTECT_MS,
          hardTimeoutMs: HARD_TIMEOUT_MS,
          metaHardTimeoutMs: META_HARD_TIMEOUT_MS,
          metaCollectWindowMs: META_COLLECT_WINDOW_MS,
          metaMaxIps: META_MAX_IPS,
          preferredTimeoutMs: PREFERRED_TIMEOUT_MS,
          ecsPrefix4: ECS_PREFIX4,
          ecsPrefix6: ECS_PREFIX6,
          logLevel: LOG_LEVEL,
          region: REGION,
          regionConfig: REGION_CONFIG,
        };
        const resp = new Response(JSON.stringify(cfg, null, 2), {
          status: 200,
          headers: JSON_HEADERS,
        });
        resp.headers.set('X-DoH-Request-ID', ctx.requestId);
        return resp;
      }

      if (route.kind === 'static') {
        return serveStaticAsset(route.asset, ctx.requestId);
      }

      if (route.kind === 'notFound') {
        if (camouflage.enabled) {
          if (isMisroutedDoh(request)) {
            return finishHttpError(ctx, new Response('Not Found', { status: 404 }), 'not_found');
          }
          return proxyFetch(request, camouflage.proxyUrl);
        }
        return finishHttpError(ctx, jsonError('not_found', 404), 'route_error');
      }

      ctx.provider = route.provider;

      const parsed = await parseClientDohRequest(request);
      if (!parsed.ok) {
        return finishHttpError(ctx, parsed.response, 'client_error');
      }
      parsedReq = parsed.data;

      const cfInfo = request.cf as { country?: unknown } | undefined;
      const clientCountry =
        cfInfo && typeof cfInfo.country === 'string' ? cfInfo.country : '';
      const regionCfg = REGION_CONFIG[clientCountry] ?? REGION_CONFIG['*'];
      const regionActive = Boolean(
        regionCfg &&
          (regionCfg.preferredCf ||
            regionCfg.preferredCft ||
            regionCfg.preferredVrc ||
            regionCfg.ech ||
            regionCfg.remap.length > 0 ||
            (regionCfg.google && regionCfg.google.length > 0)),
      );
      const echActive = Boolean(regionCfg?.ech);
      const remapList = regionCfg?.remap;

      parsedReq.forcedOwner = isCFDomain(parsedReq.qname, remapList)
        ? 'CF'
        : isMetaDomain(parsedReq.qname)
          ? 'META'
          : null;

      const clientIP = request.headers.get('CF-Connecting-IP');
      ctx.qname = parsedReq.qname;
      ctx.qtype = parsedReq.qtype;
      ctx.region = clientCountry;
      ctx.clientIP = clientIP;

      const canonicalQname = parsedReq.qname ? normalizeDomainName(parsedReq.qname) : '';

      // 1. Chrome DoH Canary
      if (
        canonicalQname === CANARY_DOMAIN &&
        (parsedReq.qtype === TYPES.A || parsedReq.qtype === TYPES.AAAA)
      ) {
        const wire = buildIpResponseWire(parsedReq.query, parsedReq.qtype, [], 60, 3);
        const flow: DnsFlowResult = { wire, rcode: 3, answerCount: 0 };
        const out = createFinalDohResponse(flow, parsedReq.format, ctx);
        logRequestEnd(ctx, {
          result: 'canary_nxdomain',
          rcode: flow.rcode,
          answerCount: flow.answerCount,
          httpStatus: out.status,
        });
        return out;
      }

      // 2. Remap AAAA block
      if (
        parsedReq.qtype === TYPES.AAAA &&
        regionCfg?.remap.length &&
        isCFDomain(parsedReq.qname, regionCfg.remap)
      ) {
        const wire = buildIpResponseWire(parsedReq.query, TYPES.AAAA, [], 300, 0);
        const flow: DnsFlowResult = { wire, rcode: 0, answerCount: 0 };
        const out = createFinalDohResponse(flow, parsedReq.format, ctx);
        logRequestEnd(ctx, {
          result: 'remap_no_aaaa',
          rcode: flow.rcode,
          answerCount: flow.answerCount,
          httpStatus: out.status,
        });
        return out;
      }

      let flow: DnsFlowResult;
      let result: string;

      if (route.provider === AUTO_PROVIDER) {
        flow = await autoFlow(ctx, parsedReq, clientIP, runtimeUpstreams, {
          regionActive,
          echActive,
          regionCfg,
          env,
        });
        result = 'completed';
      } else {
        flow = await singleUpstream(
          ctx,
          route.provider,
          parsedReq,
          clientIP,
          runtimeUpstreams,
          echActive,
          env,
        );
        result = 'single_upstream';
      }

      const out = createFinalDohResponse(flow, parsedReq.format, ctx);
      logRequestEnd(ctx, {
        result,
        rcode: flow.rcode,
        answerCount: flow.answerCount,
        httpStatus: out.status,
      });
      return out;
    } catch (err) {
      const errorMeta = {
        level: 'error',
        errorName: err instanceof Error ? err.name : 'Error',
        errorMessage: err instanceof Error ? err.message : String(err),
        elapsedMs: Date.now() - ctx.startedAt,
      };

      if (parsedReq) {
        const sfWire = buildServfailWire(
          parsedReq.query,
          parsedReq.wire,
          undefined,
          undefined,
          parsedReq.clientHadOpt,
        );
        const flow: DnsFlowResult = { wire: sfWire, rcode: 2, answerCount: 0 };
        const out = createFinalDohResponse(flow, parsedReq.format, ctx);
        logRequestEnd(ctx, {
          result: 'internal_error',
          rcode: flow.rcode,
          answerCount: flow.answerCount,
          httpStatus: out.status,
          ...errorMeta,
        });
        return out;
      }

      return finishHttpError(ctx, jsonError('internal_error', 500), 'internal_error', errorMeta);
    }
  },
} satisfies ExportedHandler<Env>;

export default worker;
