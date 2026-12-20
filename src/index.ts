/**
 * Slim Cloudflare Worker entrypoint: fail-closed static camouflage, strict binary
 * RFC 8484 DoH entrance, CN/non-CN pipeline dispatch, and single-line structured logging.
 */

import { DEFAULT_CONFIG, applyEnvConfig } from './config.js';
import { resolveEffectiveClientIp } from './dns/ecs-override.js';
import { buildServfailWire } from './dns/edns.js';
import {
  createFinalDohResponse,
  normalizeEntrance,
  parseBinaryDohRequest,
  serveStatic404,
} from './entrance.js';
import { resolveDohFlow } from './pipeline/index.js';
import type {
  ClientCfInfo,
  DnsFlowResult,
  Env,
  ParsedBinaryDohRequest,
  WorkerConfig,
} from './types.js';

function extractClientCfInfo(request: Request): ClientCfInfo {
  const rawCf = (
    request as Request & {
      cf?: {
        country?: unknown;
        asn?: unknown;
        asOrganization?: unknown;
        regionCode?: unknown;
      };
    }
  ).cf;
  if (!rawCf || typeof rawCf !== 'object') {
    return {};
  }
  return {
    country: typeof rawCf.country === 'string' ? rawCf.country : undefined,
    asn: typeof rawCf.asn === 'number' && Number.isFinite(rawCf.asn) ? rawCf.asn : undefined,
    asOrganization: typeof rawCf.asOrganization === 'string' ? rawCf.asOrganization : undefined,
    regionCode: typeof rawCf.regionCode === 'string' ? rawCf.regionCode : undefined,
  };
}

function emitStructuredLog(
  clientCountry: string,
  flow: DnsFlowResult,
  startedAt: number,
): void {
  const region = clientCountry.trim().toUpperCase() || 'UNKNOWN';
  console.log(
    JSON.stringify({
      region,
      stage: flow.stage,
      group: flow.group,
      upstream: flow.upstream,
      rcode: flow.rcode,
      ms: Math.max(0, Date.now() - startedAt),
    }),
  );
}

export function createWorkerHandler(
  config: WorkerConfig = DEFAULT_CONFIG,
): ExportedHandler<Env> {
  return {
    async fetch(
      request: Request,
      env: Env,
      execCtx: ExecutionContext,
    ): Promise<Response> {
      const startedAt = Date.now();

      let pathname: string;
      try {
        pathname = new URL(request.url).pathname;
      } catch {
        return serveStatic404(request, env);
      }

      const entrance = normalizeEntrance(env?.ENTRANCE);
      if (entrance === null || pathname !== entrance) {
        return serveStatic404(request, env);
      }

      let clientReq: ParsedBinaryDohRequest | null = null;
      try {
        clientReq = await parseBinaryDohRequest(request);
        if (clientReq === null) {
          return await serveStatic404(request, env);
        }

        const cfInfo = extractClientCfInfo(request);
        const clientCountry = cfInfo.country ?? '';
        const rawClientIP = request.headers.get('CF-Connecting-IP');

        const effectiveConfig = applyEnvConfig(config, env);
        const clientIP = resolveEffectiveClientIp(
          rawClientIP,
          cfInfo,
          effectiveConfig.ecsOverride,
        );
        const flow = await resolveDohFlow(
          clientReq,
          clientIP,
          clientCountry,
          effectiveConfig,
          env,
          execCtx,
        );
        const response = createFinalDohResponse(flow, clientReq);
        emitStructuredLog(clientCountry, flow, startedAt);
        return response;
      } catch {
        if (clientReq !== null) {
          const clientCountry = extractClientCfInfo(request).country ?? '';
          const sfWire = buildServfailWire(
            clientReq.wire,
            0,
            '',
            clientReq.clientHadOpt,
          );
          const errorFlow: DnsFlowResult = {
            wire: sfWire,
            rcode: 2,
            answerCount: 0,
            stage: 'error',
            group: 'none',
            upstream: 'none',
          };
          const response = createFinalDohResponse(errorFlow, clientReq);
          emitStructuredLog(clientCountry, errorFlow, startedAt);
          return response;
        }
        return await serveStatic404(request, env);
      }
    },
  };
}

export default createWorkerHandler();
