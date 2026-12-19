/**
 * Slim Cloudflare Worker entrypoint: fail-closed static camouflage, strict binary
 * RFC 8484 DoH entrance, CN/non-CN pipeline dispatch, and single-line structured logging.
 */

import { DEFAULT_CONFIG, applyEnvUpstreams } from './config.js';
import { buildServfailWire } from './dns/edns.js';
import {
  createFinalDohResponse,
  normalizeEntrance,
  parseBinaryDohRequest,
  serveStatic404,
} from './entrance.js';
import { resolveDohFlow } from './pipeline/index.js';
import type { DnsFlowResult, Env, ParsedBinaryDohRequest, WorkerConfig } from './types.js';

function extractClientCountry(request: Request): string {
  const cfInfo = (request as Request & { cf?: { country?: unknown } }).cf;
  return cfInfo && typeof cfInfo.country === 'string' ? cfInfo.country : '';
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

        const clientCountry = extractClientCountry(request);
        const clientIP = request.headers.get('CF-Connecting-IP');

        const effectiveConfig = applyEnvUpstreams(config, env);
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
          const clientCountry = extractClientCountry(request);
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
