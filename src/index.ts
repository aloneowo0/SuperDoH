/**
 * Minimal pure-API Cloudflare Worker entrypoint and single-path DoH router.
 */

import { TYPES } from '@superdoh/dns';
import { DEFAULT_CONFIG } from './config.js';
import {
  JSON_HEADERS,
  createFinalDohResponse,
  jsonError,
  parseClientDohRequest,
} from './doh.js';
import { buildIpResponseWire, buildServfailWire } from './edns.js';
import { normalizeDomain, resolveWithProfiles } from './profile.js';
import type { DnsFlowResult, Env, ParsedClientDohRequest, WorkerConfig } from './types.js';

const CANARY_DOMAIN = 'use-application-dns.net';
const ENTRANCE_PATH_RE = /^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/;

/**
 * Normalize `ENTRANCE` env binding with fail-closed validation:
 * - Unset / empty / whitespace / `'/'` -> `''` (mounts `/dns-query` and `/health`)
 * - Valid relative or rooted path -> `'/segment'` (mounts `/segment` and `/segment/health`)
 * - Invalid non-empty path -> `null` (fail closed: all routes return `404`)
 */
export function normalizeEntrance(raw?: string): string | null {
  if (raw === undefined) return '';
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed === '/') return '';

  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  const normalized = withLeading.replace(/\/+$/, '');
  if (normalized === '' || !ENTRANCE_PATH_RE.test(normalized)) {
    console.error('[config] invalid ENTRANCE value; failing closed');
    return null;
  }

  const segments = normalized.slice(1).split('/');
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (seg === '.' || seg === '..') {
      console.error('[config] invalid ENTRANCE value; failing closed');
      return null;
    }
  }

  return normalized;
}

export function createWorkerHandler(
  config: WorkerConfig = DEFAULT_CONFIG,
): ExportedHandler<Env> {
  const upstreamNames = config.upstreams.map((u) => u.name);
  const profileIds = config.profiles.map((p) => p.id);
  const echEnabled = config.profiles.some((p) => Boolean(p.ech));

  return {
    async fetch(
      request: Request,
      env?: Env,
      _execCtx?: ExecutionContext,
    ): Promise<Response> {
      let pathname: string;
      try {
        pathname = new URL(request.url).pathname;
      } catch {
        return new Response('Not Found', { status: 404 });
      }

      const entrance = normalizeEntrance(env?.ENTRANCE);
      const dohPath = entrance === null ? null : entrance === '' ? '/dns-query' : entrance;
      const healthPath =
        entrance === null ? null : entrance === '' ? '/health' : `${entrance}/health`;

      if (healthPath !== null && pathname === healthPath) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            upstreams: upstreamNames,
            profiles: profileIds,
            echEnabled,
          }),
          {
            status: 200,
            headers: {
              ...JSON_HEADERS,
              'Cache-Control': 'no-store',
            },
          },
        );
      }

      if (dohPath === null || pathname !== dohPath) {
        return new Response('Not Found', { status: 404 });
      }

      let parsedReq: ParsedClientDohRequest | null = null;
      try {
        const parsed = await parseClientDohRequest(request);
        if (!parsed.ok) {
          return parsed.response;
        }
        parsedReq = parsed.data;

        if (
          normalizeDomain(parsedReq.qname) === CANARY_DOMAIN &&
          (parsedReq.qtype === TYPES.A || parsedReq.qtype === TYPES.AAAA)
        ) {
          const wire = buildIpResponseWire(parsedReq.query, parsedReq.qtype, [], 60, 3);
          const flow: DnsFlowResult = { wire, rcode: 3, answerCount: 0 };
          return createFinalDohResponse(flow, parsedReq.format);
        }

        const cfInfo = request.cf as { country?: unknown } | undefined;
        const clientCountry =
          cfInfo && typeof cfInfo.country === 'string' ? cfInfo.country : '';
        const clientIP = request.headers.get('CF-Connecting-IP');

        const flow = await resolveWithProfiles(
          parsedReq,
          clientIP,
          clientCountry,
          config,
          env,
        );
        return createFinalDohResponse(flow, parsedReq.format);
      } catch (err) {
        console.error('[worker] unhandled error:', err);
        if (parsedReq !== null) {
          const sfWire = buildServfailWire(
            parsedReq.query,
            parsedReq.wire,
            0,
            '',
            parsedReq.clientHadOpt,
          );
          const flow: DnsFlowResult = { wire: sfWire, rcode: 2, answerCount: 0 };
          return createFinalDohResponse(flow, parsedReq.format);
        }
        return jsonError('internal_error', 500);
      }
    },
  };
}

export default createWorkerHandler();
