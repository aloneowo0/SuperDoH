/**
 * Minimal pure-API Cloudflare Worker entrypoint and single-path DoH router.
 */

import { TYPES, reply } from '@superdoh/dns';
import { DEFAULT_CONFIG } from './config.js';
import {
  CORS_HEADERS,
  JSON_HEADERS,
  createFinalDohResponse,
  jsonError,
  parseClientDohRequest,
} from './doh.js';
import { buildServfailWire } from './edns.js';
import { normalizeDomain, resolveWithProfiles } from './profile.js';
import type { DnsFlowResult, Env, ParsedClientDohRequest, WorkerConfig } from './types.js';

const CANARY_DOMAIN = 'use-application-dns.net';
const ENTRANCE_PATH_RE = /^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/;
const textEncoder = new TextEncoder();

const STEALTH_ROOT_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Static Content Node</title>
<style>
:root{color-scheme:light dark;--bg:#f8fafc;--fg:#0f172a;--muted:#64748b;--card:#ffffff;--border:#e2e8f0}
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--fg:#f1f5f9;--muted:#94a3b8;--card:#111827;--border:#1e293b}}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:460px;width:100%;padding:32px;border:1px solid var(--border);border-radius:12px;background:var(--card)}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--muted);border:1px solid var(--border);margin-bottom:16px}
h1{font-size:20px;font-weight:600;margin-bottom:8px}
p{color:var(--muted);font-size:14px}
footer{margin-top:24px;padding-top:16px;border-top:1px solid var(--border);font-size:12px;color:var(--muted)}
</style>
</head>
<body>
<main>
<span class="badge">Status: Operational</span>
<h1>Static Asset Delivery Node</h1>
<p>This endpoint hosts static web assets and scheduled maintenance notices. Direct directory listing is disabled on this server.</p>
<footer>HTTP/1.1 &middot; Static Origin</footer>
</main>
</body>
</html>
`;

const STEALTH_404_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>404 Not Found</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.6 system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a}
main{text-align:center;padding:24px}
h1{margin:0 0 8px;font-size:22px;font-weight:600}
p{margin:0;color:#64748b;font-size:14px}
</style>
</head>
<body>
<main>
<h1>404 Not Found</h1>
<p>The requested resource could not be found on this server.</p>
</main>
</body>
</html>
`;

const STEALTH_ROOT_LEN = String(textEncoder.encode(STEALTH_ROOT_HTML).byteLength);
const STEALTH_404_LEN = String(textEncoder.encode(STEALTH_404_HTML).byteLength);
const MINIMAL_HEALTH_BODY = JSON.stringify({ status: 'ok' });
const MINIMAL_HEALTH_LEN = String(textEncoder.encode(MINIMAL_HEALTH_BODY).byteLength);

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
  const defaultHealthBody = JSON.stringify({
    status: 'ok',
    upstreams: upstreamNames,
    profiles: profileIds,
    echEnabled,
  });
  const defaultHealthLen = String(textEncoder.encode(defaultHealthBody).byteLength);

  return {
    async fetch(
      request: Request,
      env?: Env,
      execCtx?: ExecutionContext,
    ): Promise<Response> {
      let pathname: string;
      try {
        pathname = new URL(request.url).pathname;
      } catch {
        return new Response('Not Found', { status: 404 });
      }

      const entrance = normalizeEntrance(env?.ENTRANCE);
      if (entrance === null) {
        return new Response('Not Found', { status: 404 });
      }

      const isHead = request.method === 'HEAD';
      const isGetOrHead = request.method === 'GET' || isHead;

      if (entrance !== '') {
        const dohPath = entrance;
        const healthPath = `${entrance}/health`;

        if (pathname === '/' && isGetOrHead) {
          return new Response(isHead ? null : STEALTH_ROOT_HTML, {
            status: 200,
            headers: {
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'public, max-age=3600',
              'Content-Length': STEALTH_ROOT_LEN,
            },
          });
        }

        if (pathname === healthPath) {
          if (!isGetOrHead) {
            return jsonError('method_not_allowed', 405, { Allow: 'GET, HEAD' });
          }
          return new Response(isHead ? null : MINIMAL_HEALTH_BODY, {
            status: 200,
            headers: {
              ...JSON_HEADERS,
              'Cache-Control': 'no-store',
              'Content-Length': MINIMAL_HEALTH_LEN,
            },
          });
        }

        if (pathname !== dohPath) {
          return new Response(isHead ? null : STEALTH_404_HTML, {
            status: 404,
            headers: {
              'Content-Type': 'text/html; charset=utf-8',
              'Content-Length': STEALTH_404_LEN,
            },
          });
        }
      } else {
        if (pathname === '/health') {
          if (!isGetOrHead) {
            return jsonError('method_not_allowed', 405, { Allow: 'GET, HEAD' });
          }
          return new Response(isHead ? null : defaultHealthBody, {
            status: 200,
            headers: {
              ...JSON_HEADERS,
              'Cache-Control': 'no-store',
              'Content-Length': defaultHealthLen,
            },
          });
        }

        if (pathname !== '/dns-query') {
          return new Response(isHead ? null : 'Not Found', { status: 404 });
        }
      }

      if (request.method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: {
            Allow: 'GET, HEAD, POST, OPTIONS',
            ...CORS_HEADERS,
          },
        });
      }

      let parsedReq: ParsedClientDohRequest | null = null;
      try {
        const parsed = await parseClientDohRequest(request);
        if (!parsed.ok) {
          if (isHead) {
            return new Response(null, {
              status: parsed.response.status,
              headers: parsed.response.headers,
            });
          }
          return parsed.response;
        }
        parsedReq = parsed.data;

        if (parsedReq.ednsVersion !== null && parsedReq.ednsVersion > 0) {
          const wire = reply.error(parsedReq.wire, 16, { udpPayloadSize: 4096 });
          return createFinalDohResponse({ wire, rcode: 16, answerCount: 0 }, parsedReq);
        }

        if (parsedReq.opcode !== 0) {
          const wire = reply.error(parsedReq.wire, 4);
          return createFinalDohResponse({ wire, rcode: 4, answerCount: 0 }, parsedReq);
        }

        if (parsedReq.qclass !== 1) {
          const wire = reply.error(parsedReq.wire, 5);
          return createFinalDohResponse({ wire, rcode: 5, answerCount: 0 }, parsedReq);
        }

        if (
          normalizeDomain(parsedReq.qname) === CANARY_DOMAIN &&
          (parsedReq.qtype === TYPES.A || parsedReq.qtype === TYPES.AAAA)
        ) {
          const wire = reply.nxdomain(parsedReq.wire);
          const flow: DnsFlowResult = { wire, rcode: 3, answerCount: 0, syntheticTtl: 300 };
          return createFinalDohResponse(flow, parsedReq);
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
          execCtx,
        );
        return createFinalDohResponse(flow, parsedReq);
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
          return createFinalDohResponse(flow, parsedReq);
        }
        return jsonError('internal_error', 500);
      }
    },
  };
}

export default createWorkerHandler();
