import { AUTO_PROVIDER, UPSTREAMS } from './generated/config.js';
import type { Env, RuntimeUpstreams, UpstreamMap } from './types.js';

export type RouteMatch =
  | { kind: 'home'; en: boolean }
  | { kind: 'health' }
  | { kind: 'configJson' }
  | { kind: 'static'; asset: 'css' | 'js' | 'wizard' }
  | { kind: 'doh'; provider: string }
  | { kind: 'notFound' };

const CUSTOM_NAME_RE = /^[a-z][a-z0-9_]*$/;
const ENTRANCE_PATH_RE = /^\/[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*$/;

const STRIPPED_PROXY_HEADERS = [
  'host',
  'cf-connecting-ip',
  'x-forwarded-for',
  'x-real-ip',
  'true-client-ip',
  'authorization',
  'proxy-authorization',
  'cookie',
  'referer',
  'origin',
  'cf-access-jwt-assertion',
  'cf-access-client-id',
  'cf-access-client-secret',
] as const;

const ENV_UPSTREAMS_CACHE = new WeakMap<object, RuntimeUpstreams>();
let defaultUpstreamsCache: RuntimeUpstreams | null = null;

function buildRuntimeUpstreams(env: Env | undefined): RuntimeUpstreams {
  const upstreams: UpstreamMap = { ...UPSTREAMS };

  if (env) {
    const raw = env as Record<string, unknown>;
    for (const key of Object.keys(raw)) {
      if (!key.startsWith('CUSTOM_') || key.length <= 7) continue;
      const name = key.slice(7).toLowerCase();
      if (!CUSTOM_NAME_RE.test(name)) continue;
      const value = raw[key];
      if (typeof value !== 'string' || !value.startsWith('https://')) continue;
      upstreams[name] = { url: value, ecs: true };
    }
  }

  const upstreamKeys = Object.keys(upstreams);
  const foreignUpstreams = upstreamKeys.filter(
    (n) => n !== 'dnspod' && n !== 'alidns' && n !== '360',
  );
  const validProviders = new Set<string>([AUTO_PROVIDER, ...upstreamKeys]);

  return {
    upstreams,
    upstreamKeys,
    foreignUpstreams,
    validProviders,
  };
}

export function mergeUpstreams(env: Env | undefined): RuntimeUpstreams {
  if (!env || typeof env !== 'object') {
    if (defaultUpstreamsCache === null) {
      defaultUpstreamsCache = buildRuntimeUpstreams(undefined);
    }
    return defaultUpstreamsCache;
  }

  const cached = ENV_UPSTREAMS_CACHE.get(env);
  if (cached !== undefined) {
    return cached;
  }

  const built = buildRuntimeUpstreams(env);
  ENV_UPSTREAMS_CACHE.set(env, built);
  return built;
}

export function normalizeEntrance(raw: string | undefined): string {
  if (typeof raw !== 'string') return '';
  let path = raw.trim();
  if (path.length === 0 || path === '/') return '';
  if (!path.startsWith('/')) {
    path = `/${path}`;
  }
  path = path.replace(/\/+$/, '');
  if (path.length === 0 || !ENTRANCE_PATH_RE.test(path)) return '';
  return path;
}

export function resolveCamouflage(env: Env | undefined): {
  enabled: boolean;
  entrance: string;
  proxyUrl: string;
} {
  const normalizedEntrance = normalizeEntrance(env?.ENTRANCE);
  const rawProxy = typeof env?.PROXY === 'string' ? env.PROXY.trim() : '';
  const enabled = normalizedEntrance.length > 0 && rawProxy.length > 0;
  return {
    enabled,
    entrance: enabled ? normalizedEntrance : '',
    proxyUrl: enabled ? rawProxy : '',
  };
}

export function resolveRoute(
  request: Request,
  entrance: string,
  validProviders: ReadonlySet<string>,
): RouteMatch {
  let pathname: string;
  try {
    pathname = new URL(request.url).pathname;
  } catch {
    return { kind: 'notFound' };
  }

  const prefix = entrance;

  if (
    pathname === (prefix || '/') ||
    pathname === `${prefix}/` ||
    pathname === `${prefix}/index.html` ||
    pathname === `${prefix}/en`
  ) {
    return { kind: 'home', en: pathname === `${prefix}/en` };
  }
  if (pathname === `${prefix}/health`) {
    return { kind: 'health' };
  }
  if (pathname === `${prefix}/config.json`) {
    return { kind: 'configJson' };
  }
  if (pathname === `${prefix}/css/style.css`) {
    return { kind: 'static', asset: 'css' };
  }
  if (pathname === `${prefix}/js/resolver.js`) {
    return { kind: 'static', asset: 'js' };
  }
  if (pathname === `${prefix}/js/config-wizard.js`) {
    return { kind: 'static', asset: 'wizard' };
  }
  if (pathname === `${prefix}/dns-query`) {
    return { kind: 'doh', provider: AUTO_PROVIDER };
  }

  const dohPrefix = `${prefix}/`;
  const dohSuffix = '/dns-query';
  if (
    pathname.startsWith(dohPrefix) &&
    pathname.endsWith(dohSuffix) &&
    pathname.length > dohPrefix.length + dohSuffix.length
  ) {
    const provider = pathname.slice(dohPrefix.length, pathname.length - dohSuffix.length);
    if (!provider.includes('/') && validProviders.has(provider)) {
      return { kind: 'doh', provider };
    }
  }

  return { kind: 'notFound' };
}

export function isMisroutedDoh(request: Request): boolean {
  const rawContentType = request.headers.get('content-type');
  if (rawContentType !== null) {
    const mediaType = rawContentType.split(';', 1)[0]?.trim().toLowerCase();
    if (mediaType === 'application/dns-message') {
      return true;
    }
  }

  try {
    const url = new URL(request.url);
    return (
      url.searchParams.has('dns') ||
      (url.searchParams.has('name') && url.searchParams.has('type'))
    );
  } catch {
    return false;
  }
}

function rewriteProxyLocation(
  location: string,
  upstreamUrl: URL,
  requestUrl: URL,
  target: URL,
  basePath: string,
): string | null {
  let next: URL;
  try {
    next = new URL(location, upstreamUrl);
  } catch {
    return null;
  }

  if (next.origin !== target.origin) return null;

  let publicPath: string;
  if (basePath.length === 0) {
    publicPath = next.pathname;
  } else if (next.pathname === basePath) {
    publicPath = '/';
  } else if (next.pathname.startsWith(`${basePath}/`)) {
    publicPath = next.pathname.slice(basePath.length);
  } else {
    return null;
  }

  const visible = new URL(requestUrl.toString());
  visible.pathname = publicPath;
  visible.search = next.search;
  visible.hash = next.hash;
  return visible.toString();
}

export async function proxyFetch(request: Request, targetUrl: string): Promise<Response> {
  try {
    const requestUrl = new URL(request.url);
    const target = new URL(targetUrl);
    if (target.protocol !== 'https:' && target.protocol !== 'http:') {
      return new Response('Bad Gateway', { status: 502 });
    }

    const basePath = target.pathname.replace(/\/+$/, '');
    const upstreamUrl = new URL(target.toString());
    upstreamUrl.pathname = `${basePath}${requestUrl.pathname}`;
    upstreamUrl.search = requestUrl.search;
    upstreamUrl.hash = '';

    const headers = new Headers(request.headers);
    for (let i = 0; i < STRIPPED_PROXY_HEADERS.length; i++) {
      headers.delete(STRIPPED_PROXY_HEADERS[i]!);
    }

    const init: RequestInit = {
      method: request.method,
      headers,
      redirect: 'manual',
    };
    if (request.method !== 'GET' && request.method !== 'HEAD' && request.body !== null) {
      init.body = request.body;
      (init as Record<string, unknown>).duplex = 'half';
    }

    const response = await fetch(upstreamUrl.toString(), init);
    const responseHeaders = new Headers(response.headers);
    responseHeaders.delete('set-cookie');

    const location = responseHeaders.get('location');
    if (location !== null && response.status >= 300 && response.status < 400) {
      const rewritten = rewriteProxyLocation(location, upstreamUrl, requestUrl, target, basePath);
      if (rewritten === null) {
        if (response.body) {
          try {
            void response.body.cancel().catch(() => undefined);
          } catch {
            // Ignore cancellation failure.
          }
        }
        return new Response('Bad Gateway', { status: 502 });
      }
      responseHeaders.set('location', rewritten);
    }

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders,
    });
  } catch {
    return new Response('Bad Gateway', { status: 502 });
  }
}
