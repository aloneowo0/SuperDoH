import { HTML_CN, HTML_EN } from './generated/templates.js';
import type { UpstreamMap } from './types.js';

const HTML_HEADERS = { 'Content-Type': 'text/html;charset=utf-8' } as const;

const ESCAPE_MAP: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ESCAPE_MAP[ch] ?? ch);
}

function buildUpstreamList(names: readonly string[], htmlBasePath: string): string {
  if (names.length === 0) return '<em>none</em>';
  return names
    .map((name) => `<span class="endpoint">${htmlBasePath}/${escapeHtml(name)}/dns-query</span>`)
    .join(' ');
}

function buildCapsTable(upstreams: UpstreamMap): string {
  const entries = Object.entries(upstreams);
  if (entries.length === 0) return '<em>none</em>';
  let rows = '<table class="caps-table"><thead><tr><th>Upstream</th><th>ECS</th></tr></thead><tbody>';
  for (const [name, cfg] of entries) {
    const ecs = cfg.ecs ? '<span class="yes">\u2705</span>' : '<span class="no">\u2716</span>';
    rows += `<tr><td><strong>${escapeHtml(name)}</strong></td><td>${ecs}</td></tr>`;
  }
  rows += '</tbody></table>';
  return rows;
}

function injectTemplate(
  template: string,
  host: string,
  upstreams: UpstreamMap,
  names: readonly string[],
  configured: number,
  entrance: string,
): string {
  const basePath = entrance || '';
  const htmlBasePath = escapeHtml(basePath);
  const jsonBasePath = JSON.stringify(basePath).replace(/</g, '\\u003c');
  const htmlHost = escapeHtml(host);
  const upstreamList = buildUpstreamList(names, htmlBasePath);
  const capsTable = buildCapsTable(upstreams);
  const configuredVal = String(configured === 1 ? 1 : 0);

  return template
    .replaceAll('__BASE_PATH_HTML__', () => htmlBasePath)
    .replaceAll('__BASE_PATH_JSON__', () => jsonBasePath)
    .replaceAll('__HOST__', () => htmlHost)
    .replaceAll('__UPSTREAM_LIST__', () => upstreamList)
    .replaceAll('__EDNS_CAPS_TABLE__', () => capsTable)
    .replaceAll('__CONFIGURED_VALUE__', () => configuredVal);
}

export function serveHomepage(
  request: Request,
  upstreams: UpstreamMap,
  names: readonly string[],
  configured: number,
  entrance: string,
): Response {
  const host = new URL(request.url).host;
  return new Response(injectTemplate(HTML_CN, host, upstreams, names, configured, entrance), {
    status: 200,
    headers: HTML_HEADERS,
  });
}

export function serveHomepageEn(
  request: Request,
  upstreams: UpstreamMap,
  names: readonly string[],
  configured: number,
  entrance: string,
): Response {
  const host = new URL(request.url).host;
  return new Response(injectTemplate(HTML_EN, host, upstreams, names, configured, entrance), {
    status: 200,
    headers: HTML_HEADERS,
  });
}
