import { LOG_LEVEL } from './generated/config.js';
import type { FallbackRecord, LogLevel, RequestContext } from './types.js';

const LEVELS: Readonly<Record<LogLevel, number>> = {
  debug: 0,
  info: 1,
  warn: 2,
  error: 3,
  none: 99,
};

const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, '0'),
);

let minLevel: number = LEVELS[LOG_LEVEL] ?? LEVELS.info;

function generateRequestId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let id = '';
  for (let i = 0; i < 8; i++) {
    id += HEX_TABLE[bytes[i]!]!;
  }
  return id;
}

export function createRequestContext(initial?: Partial<RequestContext>): RequestContext {
  const base: RequestContext = {
    requestId: generateRequestId(),
    startedAt: Date.now(),
    provider: null,
    qname: '',
    qtype: 0,
    region: '',
    clientIP: null,
    owner: null,
    optimizationApplied: false,
    echInjected: false,
    echStatus: null,
    auto1: null,
    preferred: null,
    meta: null,
    googleProxy: null,
    fallbacks: [],
  };

  if (!initial) {
    return base;
  }

  return {
    ...base,
    ...initial,
    requestId: initial.requestId ?? base.requestId,
    startedAt: initial.startedAt ?? base.startedAt,
    fallbacks: Array.isArray(initial.fallbacks) ? [...initial.fallbacks] : [],
  };
}

export function setLogLevel(level: LogLevel): void {
  if (Object.prototype.hasOwnProperty.call(LEVELS, level)) {
    minLevel = LEVELS[level];
  }
}

export function logEvent(
  level: Exclude<LogLevel, 'none'>,
  event: string,
  ctx: RequestContext | null | undefined,
  data?: Record<string, unknown>,
): boolean {
  if (
    !ctx ||
    !ctx.requestId ||
    !Object.prototype.hasOwnProperty.call(LEVELS, level) ||
    LEVELS[level] < minLevel
  ) {
    return false;
  }

  const payload: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level,
    event,
    ...(data ?? {}),
    requestId: ctx.requestId,
    qname: ctx.qname,
    qtype: ctx.qtype,
  };

  const line = JSON.stringify(payload);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
  return true;
}

export function recordFallback(
  ctx: RequestContext | null | undefined,
  fallback: FallbackRecord,
): boolean {
  if (!ctx) {
    return false;
  }
  if (!Array.isArray(ctx.fallbacks)) {
    ctx.fallbacks = [];
  }
  ctx.fallbacks.push(fallback);
  return logEvent('warn', 'fallback', ctx, fallback as unknown as Record<string, unknown>);
}

export function logRequestEnd(
  ctx: RequestContext | null | undefined,
  data?: Record<string, unknown>,
): boolean {
  if (!ctx) {
    return false;
  }
  return logEvent('info', 'request_end', ctx, {
    ...ctx,
    elapsedMs: Date.now() - ctx.startedAt,
    ...(data ?? {}),
  });
}
