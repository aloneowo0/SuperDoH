/**
 * Bounded two-level on-demand cache (L1 isolate `QuickLRU` + L2 PoP-shared `caches.default`)
 * with single-flight request deduplication and `ctx.waitUntil` stale-while-revalidate refresh.
 */

import QuickLRU from 'quick-lru';

const DEFAULT_L1_MAX_ENTRIES = 512;
const CACHE_URL_PREFIX = 'https://cache.superdoh.internal/v1';

export interface CacheEntry<T> {
  readonly ts: number;
  readonly freshUntil: number;
  readonly staleUntil: number;
  readonly value: T;
}

export interface CacheReadResult<T> {
  readonly value: T;
  readonly stale: boolean;
}

export interface CacheLoaderResult<T> {
  readonly value: T;
  readonly freshTtlMs?: number | undefined;
}

export interface ReadCachedOptions<T> {
  readonly namespace: string;
  readonly key: string;
  readonly l1MaxEntries?: number | undefined;
  readonly staleTtlMs: number;
  readonly deserialize?: ((raw: unknown) => T | null) | undefined;
}

export interface WriteCachedOptions<T> {
  readonly namespace: string;
  readonly key: string;
  readonly value: T;
  readonly freshTtlMs: number;
  readonly staleTtlMs: number;
  readonly l1MaxEntries?: number | undefined;
  readonly execCtx?: ExecutionContext | undefined;
  readonly serialize?: ((value: T) => unknown) | undefined;
}

export interface GetOrLoadCachedOptions<T> {
  readonly namespace: string;
  readonly key: string;
  readonly l1MaxEntries?: number | undefined;
  readonly freshTtlMs: number;
  readonly staleTtlMs: number;
  readonly negativeTtlMs?: number | undefined;
  readonly execCtx?: ExecutionContext | undefined;
  readonly serialize?: ((value: T) => unknown) | undefined;
  readonly deserialize?: ((raw: unknown) => T | null) | undefined;
  readonly loader: () => Promise<CacheLoaderResult<T> | null>;
}

const NEGATIVE_L1_MAX_ENTRIES = 256;
const l1Cache = new QuickLRU<string, CacheEntry<unknown>>({ maxSize: DEFAULT_L1_MAX_ENTRIES });
const negativeCache = new QuickLRU<string, number>({ maxSize: NEGATIVE_L1_MAX_ENTRIES });
const inFlight = new Map<string, Promise<unknown>>();

function makeCompositeKey(namespace: string, key: string): string {
  return `${namespace}\0${key}`;
}

function makeL2Url(namespace: string, key: string): string {
  return `${CACHE_URL_PREFIX}/${encodeURIComponent(namespace)}/${encodeURIComponent(key)}`;
}

function getDefaultCache(): Cache | null {
  try {
    const storage = (globalThis as unknown as { caches?: { default?: Cache } }).caches;
    return storage?.default ?? null;
  } catch {
    return null;
  }
}

function setL1Entry<T>(fullKey: string, entry: CacheEntry<T>, maxEntries: number): void {
  const normalizedMax = Math.floor(maxEntries);
  if (!Number.isFinite(normalizedMax) || normalizedMax <= 0) return;
  if (normalizedMax !== l1Cache.maxSize) {
    l1Cache.resize(normalizedMax);
  }
  l1Cache.set(fullKey, entry);
}

async function readL2Entry<T>(
  namespace: string,
  key: string,
  now: number,
  deserialize: ((raw: unknown) => T | null) | undefined,
): Promise<CacheEntry<T> | null> {
  const cfCache = getDefaultCache();
  if (cfCache === null) return null;

  try {
    const matched = await cfCache.match(makeL2Url(namespace, key));
    if (!matched) return null;

    const payload = (await matched.json()) as {
      ts?: unknown;
      freshUntil?: unknown;
      staleUntil?: unknown;
      value?: unknown;
    } | null;

    if (
      !payload ||
      typeof payload !== 'object' ||
      typeof payload.ts !== 'number' ||
      !Number.isFinite(payload.ts) ||
      typeof payload.freshUntil !== 'number' ||
      !Number.isFinite(payload.freshUntil) ||
      typeof payload.staleUntil !== 'number' ||
      !Number.isFinite(payload.staleUntil) ||
      payload.value === undefined
    ) {
      return null;
    }

    if (now >= payload.staleUntil) {
      return null;
    }

    const value = deserialize ? deserialize(payload.value) : (payload.value as T);
    if (value === null) {
      return null;
    }

    return {
      ts: payload.ts,
      freshUntil: payload.freshUntil,
      staleUntil: payload.staleUntil,
      value,
    };
  } catch {
    return null;
  }
}

export async function readCached<T>(
  options: ReadCachedOptions<T>,
): Promise<CacheReadResult<T> | null> {
  const now = Date.now();
  const fullKey = makeCompositeKey(options.namespace, options.key);
  const maxEntries = options.l1MaxEntries ?? DEFAULT_L1_MAX_ENTRIES;
  const l1Enabled = Number.isFinite(maxEntries) && Math.floor(maxEntries) > 0;

  let l1Hit = l1Enabled ? (l1Cache.get(fullKey) as CacheEntry<T> | undefined) : undefined;
  if (l1Hit !== undefined) {
    if (now < l1Hit.freshUntil) {
      return { value: l1Hit.value, stale: false };
    }
    if (now >= l1Hit.staleUntil) {
      l1Cache.delete(fullKey);
      l1Hit = undefined;
    }
  }

  const l2Hit = await readL2Entry(options.namespace, options.key, now, options.deserialize);
  if (l2Hit !== null) {
    if (l1Hit === undefined || l2Hit.ts >= l1Hit.ts || l2Hit.freshUntil > l1Hit.freshUntil) {
      setL1Entry(fullKey, l2Hit, maxEntries);
      return {
        value: l2Hit.value,
        stale: now >= l2Hit.freshUntil,
      };
    }
  }

  if (l1Hit !== undefined && now < l1Hit.staleUntil) {
    return { value: l1Hit.value, stale: true };
  }

  return null;
}

export function writeCached<T>(options: WriteCachedOptions<T>): void {
  const ts = Date.now();
  const freshTtlMs = Math.max(0, options.freshTtlMs);
  const effectiveStaleMs = Math.max(freshTtlMs, options.staleTtlMs);
  const freshUntil = ts + freshTtlMs;
  const staleUntil = ts + effectiveStaleMs;
  const maxEntries = options.l1MaxEntries ?? DEFAULT_L1_MAX_ENTRIES;
  const fullKey = makeCompositeKey(options.namespace, options.key);

  const entry: CacheEntry<T> = {
    ts,
    freshUntil,
    staleUntil,
    value: options.value,
  };
  setL1Entry(fullKey, entry, maxEntries);
  negativeCache.delete(fullKey);

  const cfCache = getDefaultCache();
  if (cfCache === null) return;

  try {
    const serializedValue = options.serialize ? options.serialize(options.value) : options.value;
    const maxAgeSec = Math.max(1, Math.ceil(effectiveStaleMs / 1000));
    const res = new Response(
      JSON.stringify({
        ts,
        freshUntil,
        staleUntil,
        value: serializedValue,
      }),
      {
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': `public, max-age=${maxAgeSec}`,
        },
      },
    );
    const putPromise = cfCache.put(makeL2Url(options.namespace, options.key), res).catch(() => {});
    if (options.execCtx !== undefined) {
      options.execCtx.waitUntil(putPromise);
    }
  } catch {
    // Ignore L2 Cache API serialization/put errors.
  }
}

export function getOrStartInFlight<T>(
  namespace: string,
  key: string,
  factory: () => Promise<T>,
): Promise<T> {
  const fullKey = makeCompositeKey(namespace, key);
  const existing = inFlight.get(fullKey) as Promise<T> | undefined;
  if (existing !== undefined) {
    return existing;
  }

  const promise = Promise.resolve()
    .then(factory)
    .finally(() => {
      if (inFlight.get(fullKey) === promise) {
        inFlight.delete(fullKey);
      }
    });
  inFlight.set(fullKey, promise);
  return promise;
}

export async function getOrLoadCached<T>(
  options: GetOrLoadCachedOptions<T>,
): Promise<CacheReadResult<T> | null> {
  const cached = await readCached({
    namespace: options.namespace,
    key: options.key,
    l1MaxEntries: options.l1MaxEntries,
    staleTtlMs: options.staleTtlMs,
    deserialize: options.deserialize,
  });

  if (cached !== null && !cached.stale) {
    return cached;
  }

  const fullKey = makeCompositeKey(options.namespace, options.key);
  const negativeTtlMs =
    options.negativeTtlMs !== undefined &&
    Number.isFinite(options.negativeTtlMs) &&
    options.negativeTtlMs > 0
      ? options.negativeTtlMs
      : 0;
  const negUntil = negativeCache.get(fullKey);
  let inNegativeCooldown = false;
  if (negUntil !== undefined) {
    if (Date.now() < negUntil) {
      inNegativeCooldown = true;
    } else {
      negativeCache.delete(fullKey);
    }
  }

  const recordNegative = (): void => {
    if (negativeTtlMs > 0) {
      negativeCache.set(fullKey, Date.now() + negativeTtlMs);
    }
  };

  const runLoad = (): Promise<CacheReadResult<T> | null> =>
    getOrStartInFlight(options.namespace, options.key, async () => {
      const loaded = await options.loader();
      if (loaded === null) {
        return null;
      }
      const freshTtlMs = loaded.freshTtlMs ?? options.freshTtlMs;
      writeCached({
        namespace: options.namespace,
        key: options.key,
        value: loaded.value,
        freshTtlMs,
        staleTtlMs: options.staleTtlMs,
        l1MaxEntries: options.l1MaxEntries,
        execCtx: options.execCtx,
        serialize: options.serialize,
      });
      return { value: loaded.value, stale: false };
    });

  if (cached !== null && cached.stale) {
    if (!inNegativeCooldown) {
      const refreshPromise = runLoad()
        .then((res) => {
          if (res === null) {
            recordNegative();
          }
          return res;
        })
        .catch(() => {
          recordNegative();
          return null;
        });
      if (options.execCtx !== undefined) {
        options.execCtx.waitUntil(refreshPromise);
      } else {
        void refreshPromise;
      }
    }
    return cached;
  }

  if (inNegativeCooldown) {
    return null;
  }

  try {
    const fresh = await runLoad();
    if (fresh !== null) {
      return fresh;
    }
  } catch {
    // Fall through to check for any unexpired stale fallback.
  }

  const fallback = await readCached({
    namespace: options.namespace,
    key: options.key,
    l1MaxEntries: options.l1MaxEntries,
    staleTtlMs: options.staleTtlMs,
    deserialize: options.deserialize,
  });
  if (fallback !== null) {
    return { value: fallback.value, stale: true };
  }
  recordNegative();
  return null;
}
