/** Minimal Workers-independent ports exposed to trusted libraries. */
/** @typedef {{now(): number; setTimeout(callback: () => void, delay: number): ReturnType<typeof setTimeout>; clearTimeout(timer: ReturnType<typeof setTimeout>): void}} ClockPort */
/** @typedef {{hostname: string; port: number}} SocketTarget */
/** @typedef {{secureTransport?: 'off'|'on'; allowHalfOpen?: boolean}} SocketConnectionOptions */
/** @typedef {{opened: Promise<unknown>; closed: Promise<unknown>; readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array>; close(): Promise<void>}} SocketPort */
/** @typedef {{fetch(request: Request, signal: AbortSignal): Promise<Response>; queryTcp(target: unknown, query: Uint8Array, maximumBytes: number, budget: RequestBudget): Promise<Uint8Array>; connect?(target: SocketTarget, options?: SocketConnectionOptions): SocketPort}} NetworkPort */
/** @typedef {{get(key: string, maximumBytes: number, signal: AbortSignal): Promise<Uint8Array | undefined>; put(key: string, value: Uint8Array, ttlSeconds: number, signal: AbortSignal): Promise<void>}} CachePort */
/** @typedef {{signal: AbortSignal; check(): void; run<T>(callback: () => T | Promise<T>): Promise<T>; dispose(): void; child(timeoutMs: number): RequestBudget; spendNetwork(): void; spendWork(amount?: number): void}} RequestBudget */
/** @typedef {{clock: ClockPort; network: NetworkPort; cache: CachePort}} PlatformPorts */
export {};
