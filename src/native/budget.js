import { RuleError } from '../rules/errors.js';

/** @typedef {{signal: AbortSignal; check(): void; run<T>(callback: () => T | Promise<T>): Promise<T>; spendNetwork(): void; spendWork(amount?: number): void; child(timeoutMs: number): NativeBudget; dispose(): void}} NativeBudget */
/** @param {unknown} reason */
function cancellation(reason) {
  if (reason instanceof RuleError && ['EXECUTION_TIMEOUT', 'UPSTREAM_TIMEOUT', 'REQUEST_CANCELLED', 'RESOURCE_LIMIT'].includes(reason.code)) return reason;
  return new RuleError('REQUEST_CANCELLED', 'The request was cancelled.');
}
/** @param {number} maxTimeMs @param {import('../../lib/platform-ports.js').ClockPort} clock @param {import('../../lib/platform-ports.js').NetworkPort} network @param {AbortSignal | undefined} parent @param {number} maxRequests @param {number} maxWork @param {'EXECUTION_TIMEOUT'|'UPSTREAM_TIMEOUT'} [timeoutCode] @param {NativeBudget} [sharedBudget] @returns {NativeBudget} */
export function createNativeBudget(maxTimeMs, clock, network, parent, maxRequests, maxWork, timeoutCode = 'EXECUTION_TIMEOUT', sharedBudget) {
  const controller = new AbortController();
  const deadline = clock.now() + maxTimeMs;
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let timer;
  let spentWork = 0;
  let spentNetwork = 0;
  const timeout = () => new RuleError(timeoutCode, timeoutCode === 'UPSTREAM_TIMEOUT' ? 'The DNS upstream exceeded its timeout.' : 'The request exceeded its execution deadline.');
  const abortFromParent = () => { if (!controller.signal.aborted) controller.abort(cancellation(parent?.reason)); };
  if (parent?.aborted) abortFromParent();
  else {
    timer = clock.setTimeout(() => { if (!controller.signal.aborted) controller.abort(timeout()); }, Math.min(Math.max(0, maxTimeMs), 2147483647));
    parent?.addEventListener('abort', abortFromParent, { once: true });
  }
  function check() {
    // The outer deadline and fatal budget have precedence over an upstream child timeout.
    sharedBudget?.check();
    if (clock.now() >= deadline && !controller.signal.aborted) controller.abort(timeout());
    if (controller.signal.aborted) throw cancellation(controller.signal.reason);
  }
  /** @template T @param {() => T | Promise<T>} callback */
  async function run(callback) {
    check();
    /** @type {(() => void) | undefined} */
    let remove;
    const cancelled = new Promise((_, reject) => {
      const listener = () => reject(cancellation(controller.signal.reason));
      remove = () => controller.signal.removeEventListener('abort', listener);
      controller.signal.addEventListener('abort', listener, { once: true });
      if (controller.signal.aborted) listener();
    });
    const task = Promise.resolve().then(() => { check(); return callback(); });
    task.catch(() => {});
    try { return await Promise.race([task, cancelled]); }
    finally { remove?.(); }
  }
  function fatalLimit(/** @type {string} */ message) {
    const error = new RuleError('RESOURCE_LIMIT', message);
    if (!controller.signal.aborted) controller.abort(error);
    throw error;
  }
  function spendNetwork() {
    check();
    if (sharedBudget) return sharedBudget.spendNetwork();
    if (spentNetwork >= maxRequests) fatalLimit('Configured network request budget exceeded.');
    spentNetwork += 1;
  }
  /** @param {number} amount */
  function spendWork(amount = 1) {
    check();
    if (sharedBudget) return sharedBudget.spendWork(amount);
    if (!Number.isSafeInteger(amount) || amount < 0 || spentWork + amount > maxWork) fatalLimit('Configured work budget exceeded.');
    spentWork += amount;
  }
  function dispose() {
    if (timer !== undefined) clock.clearTimeout(timer);
    parent?.removeEventListener('abort', abortFromParent);
    if (!controller.signal.aborted) controller.abort(new RuleError('REQUEST_CANCELLED', 'The request completed.'));
  }
  /** @type {NativeBudget} */
  let api;
  /** @param {number} timeoutMs */
  function child(timeoutMs) {
    return createNativeBudget(timeoutMs, clock, network, controller.signal, maxRequests, maxWork, 'UPSTREAM_TIMEOUT', api);
  }
  api = Object.freeze({ signal: controller.signal, check, run, spendNetwork, spendWork, child, dispose });
  return api;
}
