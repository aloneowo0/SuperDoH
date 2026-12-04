import * as wasm from './wasm/dns_bindgen.js';
import type { InitInput, InitOutput, SyncInitInput } from './wasm/dns_bindgen.js';

export type { InitInput, InitOutput, SyncInitInput };
export type WasmBindings = typeof wasm;

let initialized = false;
let initPromise: Promise<void> | null = null;

/** Returns `true` once the underlying Rust/WASM module has been initialized. */
export function isInitialized(): boolean {
  return initialized;
}

/**
 * Synchronously initialize the WASM module (idempotent).
 * Used automatically by the Node.js and Cloudflare Workers (`workerd`) entrypoints.
 */
export function initWasmSync(module: SyncInitInput | { module: SyncInitInput }): void {
  if (initialized) return;
  const input =
    typeof module === 'object' && module !== null && 'module' in module
      ? module
      : { module };
  wasm.initSync(input);
  initialized = true;
}

/**
 * Asynchronously initialize the WASM module (idempotent and safe under concurrent calls).
 * Used by `@superdoh/dns/init` in browser or custom bundler environments.
 */
export async function initWasm(
  moduleOrPath?:
    | InitInput
    | Promise<InitInput>
    | { module_or_path: InitInput | Promise<InitInput> },
): Promise<void> {
  if (initialized) return;
  if (initPromise) {
    await initPromise;
    return;
  }
  const run = (async () => {
    if (moduleOrPath === undefined) {
      await wasm.default();
    } else if (
      typeof moduleOrPath === 'object' &&
      moduleOrPath !== null &&
      'module_or_path' in moduleOrPath
    ) {
      await wasm.default(moduleOrPath);
    } else {
      await wasm.default({ module_or_path: moduleOrPath });
    }
    initialized = true;
  })();
  initPromise = run;
  try {
    await run;
  } catch (error) {
    initPromise = null;
    throw error;
  }
}

/** Returns the initialized WASM bindings or throws a clear guidance error. */
export function getWasm(): WasmBindings {
  if (!initialized) {
    throw new Error(
      '@superdoh/dns WASM is not initialized. Import "@superdoh/dns" in Node/Workers, or call `await init(wasmSource)` from "@superdoh/dns/init" first.',
    );
  }
  return wasm;
}
