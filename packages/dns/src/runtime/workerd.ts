import wasmModule from '../wasm/dns_bindgen_bg.wasm';
import { initWasmSync, isInitialized } from '../binding.js';

/** Synchronously initialize the precompiled WASM module in Cloudflare Workers (`workerd`). */
export function initWorkerd(): void {
  if (isInitialized()) return;
  initWasmSync(wasmModule);
}

initWorkerd();
