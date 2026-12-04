import { readFileSync } from 'node:fs';
import { initWasmSync, isInitialized } from '../binding.js';

/** Synchronously load and initialize the bundled WASM binary using Node.js `fs.readFileSync`. */
export function initNode(): void {
  if (isInitialized()) return;
  const bytes = readFileSync(new URL('../wasm/dns_bindgen_bg.wasm', import.meta.url));
  initWasmSync(bytes);
}

initNode();
