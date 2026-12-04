// Compile-time only ambient declarations (not emitted into dist/).
declare module 'node:fs' {
  export function readFileSync(path: string | URL): Uint8Array;
}

declare module '*.wasm' {
  const wasmModule: WebAssembly.Module;
  export default wasmModule;
}
