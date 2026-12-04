import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(pkgDir, '..', '..');
const wasmSrcDir = path.join(pkgDir, 'wasm');
const distDir = path.join(pkgDir, 'dist');
const distWasmDir = path.join(distDir, 'wasm');
const tsconfigPath = path.join(pkgDir, 'tsconfig.json');

const requiredWasmFiles = [
  'dns_bindgen.js',
  'dns_bindgen.d.ts',
  'dns_bindgen_bg.wasm',
];

for (const file of requiredWasmFiles) {
  const fullPath = path.join(wasmSrcDir, file);
  if (!fs.existsSync(fullPath)) {
    throw new Error(
      `Missing WASM build artifact: ${fullPath}. Run \`node packages/dns/scripts/build-wasm.mjs\` first.`,
    );
  }
}

// Clean previous build output and stage dist/wasm before tsc so rootDirs resolves ./wasm/dns_bindgen.d.ts cleanly.
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distWasmDir, { recursive: true });

for (const file of requiredWasmFiles) {
  fs.copyFileSync(path.join(wasmSrcDir, file), path.join(distWasmDir, file));
}

// Emit a CompiledWasm-compatible declaration for dns_bindgen_bg.wasm so downstream TS consumers
// importing dist/entry/*.workerd.d.ts or dist/wasm/dns_bindgen_bg.wasm see a default WebAssembly.Module export.
fs.writeFileSync(
  path.join(distWasmDir, 'dns_bindgen_bg.wasm.d.ts'),
  'declare const wasmModule: WebAssembly.Module;\nexport default wasmModule;\n',
  'utf8',
);

const tscJs = path.join(repoRoot, 'node_modules', 'typescript', 'bin', 'tsc');

if (!fs.existsSync(tscJs)) {
  throw new Error(`TypeScript compiler not found at ${tscJs}`);
}

const result = spawnSync(process.execPath, [tscJs, '-p', tsconfigPath], {
  cwd: pkgDir,
  stdio: 'inherit',
});

if (result.error) {
  throw result.error;
}
if (result.status !== 0) {
  process.exit(result.status ?? 1);
}

console.log(`Built @superdoh/dns into ${distDir}`);
