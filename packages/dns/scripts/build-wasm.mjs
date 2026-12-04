import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EXPECTED_WASM_BINDGEN_VERSION = 'wasm-bindgen 0.2.129';

const pkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rustDir = path.join(pkgDir, 'rust');
const manifestPath = path.join(rustDir, 'Cargo.toml');
const wasmOutDir = path.join(pkgDir, 'wasm');

function run(cmd, args, options = {}) {
  const result = spawnSync(cmd, args, {
    encoding: 'utf8',
    ...options,
  });
  if (result.error) {
    throw new Error(`Failed to execute ${cmd}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    const stderr = typeof result.stderr === 'string' && result.stderr.trim() ? `\n${result.stderr.trim()}` : '';
    throw new Error(`${cmd} ${args.join(' ')} exited with status ${result.status}${stderr}`);
  }
  return result;
}

// 1. Check wasm-bindgen version matches Cargo.lock.
const versionResult = run('wasm-bindgen', ['--version']);
const actualVersion = versionResult.stdout.trim();
if (actualVersion !== EXPECTED_WASM_BINDGEN_VERSION) {
  throw new Error(
    `Expected ${EXPECTED_WASM_BINDGEN_VERSION} (matching rust/Cargo.lock), found "${actualVersion}".`,
  );
}

// 2. Compile Rust crate to wasm32-unknown-unknown release target.
console.log('Building Rust crate for wasm32-unknown-unknown (--release --locked)...');
run(
  'cargo',
  [
    'build',
    '--manifest-path',
    manifestPath,
    '--target',
    'wasm32-unknown-unknown',
    '--release',
    '--locked',
  ],
  { stdio: 'inherit' },
);

// 3. Resolve Cargo target directory (respects CARGO_TARGET_DIR and Windows paths).
const metaResult = run('cargo', [
  'metadata',
  '--manifest-path',
  manifestPath,
  '--no-deps',
  '--format-version',
  '1',
]);
const targetDir = JSON.parse(metaResult.stdout).target_directory;
const rawWasmPath = path.join(
  targetDir,
  'wasm32-unknown-unknown',
  'release',
  'superdoh_dns.wasm',
);
if (!fs.existsSync(rawWasmPath)) {
  throw new Error(`Expected compiled WASM at ${rawWasmPath}`);
}

// 4. Generate web-target wasm-bindgen bindings in packages/dns/wasm/.
fs.mkdirSync(wasmOutDir, { recursive: true });
console.log(`Running ${actualVersion} -> ${wasmOutDir}...`);
run(
  'wasm-bindgen',
  [
    rawWasmPath,
    '--target',
    'web',
    '--out-dir',
    wasmOutDir,
    '--out-name',
    'dns_bindgen',
    '--remove-name-section',
    '--remove-producers-section',
    '--encode-into',
    'always',
  ],
  { stdio: 'inherit' },
);

const outputWasmPath = path.join(wasmOutDir, 'dns_bindgen_bg.wasm');
const preOptBytes = fs.statSync(outputWasmPath).size;

// 5. Optional binaryen wasm-opt -Oz pass if wasm-opt (or WASM_OPT env) is available.
const wasmOptBin = process.env.WASM_OPT || 'wasm-opt';
const wasmOptProbe = spawnSync(wasmOptBin, ['--version'], { encoding: 'utf8' });
if (!wasmOptProbe.error && wasmOptProbe.status === 0) {
  const wasmOptVersion = wasmOptProbe.stdout.trim() || wasmOptBin;
  console.log(`Running ${wasmOptVersion} (-Oz --converge)...`);
  run(
    wasmOptBin,
    [
      '-Oz',
      '--converge',
      '--enable-bulk-memory',
      '--enable-nontrapping-float-to-int',
      '--enable-sign-ext',
      '--enable-mutable-globals',
      '--enable-multivalue',
      '--enable-reference-types',
      '-o',
      outputWasmPath,
      outputWasmPath,
    ],
    { stdio: 'inherit' },
  );
  const postOptBytes = fs.statSync(outputWasmPath).size;
  const optDelta = postOptBytes - preOptBytes;
  const optPct = ((optDelta / preOptBytes) * 100).toFixed(2);
  console.log(
    `wasm-opt -Oz: ${preOptBytes.toLocaleString('en-US')} -> ${postOptBytes.toLocaleString('en-US')} bytes (${optDelta.toLocaleString('en-US')} bytes, ${optPct}%)`,
  );
} else if (process.env.WASM_OPT) {
  throw new Error(`WASM_OPT="${process.env.WASM_OPT}" failed to run.`);
} else {
  console.log('wasm-opt not found on PATH; skipping optional binaryen pass.');
}

// 6. Verify all expected outputs exist and print exact built WASM size.
for (const file of [
  'dns_bindgen.js',
  'dns_bindgen.d.ts',
  'dns_bindgen_bg.wasm',
  'dns_bindgen_bg.wasm.d.ts',
]) {
  const full = path.join(wasmOutDir, file);
  if (!fs.existsSync(full)) {
    throw new Error(`Expected wasm-bindgen output missing: ${full}`);
  }
}

const finalBytes = fs.statSync(outputWasmPath).size;
console.log('');
console.log(
  `Built packages/dns/wasm/dns_bindgen_bg.wasm: ${finalBytes.toLocaleString('en-US')} bytes (${(finalBytes / 1024).toFixed(1)} KiB)`,
);
