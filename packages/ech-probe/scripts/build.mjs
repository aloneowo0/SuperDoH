import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = path.resolve(pkgDir, '..', '..');
const vendorSrcDir = path.join(pkgDir, 'vendor');
const distDir = path.join(pkgDir, 'dist');
const distVendorDir = path.join(distDir, 'vendor');
const tsconfigPath = path.join(pkgDir, 'tsconfig.json');

const vendorFiles = [
  'pki-core.js',
  'pki-core.d.ts',
  'trust-store.js',
  'trust-store.d.ts',
];

for (const file of vendorFiles) {
  const fullPath = path.join(vendorSrcDir, file);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Missing vendor file: ${fullPath}`);
  }
}

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distVendorDir, { recursive: true });

for (const file of vendorFiles) {
  fs.copyFileSync(path.join(vendorSrcDir, file), path.join(distVendorDir, file));
}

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

console.log(`Built @superdoh/ech-probe into ${distDir}`);
