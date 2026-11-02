import { build } from 'esbuild';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const outputRoot = path.join(root, '.acceptance/native-cpu-comparison');
const wasm = path.join(root, 'lib/dns-wasm/dns_bindgen_bg.wasm');
const snapshot = path.join(root, '.acceptance/native-baseline/legacy-entry.js');
const snapshotMeta = path.join(root, '.acceptance/native-baseline/legacy-entry.meta.json');
const expectedSnapshotHash = '2162c4a317d895e9eeba8cf2804775d8ef81d17fd45597b013e5c80a3b153fee';
const snapshotBytes = await readFile(snapshot);
const metadata = JSON.parse(await readFile(snapshotMeta, 'utf8'));
const actualSnapshotHash = createHash('sha256').update(snapshotBytes).digest('hex');
if (metadata.sha256 !== expectedSnapshotHash || actualSnapshotHash !== metadata.sha256) {
  throw new Error('Legacy CPU baseline snapshot does not match its pinned metadata SHA-256.');
}
const wasmPlugin = { name: 'cpu-comparison-wasm', setup(builder) {
  builder.onResolve({ filter: /dns_bindgen_bg[.]wasm$/ }, () => ({ path: './dns_bindgen_bg.wasm', external: true }));
} };

await mkdir(outputRoot, { recursive: true });
const bundleHashes = {};
for (const [variant, entry] of [
  ['baseline', 'test/cloud/native-cpu-comparison/worker-baseline.js'],
  ['candidate', 'test/cloud/native-cpu-comparison/worker-candidate.js'],
]) {
  const directory = path.join(outputRoot, variant);
  await mkdir(directory, { recursive: true });
  const result = await build({
    entryPoints: [path.join(root, entry)],
    outfile: path.join(directory, 'worker.js'),
    bundle: true,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    packages: 'bundle',
    external: ['cloudflare:sockets'],
    plugins: [wasmPlugin],
    sourcemap: false,
    metafile: true,
    logLevel: 'silent',
  });
  const unexpectedNodeBuiltin = Object.keys(result.metafile.inputs).filter(input => /node_modules[\\/]node:/.test(input));
  if (unexpectedNodeBuiltin.length) throw new Error(`Node built-in dependency in ${variant} Worker bundle.`);
  await copyFile(wasm, path.join(directory, 'dns_bindgen_bg.wasm'));
  const workerBytes = await readFile(path.join(directory, 'worker.js'));
  const wasmBytes = await readFile(path.join(directory, 'dns_bindgen_bg.wasm'));
  bundleHashes[variant] = {
    workerSha256: createHash('sha256').update(workerBytes).digest('hex'),
    wasmSha256: createHash('sha256').update(wasmBytes).digest('hex'),
  };
}
const buildEvidence = {
  legacySnapshot: { path: '.acceptance/native-baseline/legacy-entry.js', sha256: actualSnapshotHash, metadataSha256: metadata.sha256 },
  bundles: bundleHashes,
  generatedAt: new Date().toISOString(),
};
await writeFile(path.join(outputRoot, 'build-evidence.json'), `${JSON.stringify(buildEvidence, null, 2)}\n`, 'utf8');
