import { build } from 'esbuild';
import { copyFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const out = path.join(root, '.acceptance/native-cloud-acceptance');
await mkdir(out, { recursive: true });
const wasmPlugin = { name: 'native-acceptance-wasm', setup(builder) {
  builder.onResolve({ filter: /dns_bindgen_bg[.]wasm$/ }, () => ({ path: './dns_bindgen_bg.wasm', external: true }));
} };
const result = await build({
  entryPoints: [path.join(root, 'test/cloud/native-acceptance/worker.js')],
  outfile: path.join(out, 'worker.js'),
  bundle: true,
  platform: 'browser',
  format: 'esm',
  target: 'es2022',
  packages: 'bundle',
  external: ['cloudflare:sockets'],
  plugins: [wasmPlugin],
  sourcemap: false,
  metafile: true,
  logLevel: 'info',
});
const unexpectedNodeBuiltin = Object.keys(result.metafile.inputs).filter(input => /node_modules[\\/]node:/.test(input));
if (unexpectedNodeBuiltin.length) throw new Error(`Node built-in dependency in Worker bundle: ${unexpectedNodeBuiltin.join(', ')}`);
await copyFile(path.join(root, 'lib/dns-wasm/dns_bindgen_bg.wasm'), path.join(out, 'dns_bindgen_bg.wasm'));
console.log(`Built offline Native acceptance Worker at ${out}`);
