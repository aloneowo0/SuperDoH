import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import { mkdir, copyFile, readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { compileList, exportSnapshot } from '../../../lib/ip-list/index.js';
import { query, decode, responseWire } from '../../helpers/dns-wire.mjs';
const root = new URL('../../../', import.meta.url), dist = new URL('.acceptance/embedded-ip-lists-20261029/dist/', root);
function echParam(record) {
  if (record.type !== 65 && record.type !== 64) return undefined;
  const data = record.data;
  let offset = 2;
  while (offset < data.length) {
    const length = data[offset++];
    if ((length & 0xc0) === 0xc0) { offset++; break; }
    if (length === 0) break;
    offset += length;
  }
  while (offset + 4 <= data.length) {
    const key = data[offset] * 256 + data[offset + 1];
    const size = data[offset + 2] * 256 + data[offset + 3];
    offset += 4;
    if (offset + size > data.length) throw new Error('Malformed local HTTPS SvcParam.');
    if (key === 5) return data.slice(offset, offset + size);
    offset += size;
  }
  return undefined;
}
let data = {};
try { data = (await import('../../../src/generated/ip-lists.js')).default; }
catch (error) { if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error; }
const values = { ...data };
if (!Object.keys(values).length) {
  for (const [name, file] of [['cloudflare', 'cloudflare.txt'], ['meta', 'facebook.txt']]) {
    const bytes = await readFile(new URL(`../../../examples/meta-cf-ech/${file}`, import.meta.url));
    values[name] = { snapshot: exportSnapshot(compileList(bytes, 'text', 4096, 262144), bytes.length), sha256: createHash('sha256').update(bytes).digest('hex'), fetchedAt: '2026-10-29T00:00:00.000Z' };
  }
}
for (const [name, text] of [['check_cf', '192.0.2.0/24\n'], ['check_meta', '198.51.100.0/24\n']]) {
  const bytes = new TextEncoder().encode(text);
  values[name] = { snapshot: exportSnapshot(compileList(bytes, 'text', 4096, 262144), bytes.length), sha256: '0'.repeat(64), fetchedAt: new Date().toISOString() };
}
await mkdir(dist, { recursive: true });
for (const [entry, name] of [[new URL('main.js', import.meta.url), 'check.js'], [new URL('../padding-cache/fixture.js', import.meta.url), 'fixture.js'], [new URL('../../ip-list-cloud-worker.mjs', import.meta.url), 'ip-list-worker.js']]) await build({
  entryPoints: [fileURLToPath(entry)], outfile: fileURLToPath(new URL(name, dist)), bundle: true, format: 'esm', platform: 'browser', target: 'es2022', external: ['cloudflare:sockets'],
  plugins: [
    { name: 'check-only-snapshots', setup(b) {
      b.onResolve({ filter: /generated\/ip-lists\.js$/ }, () => ({ path: 'embedded', namespace: 'check-only' }));
      b.onLoad({ filter: /.*/, namespace: 'check-only' }, () => ({ contents: 'export default ' + JSON.stringify(values), loader: 'js' }));
    } },
    { name: 'external-wasm', setup(b) { b.onResolve({ filter: /dns_bindgen_bg\.wasm$/ }, () => ({ path: './dns_bindgen_bg.wasm', external: true })); } },
  ],
});
await copyFile(new URL('lib/dns-wasm/dns_bindgen_bg.wasm', root), new URL('dns_bindgen_bg.wasm', dist));
const mf = new Miniflare({
  modules: true,
  modulesRoot: fileURLToPath(dist),
  scriptPath: fileURLToPath(new URL('check.js', dist)),
  compatibilityDate: '2026-10-19',
  bindings: { KEY: 'check', EXPIRES: String(Date.now() + 60000) },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('Embedded bundle verification forbids all outbound requests.'); },
});
try {
  const response = await mf.dispatchFetch('https://fixture.invalid/check/embedded', {
    method: 'POST',
    headers: { 'X-Test': 'embedded' },
    body: '',
  });
  const result = await response.json();
  if (!response.ok || result.passed !== true || result.results?.some(row => row.passed !== true)) throw new Error('Hermetic embedded Native bundle verification failed: ' + JSON.stringify(result));
  console.log(JSON.stringify({ passed: true, checks: result.results.length, workerBundle: fileURLToPath(new URL('check.js', dist)) }));
} finally { await mf.dispose(); }
const workerMf = new Miniflare({
  modules: true,
  modulesRoot: fileURLToPath(dist),
  scriptPath: fileURLToPath(new URL('ip-list-worker.js', dist)),
  compatibilityDate: '2026-10-19',
  bindings: { KEY: 'offline-only-key-2026-embedded-iplist-check', EXPIRES: String(Date.now() + 60000) },
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: async outgoing => {
    const url = new URL(outgoing.url);
    if (url.origin !== 'https://superdoh-iplist-fixture-20261028.aloneowo0.workers.dev') throw new Error('IP-list DNS bundle outbound allowlist rejected an unexpected origin.');
    const wire = new Uint8Array(await outgoing.arrayBuffer()), packet = decode(wire), type = packet.questions[0].type;
    const rcode = url.pathname === '/dns-negative' ? 3 : 0;
    const records = rcode ? [] : type === 1
      ? [{ name: packet.questions[0].name, type: 1, ttl: 30, data: [57, 144, 44, 1] }]
      : type === 28
        ? [{ name: packet.questions[0].name, type: 28, ttl: 30, data: [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] }]
        : [{ name: packet.questions[0].name, type: 65, ttl: 30, data: [0, 1, 0] }];
    return new Response(responseWire(wire, { rcode, records }), { headers: { 'Content-Type': 'application/dns-message' } });
  },
});
try {
  const unauthenticated = await workerMf.dispatchFetch('https://fixture.invalid/suite');
  if (unauthenticated.status !== 404) throw new Error('Native cloud fixture gate accepted a request without its key.');
  const cases = [
    ['cf', 'www.cloudflare.com', 65, 0, 65], ['meta-domain', 'www.facebook.com', 65, 0, 65],
    ['meta-ip', 'example.net', 1, 0, 65], ['non', 'example.net', 65, 0, 65],
    ['negative', 'example.net', 65, 3, 0], ['nov6', 'www.pixiv.net', 28, 0, 0],
    ['v4', 'example.net', 1, 0, 1], ['v6', 'example.net', 28, 0, 28],
    ['missing', 'example.net', 1, 2, 0], ['unused', 'example.net', 1, 2, 0], ['selector', 'example.net', 1, 2, 0],
  ];
  for (const [label, name, type, rcode, answerType] of cases) {
    const response = await workerMf.dispatchFetch(`https://fixture.invalid/dns/${label}`, { method: 'POST', headers: { 'Content-Type': 'application/dns-message', 'X-Ip-List-Key': 'offline-only-key-2026-embedded-iplist-check' }, body: query(name, type) });
    const packet = decode(new Uint8Array(await response.arrayBuffer()));
    if (!response.ok || (packet.flags & 15) !== rcode || (answerType && !packet.records.some(record => record.type === answerType))) throw new Error(`Hermetic Native /dns fixture failed: ${label} code=${response.headers.get('X-Ip-List-Codes')} rcode=${packet.flags & 15} types=${packet.records.map(record => record.type)}`);
    if (['cf', 'meta-domain', 'meta-ip'].includes(label)) {
      const ech = packet.records.map(echParam).find(value => value !== undefined);
      if (!ech || ech.length !== 707 || ech[0] * 256 + ech[1] !== ech.length - 2) throw new Error(`Hermetic ${label} response lacks the expected valid ECH payload.`);
    }
    const expectedPreflight = { missing: 'IP_LIST_UNAVAILABLE', unused: 'DATA_CONFIG_INVALID', selector: 'INVALID_CONFIG' };
    if (Object.hasOwn(expectedPreflight, label) && !response.headers.get('X-Ip-List-Codes')?.includes(expectedPreflight[label])) throw new Error(`Unexpected preflight code for ${label}: ${response.headers.get('X-Ip-List-Codes')}`);
  }
} finally { await workerMf.dispose(); }
console.log(JSON.stringify({ passed: true, dnsCases: 11, workerBundle: fileURLToPath(new URL('ip-list-worker.js', dist)) }));
console.log('Built embedded-list cloud check and controlled fixture.');
