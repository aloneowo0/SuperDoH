import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { Miniflare } from 'miniflare';
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { query, decode, responseWire, nameWire } from '../helpers/dns-wire.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const bundle = await build({ entryPoints: [path.join(root, 'test/native/records-worker.js')], bundle: true, write: false,
  external: ['cloudflare:sockets'], format: 'esm', platform: 'browser', outfile: path.join(root, 'test/native/records-bundle.js'),
  plugins: [{ name: 'wasm-external', setup(build) { build.onResolve({ filter: /.wasm$/ }, args => ({ path: '../../' + path.relative(root, path.resolve(args.resolveDir, args.path)).split(path.sep).join('/'), external: true })); } }],
});
const mf = new Miniflare({ modules: true, modulesRoot: root, scriptPath: `${root}/test/native/records-bundle.js`, script: bundle.outputFiles[0].text,
  compatibilityDate: '2026-10-19', compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [{ type: 'ESModule', include: ['**/*.js'], fallthrough: true }, { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true }],
  outboundService: () => { throw new Error('Record operations must not access the network'); },
});
after(() => mf.dispose());
async function execute(operation, input, options = {}) {
  const { wire = query(), response = responseWire(query()), limits, preRewrite } = options;
  const result = await mf.dispatchFetch('https://records.test/', { method: 'POST', body: JSON.stringify({ operation, input, queryWire: [...wire], responseWire: response ? [...response] : undefined, limits, preRewrite }) });
  return { status: result.status, ...await result.json() };
}
const A = { name: 'example.com', type: 1, ttl: 60, data: [192, 0, 2, 1] };
const AAAA = { name: 'example.com', type: 28, ttl: 60, data: [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
const validSig = [0, 1, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...nameWire('example.com'), 1];
const signedResponse = () => responseWire(query(), { flags: 0x81b0, records: [A, { name: 'example.com', type: 46, ttl: 60, data: validSig }, AAAA] });
const rows = wire => decode(Uint8Array.from(wire)).records;

test('addRecords materializes dynamic names and invalidates changed RRset signatures', async () => {
  const incoming = query(); incoming[3] |= 0x20;
  const result = await execute('addRecords', { records: [
    { name: { from: 'original.name' }, type: 'CNAME', ttl: 31, rdata: { Cname: { cname: 'target.example' } } },
    { name: { from: 'query.name' }, type: 'A', ttl: 20, rdata: { A: { addr: '203.0.113.5' } } },
    { name: 'opaque.example', type: 65280, ttl: 3, rdata: { Raw: [1, 2, 255] } },
  ] }, { wire: incoming, response: signedResponse() });
  assert.equal(result.status, 200, result.error);
  const packet = decode(Uint8Array.from(result.response));
  assert.deepEqual(packet.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(packet.records.map(row => [row.name, row.type, row.ttl]), [['example.com', 1, 60], ['example.com', 28, 60], ['example.com', 5, 31], ['example.com', 1, 20], ['opaque.example', 65280, 3]]);
  assert.deepEqual(packet.records.at(-1).data, [1, 2, 255]);
  assert.equal(packet.flags & 0x20, 0);
});

test('query.name references resolve against rewritten state while original identity stays stable', async () => {
  const result = await execute('addRecords', { records: [{ name: { from: 'query.name' }, type: 'CNAME', ttl: 7, rdata: { Cname: { cname: 'target.example' } } }] }, {
    response: responseWire(query(), { records: [A] }), preRewrite: { name: 'current.example' },
  });
  assert.equal(result.status, 200, result.error);
  const packet = decode(Uint8Array.from(result.response));
  assert.deepEqual(packet.questions, [{ name: 'example.com', type: 1, class: 1 }]);
  assert.deepEqual(packet.records.map(record => [record.name, record.type]), [['example.com', 1], ['current.example', 5]]);
});


test('removeRecords match edits target RRsets and no-match preserves response identity', async () => {
  const response = responseWire(query(), { flags: 0x81b0, records: [A, AAAA] });
  const removed = await execute('removeRecords', { where: 'input.item.type == 1' }, { response });
  assert.equal(removed.status, 200, removed.error); assert.deepEqual(rows(removed.response).map(record => record.type), [28]);
  assert.equal(decode(Uint8Array.from(removed.response)).flags & 0x20, 0);
  const unchanged = await execute('removeRecords', { where: 'input.item.type == 16' }, { response });
  assert.equal(unchanged.status, 200, unchanged.error); assert.deepEqual(rows(unchanged.response).map(record => record.type), [1, 28]);
  assert.equal(decode(Uint8Array.from(unchanged.response)).flags & 0x20, 0x20); assert.equal(unchanged.sameResponse, true);
});

test('replaceRecords replaces only matching records in the requested section', async () => {
  const response = responseWire(query(), { records: [A, AAAA] });
  const result = await execute('replaceRecords', { where: 'input.item.type == 1', section: 'authority', records: [{ name: { from: 'query.name' }, type: 'CNAME', ttl: 17, rdata: { Cname: { cname: 'target.example' } } }] }, { response });
  assert.equal(result.status, 200, result.error);
  assert.deepEqual(rows(result.response).map(record => [record.type, record.section, record.ttl]), [[28, 0, 60], [5, 1, 17]]);
  assert.equal(decode(Uint8Array.from(result.response)).flags & 0x20, 0);
});

test('setTtl and setRecordName use read-only projected record selectors', async () => {
  const response = responseWire(query(), { records: [A, AAAA] });
  const ttl = await execute('setTtl', { ttl: 9, where: 'input.item.type == 28' }, { response });
  assert.equal(ttl.status, 200, ttl.error); assert.deepEqual(rows(ttl.response).map(record => [record.type, record.ttl]), [[1, 60], [28, 9]]);
  const renamed = await execute('setRecordName', { name: 'alias.example', where: 'input.item.type == 1' }, { response });
  assert.equal(renamed.status, 200, renamed.error); assert.deepEqual(rows(renamed.response).map(record => [record.name, record.type]), [['alias.example', 1], ['example.com', 28]]);
  assert.equal(decode(Uint8Array.from(renamed.response)).flags & 0x20, 0);
});

test('protected-record matches fail atomically and unmatched protected EDNS survives', async () => {
  const response = responseWire(query(), { records: [A, { name: '.', type: 41, class: 1232, ttl: 0, section: 2, data: [] }] });
  for (const [operation, input] of [['removeRecords', { where: 'input.item.type == 41' }], ['replaceRecords', { where: 'input.item.type == 41', records: [] }], ['setRecordName', { name: 'bad.example', where: 'input.item.type == 41' }]]) {
    const result = await execute(operation, input, { response }); assert.equal(result.status, 400); assert.match(result.error, /Protected DNS records/);
  }
  const untouched = await execute('setTtl', { ttl: 4, where: 'input.item.type == 1' }, { response });
  assert.equal(untouched.status, 200, untouched.error); assert.deepEqual(rows(untouched.response).map(record => record.type), [1, 41]);
});

test('invalid dynamic data, RDATA, protected additions, and response-limit candidates fail', async () => {
  const cases = [
    ['addRecords', { records: [{ name: { from: 'invalid.name' }, type: 'A', ttl: 1, rdata: { A: { addr: '192.0.2.1' } } }] }],
    ['addRecords', { records: [{ name: 'example.com', type: 'A', ttl: -1, rdata: { A: { addr: '192.0.2.1' } } }] }],
    ['addRecords', { records: [{ name: 'example.com', type: 'A', ttl: 1, rdata: { A: { addr: 'bad' } } }] }],
    ['addRecords', { records: [{ name: '.', type: 'OPT', ttl: 1, rdata: { Raw: [] } }] }],
    ['addRecords', { records: [{ name: 'example.com', type: 'CNAME', ttl: 1, rdata: { Cname: { cname: 'target.example', unexpected: true } } }] }],
  ];
  for (const [operation, input] of cases) assert.equal((await execute(operation, input)).status, 400);
  const overflow = await execute('addRecords', { records: [{ name: 'example.com', type: 'A', ttl: 5, rdata: { A: { addr: '192.0.2.4' } } }] }, { response: responseWire(query(), { records: [A] }), limits: { maxRecords: 1 } });
  assert.equal(overflow.status, 400); assert.match(overflow.error, /record limit/i);
  const wireOverflow = await execute('addRecords', { records: [{ name: 'example.com', type: 'TXT', ttl: 1, rdata: { Txt: ['x'.repeat(80)] } }] }, { response: responseWire(query(), { records: [A] }), limits: { maxResponseBytes: 70 } });
  assert.equal(wireOverflow.status, 400);
  const longName = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.example`;
  const queryOverflow = await execute('rewriteQuery', { name: longName }, { response: null, limits: { maxQueryBytes: 100 } });
  assert.equal(queryOverflow.status, 400);
});

test('rewriteQuery preserves original wire identity and clears query/response authentication', async () => {
  const wire = query(); wire[3] |= 0x20;
  const result = await execute('rewriteQuery', { name: 'alt.example', queryType: 'AAAA' }, { wire, response: signedResponse() });
  assert.equal(result.status, 200, result.error);
  const rewrittenQuery = decode(Uint8Array.from(result.query));
  assert.deepEqual(rewrittenQuery.questions, [{ name: 'alt.example', type: 28, class: 1 }]); assert.equal(rewrittenQuery.flags & 0x20, 0);
  const final = decode(Uint8Array.from(result.response));
  assert.deepEqual(final.questions, [{ name: 'example.com', type: 1, class: 1 }]); assert.equal(final.flags & 0x20, 0);
  assert.equal(final.records.some(record => record.type === 46), false);
});

test('rewriteQuery no-op and CEL selector validation remain bounded', async () => {
  const same = await execute('rewriteQuery', { name: 'example.com', queryType: 'A' }, { response: null });
  assert.equal(same.status, 200, same.error); assert.deepEqual(decode(Uint8Array.from(same.query)).questions, [{ name: 'example.com', type: 1, class: 1 }]);
  const malformed = await execute('removeRecords', { where: 'input.item.type ==' }); assert.equal(malformed.status, 400);
});
