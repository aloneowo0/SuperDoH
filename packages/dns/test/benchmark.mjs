import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

import * as dns from '@superdoh/dns';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(testDir, '..');
const repoRoot = path.resolve(pkgRoot, '../..');

const wasmPath = path.join(pkgRoot, 'dist/wasm/dns_bindgen_bg.wasm');
const fixturesDir = path.join(testDir, 'fixtures');
const realCaptures = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'real-dns.json'), 'utf8'));

const WARMUP = 200;
const ITERATIONS = Number(process.env.BENCH_ITERATIONS || 2000);
const LARGE_WARMUP = 50;
const LARGE_ITERATIONS = Number(process.env.BENCH_LARGE_ITERATIONS || 500);
const TRIALS = 3;

// Prepare real DNS fixtures
const cfHttpsWire = new Uint8Array(Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64'));
const cfAWire = new Uint8Array(Buffer.from(realCaptures['cf.090227.xyz:1'], 'base64'));
const cfHttpsParsed = dns.parseMessage(cfHttpsWire);
const cfHttpsQueryMatched = dns.buildQuery('cloudflare-ech.com', 65, cfHttpsParsed.id);
const cfEchB64 = dns.getSvcParam(cfHttpsParsed.answers.find((r) => r.rtype === 65), 5);
assert.equal(typeof cfEchB64, 'string');
assert.equal(dns.matchResponse(cfHttpsWire, cfHttpsQueryMatched).valid, true);

// Build a realistic ~7.7 KB multi-record DNSSEC response (58 RRs: A, AAAA, TXT, HTTPS w/ ECH, RRSIG, OPT)
function makeRrsig(typeCovered, owner = 'large.example.com') {
  return {
    name: owner,
    rtype: 46,
    class: 1,
    ttl: 300,
    rdata: {
      Rrsig: {
        type_covered: typeCovered,
        algorithm: 13,
        labels: 3,
        original_ttl: 300,
        expiration: 1900000000,
        inception: 1700000000,
        key_tag: 4242,
        signer_name: 'example.com',
        signature: Buffer.alloc(64, 0x42).toString('base64'),
      },
    },
  };
}

function buildLargeDnssecWire() {
  const answers = [];
  for (let i = 0; i < 16; i++) {
    answers.push({
      name: 'large.example.com',
      rtype: 1,
      class: 1,
      ttl: 300,
      rdata: { A: { addr: `198.51.100.${i + 1}` } },
    });
  }
  answers.push(makeRrsig('A'), makeRrsig('A'));
  for (let i = 0; i < 16; i++) {
    answers.push({
      name: 'large.example.com',
      rtype: 28,
      class: 1,
      ttl: 300,
      rdata: { Aaaa: { addr: `2001:db8::${(i + 1).toString(16)}` } },
    });
  }
  answers.push(makeRrsig('AAAA'), makeRrsig('AAAA'));
  for (let i = 0; i < 12; i++) {
    answers.push({
      name: 'large.example.com',
      rtype: 16,
      class: 1,
      ttl: 300,
      rdata: {
        Txt: [
          `v=spf1 include:_spf${i}.example.com ip4:198.51.100.0/24 ip6:2001:db8::/32 ~all`,
          `verification-token-${i}=${'abcdef0123456789'.repeat(8)}`,
          `policy-metadata-${i}=${'0123456789abcdef'.repeat(8)}`,
        ],
      },
    });
  }
  answers.push(makeRrsig('TXT'), makeRrsig('TXT'));
  for (let i = 0; i < 4; i++) {
    const rec = {
      name: 'large.example.com',
      rtype: 65,
      class: 1,
      ttl: 300,
      rdata: { Https: { priority: i + 1, target: `edge${i}.example.com`, params: [] } },
    };
    dns.setSvcParam(rec, 1, ['h3', 'h2']);
    dns.setSvcParam(rec, 4, [`198.51.100.${100 + i}`, `198.51.100.${110 + i}`]);
    dns.setSvcParam(rec, 5, cfEchB64);
    dns.setSvcParam(rec, 6, [`2001:db8::100${i}`]);
    answers.push(rec);
  }
  answers.push(makeRrsig('HTTPS'), makeRrsig('HTTPS'));

  const msg = dns.createMessage({
    id: 0x7777,
    flags: 0x81a0, // QR | RD | RA | AD
    questions: [{ name: 'large.example.com', rtype: 255, class: 1 }],
    answers,
    authority: [makeRrsig('NS', 'example.com')],
    additional: [],
  });
  dns.setEdns(msg, { udp_payload_size: 16384, flags: 0x8000 });
  return dns.encodeMessage(msg);
}

const largeWire = buildLargeDnssecWire();
const largeParsed = dns.parseMessage(largeWire);
assert.equal(dns.editMessage(cfHttpsWire).pad(468).toWire().byteLength % 468, 0);

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

function measureNode(fn, iterations, warmup) {
  let sink = 0;
  for (let i = 0; i < warmup; i++) sink ^= fn();
  const samples = [];
  for (let t = 0; t < TRIALS; t++) {
    const t0 = performance.now();
    for (let i = 0; i < iterations; i++) sink ^= fn();
    samples.push(performance.now() - t0);
  }
  if (sink === 0x7fffffff) console.log(sink);
  return median(samples);
}

// 1. WASM binary size
const wasmSize = fs.statSync(wasmPath).size;
console.log('=== @superdoh/dns WASM Binary ===');
console.log(`WASM size:            ${wasmSize.toLocaleString('en-US')} bytes (${(wasmSize / 1024).toFixed(1)} KiB)`);
console.log(`Large DNSSEC fixture: ${largeWire.byteLength.toLocaleString('en-US')} bytes (${largeParsed.answers.length + largeParsed.authority.length + largeParsed.additional.length} RRs)\n`);

// 2. Node.js V8 benchmark
const benchOps = [
  {
    name: 'buildQuery',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.buildQuery('cloudflare-ech.com', 65, 0x1234).byteLength,
  },
  {
    name: 'parseMessage (default)',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.parseMessage(cfHttpsWire).answers.length,
  },
  {
    name: 'parseMessage (includeDisplay)',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.parseMessage(cfHttpsWire, { includeDisplay: true }).answers.length,
  },
  {
    name: 'encodeMessage',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.encodeMessage(cfHttpsParsed).byteLength,
  },
  {
    name: 'parse + edit A + encode',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => {
      const m = dns.parseMessage(cfAWire);
      m.answers.find((r) => r.rtype === 1).rdata.A.addr = '203.0.113.10';
      return dns.encodeMessage(m).byteLength;
    },
  },
  {
    name: 'parse + edit HTTPS/ECH + encode',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => {
      const m = dns.parseMessage(cfHttpsWire);
      const h = m.answers.find((r) => r.rtype === 65);
      dns.setSvcParam(h, 4, ['203.0.113.10']);
      dns.setSvcParam(h, 5, cfEchB64);
      return dns.encodeMessage(m).byteLength;
    },
  },
  {
    name: 'editMessage.pad(468).toWire()',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.editMessage(cfHttpsWire).pad(468).toWire().byteLength,
  },
  {
    name: 'matchResponse',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.matchResponse(cfHttpsWire, cfHttpsQueryMatched).rcode,
  },
  {
    name: 'extractIps',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.extractIps(cfAWire).length,
  },
  {
    name: 'toDnsJson',
    iterations: ITERATIONS,
    warmup: WARMUP,
    fn: () => dns.toDnsJson(cfHttpsWire).Answer.length,
  },
  {
    name: `large (${(largeWire.byteLength / 1024).toFixed(1)}KB) parseMessage`,
    iterations: LARGE_ITERATIONS,
    warmup: LARGE_WARMUP,
    fn: () => dns.parseMessage(largeWire).answers.length,
  },
  {
    name: `large (${(largeWire.byteLength / 1024).toFixed(1)}KB) encodeMessage`,
    iterations: LARGE_ITERATIONS,
    warmup: LARGE_WARMUP,
    fn: () => dns.encodeMessage(largeParsed).byteLength,
  },
  {
    name: `large (${(largeWire.byteLength / 1024).toFixed(1)}KB) editMessage (DNSSEC)`,
    iterations: LARGE_ITERATIONS,
    warmup: LARGE_WARMUP,
    fn: () =>
      dns
        .editMessage(largeWire)
        .setTtl(60, { section: 'answers', rtype: 1 })
        .toWire().byteLength,
  },
];

function formatTable(title, rows) {
  console.log(`=== ${title} (median of ${TRIALS} trials) ===`);
  const header = `${'Operation'.padEnd(36)} | ${'N'.padStart(5)} | ${'Total (ms)'.padStart(10)} | ${'us/op'.padStart(10)} | ${'ops/sec'.padStart(10)}`;
  console.log(header);
  console.log('-'.repeat(header.length));
  for (const r of rows) {
    const usPerOp = (r.ms * 1000) / r.iterations;
    const opsPerSec = Math.round((r.iterations * 1000) / r.ms);
    console.log(
      `${r.name.padEnd(36)} | ${String(r.iterations).padStart(5)} | ${r.ms.toFixed(2).padStart(10)} | ${usPerOp.toFixed(2).padStart(10)} | ${opsPerSec.toLocaleString('en-US').padStart(10)}`,
    );
  }
  console.log('');
}

const nodeResults = benchOps.map((op) => ({
  name: op.name,
  iterations: op.iterations,
  ms: measureNode(op.fn, op.iterations, op.warmup),
}));
formatTable(`Node.js ${process.version}`, nodeResults);

// 3. Cloudflare workerd benchmark via Miniflare (host-timed batches minus N=0 IPC baseline)
const require = createRequire(path.join(repoRoot, 'package.json'));
const { Miniflare } = require('miniflare');

const workerScript = `
import * as dns from '../dist/entry/index.workerd.js';

function b64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

let fixtures = null;

function runOp(op, n) {
  const { cfHttpsWire, cfHttpsQueryMatched, cfAWire, cfHttpsParsed, cfEchB64, largeWire, largeParsed } = fixtures;
  let sink = 0;
  if (op === 'buildQuery') {
    for (let i = 0; i < n; i++) sink ^= dns.buildQuery('cloudflare-ech.com', 65, 0x1234).byteLength;
  } else if (op === 'parseMessage (default)') {
    for (let i = 0; i < n; i++) sink ^= dns.parseMessage(cfHttpsWire).answers.length;
  } else if (op === 'parseMessage (includeDisplay)') {
    for (let i = 0; i < n; i++) sink ^= dns.parseMessage(cfHttpsWire, { includeDisplay: true }).answers.length;
  } else if (op === 'encodeMessage') {
    for (let i = 0; i < n; i++) sink ^= dns.encodeMessage(cfHttpsParsed).byteLength;
  } else if (op === 'parse + edit A + encode') {
    for (let i = 0; i < n; i++) {
      const m = dns.parseMessage(cfAWire);
      m.answers.find(r => r.rtype === 1).rdata.A.addr = '203.0.113.10';
      sink ^= dns.encodeMessage(m).byteLength;
    }
  } else if (op === 'parse + edit HTTPS/ECH + encode') {
    for (let i = 0; i < n; i++) {
      const m = dns.parseMessage(cfHttpsWire);
      const h = m.answers.find(r => r.rtype === 65);
      dns.setSvcParam(h, 4, ['203.0.113.10']);
      dns.setSvcParam(h, 5, cfEchB64);
      sink ^= dns.encodeMessage(m).byteLength;
    }
  } else if (op === 'editMessage.pad(468).toWire()') {
    for (let i = 0; i < n; i++) sink ^= dns.editMessage(cfHttpsWire).pad(468).toWire().byteLength;
  } else if (op === 'matchResponse') {
    for (let i = 0; i < n; i++) sink ^= dns.matchResponse(cfHttpsWire, cfHttpsQueryMatched).rcode;
  } else if (op === 'extractIps') {
    for (let i = 0; i < n; i++) sink ^= dns.extractIps(cfAWire).length;
  } else if (op === 'toDnsJson') {
    for (let i = 0; i < n; i++) sink ^= dns.toDnsJson(cfHttpsWire).Answer.length;
  } else if (op.endsWith('parseMessage')) {
    for (let i = 0; i < n; i++) sink ^= dns.parseMessage(largeWire).answers.length;
  } else if (op.endsWith('encodeMessage')) {
    for (let i = 0; i < n; i++) sink ^= dns.encodeMessage(largeParsed).byteLength;
  } else if (op.endsWith('editMessage (DNSSEC)')) {
    for (let i = 0; i < n; i++) {
      sink ^= dns.editMessage(largeWire).setTtl(60, { section: 'answers', rtype: 1 }).toWire().byteLength;
    }
  }
  return sink;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/init') {
      const body = await request.json();
      const cfHttpsWire = b64(body.cfHttpsB64);
      const cfAWire = b64(body.cfAB64);
      const largeWire = b64(body.largeB64);
      const cfHttpsParsed = dns.parseMessage(cfHttpsWire);
      const cfHttpsQueryMatched = dns.buildQuery('cloudflare-ech.com', 65, cfHttpsParsed.id);
      const cfEchB64 = dns.getSvcParam(cfHttpsParsed.answers.find(r => r.rtype === 65), 5);
      const largeParsed = dns.parseMessage(largeWire);
      fixtures = { cfHttpsWire, cfHttpsQueryMatched, cfAWire, cfHttpsParsed, cfEchB64, largeWire, largeParsed };
      return Response.json({ ok: true });
    }
    const op = url.searchParams.get('op');
    const n = Number(url.searchParams.get('n') || 0);
    const sink = runOp(op, n);
    return new Response(String(sink));
  },
};
`;

const mf = new Miniflare({
  modules: true,
  modulesRoot: pkgRoot,
  scriptPath: path.join(pkgRoot, 'test/bench-worker-virtual.js'),
  script: workerScript,
  compatibilityDate: '2026-10-19',
  compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
  modulesRules: [
    { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
    { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
  ],
});

try {
  const initRes = await mf.dispatchFetch('https://bench.test/init', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      cfHttpsB64: realCaptures['cloudflare-ech.com:65'],
      cfAB64: realCaptures['cf.090227.xyz:1'],
      largeB64: Buffer.from(largeWire).toString('base64'),
    }),
  });
  assert.equal(initRes.status, 200);

  async function callBench(op, n) {
    const url = `https://bench.test/run?op=${encodeURIComponent(op)}&n=${n}`;
    const t0 = performance.now();
    const res = await mf.dispatchFetch(url);
    await res.text();
    const dt = performance.now() - t0;
    assert.equal(res.status, 200);
    return dt;
  }

  await callBench('buildQuery', 0);
  const ipcSamples = [];
  for (let i = 0; i < 10; i++) ipcSamples.push(await callBench('buildQuery', 0));
  const ipcBaselineMs = median(ipcSamples);

  const workerdResults = [];
  for (const op of benchOps) {
    await callBench(op.name, op.warmup);
    const samples = [];
    for (let t = 0; t < TRIALS; t++) {
      samples.push(Math.max(0.01, (await callBench(op.name, op.iterations)) - ipcBaselineMs));
    }
    workerdResults.push({
      name: op.name,
      iterations: op.iterations,
      ms: median(samples),
    });
  }
  const workerdVer = require('workerd/package.json').version;
  formatTable(
    `Cloudflare workerd ${workerdVer} (no_nodejs_compat, IPC baseline ${ipcBaselineMs.toFixed(2)} ms subtracted)`,
    workerdResults,
  );
} finally {
  await mf.dispose();
}
