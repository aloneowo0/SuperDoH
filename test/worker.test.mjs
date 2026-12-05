import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import esbuild from 'esbuild';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';
import * as tcp from '@superdoh/dns/tcp';

import { decode, makeFlight, readClientHello } from '../packages/ech-probe/test/support.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const require = createRequire(path.join(REPO_ROOT, 'package.json'));
const { Miniflare, Response: MfResponse } = require('miniflare');

const realCaptures = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'packages/dns/test/fixtures/real-dns.json'), 'utf8'),
);
const recordFixtures = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'packages/dns/test/fixtures/records.json'), 'utf8'),
);
const metaFixture = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'packages/ech-probe/test/fixtures/meta.json'), 'utf8'),
);
const certFixture = JSON.parse(
  fs.readFileSync(
    path.join(REPO_ROOT, 'packages/ech-probe/test/fixtures/certificates.json'),
    'utf8',
  ),
);

const CF_ECH_BASE64 = (() => {
  const msg = dns.parse(Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64'));
  const extracted = ech.extractHttpsEch(msg);
  assert.equal(extracted.length, 1);
  return extracted[0];
})();

const RAW_META_ECH = decode(metaFixture.base64);

const WORKERD_MODULE_RULES = [
  { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
  { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function makeDnsAnswerWire(queryMsg, answers, extra = {}) {
  const msg = dns.rr.createMessage({
    id: extra.id ?? queryMsg.id,
    flags:
      extra.flags ??
      (dns.FLAGS.QR | dns.FLAGS.RA | (queryMsg.flags & (dns.FLAGS.RD | dns.FLAGS.CD))),
    questions: extra.questions ?? queryMsg.questions.map((q) => ({ ...q })),
    answers,
    authority: extra.authority ?? [],
    additional: extra.additional ?? [],
  });
  if (extra.rcode !== undefined && extra.rcode !== 0) {
    dns.edns.setRcode(msg, extra.rcode);
  }
  return dns.encode(msg);
}

function makeARecords(name, addrs, ttl = 300) {
  return addrs.map((addr) => ({
    name,
    rtype: dns.TYPES.A,
    class: 1,
    ttl,
    rdata: { A: { addr } },
  }));
}

function makeAaaaRecords(name, addrs, ttl = 300) {
  return addrs.map((addr) => ({
    name,
    rtype: dns.TYPES.AAAA,
    class: 1,
    ttl,
    rdata: { Aaaa: { addr } },
  }));
}

function makeSoaRecord(zone = 'example.com', ttl = 300) {
  return {
    name: zone,
    rtype: dns.TYPES.SOA,
    class: 1,
    ttl,
    rdata: {
      Soa: {
        mname: `ns1.${zone}`,
        rname: `hostmaster.${zone}`,
        serial: 2026101901,
        refresh: 3600,
        retry: 600,
        expire: 86400,
        minimum: 300,
      },
    },
  };
}

function makeRrsigRdata(typeCovered, signerName = 'example') {
  return {
    Rrsig: {
      type_covered: dns.typeName(typeCovered),
      algorithm: 15,
      labels: 2,
      original_ttl: 300,
      expiration: 1900000000,
      inception: 1700000000,
      key_tag: 1234,
      signer_name: signerName,
      signature: Buffer.from('B'.repeat(64)).toString('base64'),
    },
  };
}

function dnsWireResponse(wire, status = 200, extraHeaders = {}) {
  return new MfResponse(wire, {
    status,
    headers: {
      'Content-Type': doh.DNS_MEDIA_TYPE,
      ...extraHeaders,
    },
  });
}

function nodeDnsWireResponse(wire, status = 200, extraHeaders = {}) {
  return new Response(wire, {
    status,
    headers: {
      'Content-Type': doh.DNS_MEDIA_TYPE,
      ...extraHeaders,
    },
  });
}

function makeMockProbeSocket({ delayMs = 0, failOpen = false, echBytes = RAW_META_ECH } = {}) {
  let closedCount = 0;
  let clientHello = null;
  let readableCtrl = null;

  const readable = new ReadableStream({
    start(ctrl) {
      readableCtrl = ctrl;
    },
  });

  const writable = new WritableStream({
    async write(chunk) {
      if (clientHello !== null) return;
      clientHello = readClientHello(chunk);
      if (delayMs > 0) await sleep(delayMs);
      const flight = await makeFlight(clientHello, echBytes, { certificates: certFixture });
      readableCtrl.enqueue(flight.wire);
      readableCtrl.close();
    },
  });

  const opened = failOpen ? Promise.reject(new Error('mock TCP connect refused')) : Promise.resolve();
  void opened.catch(() => {});

  return {
    socket: {
      opened,
      closed: Promise.resolve(),
      readable,
      writable,
      close() {
        closedCount++;
        return Promise.resolve();
      },
    },
    get closedCount() {
      return closedCount;
    },
    get clientHello() {
      return clientHello;
    },
  };
}

let tmpDir = '';
let mfDefault = null;
let mfEntranceNoSlash = null;
let mfEntranceSlashed = null;
let mfEntranceInvalid = null;
let mfTestCfg = null;
let nodeBundle = null;

let defaultOutbound = async () => new MfResponse('unexpected default outbound call', { status: 500 });
let entranceOutbound = async () => new MfResponse('unexpected entrance outbound call', { status: 500 });
let testCfgOutbound = async () => new MfResponse('unexpected testCfg outbound call', { status: 500 });

function cleanupTmpDir() {
  if (tmpDir && fs.existsSync(tmpDir)) {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    } catch {
      // Best-effort process exit fallback; after() asserts complete removal.
    }
  }
}

process.once('exit', cleanupTmpDir);

before(async () => {
  try {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-worker-test-'));

    const wasmSrc = path.join(REPO_ROOT, 'packages/dns/dist/wasm/dns_bindgen_bg.wasm');
    fs.copyFileSync(wasmSrc, path.join(tmpDir, 'dns_bindgen_bg.wasm'));

    const wasmExternalPlugin = {
      name: 'wasm-flat-external',
      setup(build) {
        build.onResolve({ filter: /\.wasm$/ }, () => ({
          path: './dns_bindgen_bg.wasm',
          external: true,
        }));
      },
    };

    const defaultBundlePath = path.join(tmpDir, 'worker-default.js');
    const testCfgEntryPath = path.join(tmpDir, 'worker-testcfg-entry.ts');
    const testCfgBundlePath = path.join(tmpDir, 'worker-testcfg.js');
    const workerdHarnessEntryPath = path.join(tmpDir, 'workerd-harness-entry.js');
    const workerdHarnessBundlePath = path.join(tmpDir, 'workerd-harness.js');
    const nodeBarrelEntryPath = path.join(tmpDir, 'node-barrel-entry.ts');
    const nodeBarrelBundlePath = path.join(tmpDir, 'node-barrel.mjs');

    const srcFsPath = (rel) => path.join(REPO_ROOT, 'src', rel).replaceAll('\\', '/');
    const supportFsPath = path
      .join(REPO_ROOT, 'packages/ech-probe/test/support.mjs')
      .replaceAll('\\', '/');

    // Test Worker config: deterministic mock upstreams (domestic + foreign ECS + foreign non-ECS)
    // and test-friendly timeouts while reusing real DEFAULT_CONFIG profiles & blockedCidrs.
    fs.writeFileSync(
      testCfgEntryPath,
      `import { createWorkerHandler } from ${JSON.stringify(srcFsPath('index.ts'))};
import { DEFAULT_CONFIG } from ${JSON.stringify(srcFsPath('config.ts'))};
import { __resetEchCachesForTests } from ${JSON.stringify(srcFsPath('ech.ts'))};
import { __resetProbeCacheForTests } from ${JSON.stringify(srcFsPath('profile.ts'))};
import { decode, makeFlight, readClientHello } from ${JSON.stringify(supportFsPath)};

const defaultRawMetaEch = decode(${JSON.stringify(metaFixture.base64)});
const defaultMetaCerts = ${JSON.stringify(certFixture)};
let defaultEchConnectCalls = 0;
const pendingWaitUntils: Promise<unknown>[] = [];

function defaultTestEchConnect() {
  defaultEchConnectCalls++;
  let ctrlRef: ReadableStreamDefaultController<Uint8Array>;
  let seen = false;
  const readable = new ReadableStream<Uint8Array>({
    start(c) {
      ctrlRef = c;
    },
  });
  const writable = new WritableStream<Uint8Array>({
    async write(chunk) {
      if (seen) return;
      seen = true;
      const ch = readClientHello(chunk);
      const flight = await makeFlight(ch, defaultRawMetaEch, { certificates: defaultMetaCerts });
      ctrlRef.enqueue(flight.wire);
      ctrlRef.close();
    },
  });
  return {
    opened: Promise.resolve(),
    closed: Promise.resolve(),
    readable,
    writable,
    close() {
      return Promise.resolve();
    },
  };
}

export const TEST_CONFIG = {
  ...DEFAULT_CONFIG,
  ecsProtectMs: 80,
  hardTimeoutMs: 500,
  preferredTimeoutMs: 250,
  upstreams: [
    { name: 'domestic', url: 'https://domestic.doh.test/dns-query', ecs: true, domestic: true },
    { name: 'ecs', url: 'https://ecs.doh.test/dns-query', ecs: true, domestic: false },
    { name: 'noecs', url: 'https://noecs.doh.test/dns-query', ecs: false, domestic: false },
    { name: 'extra', url: 'https://extra.doh.test/dns-query', ecs: false, domestic: false },
  ],
};

const baseHandler = createWorkerHandler(TEST_CONFIG);

export default {
  async fetch(request: Request, env?: Record<string, unknown>, ctx?: ExecutionContext) {
    const pathname = new URL(request.url).pathname;
    if (pathname === '/__test_reset__') {
      await Promise.allSettled(pendingWaitUntils.splice(0));
      defaultEchConnectCalls = 0;
      __resetEchCachesForTests(false);
      __resetProbeCacheForTests(false);
      return Response.json({ ok: true });
    }
    if (pathname === '/__test_reset_l1_only__') {
      await Promise.allSettled(pendingWaitUntils.splice(0));
      __resetEchCachesForTests(true);
      __resetProbeCacheForTests(true);
      return Response.json({ ok: true, defaultEchConnectCalls });
    }
    if (pathname === '/__test_stats__') {
      await Promise.allSettled(pendingWaitUntils.splice(0));
      return Response.json({ defaultEchConnectCalls });
    }

    const wrappedCtx = ctx
      ? {
          waitUntil(promise: Promise<unknown>) {
            pendingWaitUntils.push(promise);
            ctx.waitUntil(promise);
          },
          passThroughOnException() {
            ctx.passThroughOnException();
          },
        }
      : undefined;
    const effectiveEnv =
      env && env.__ECH_CONNECT__ !== undefined
        ? env
        : { ...(env ?? {}), __ECH_CONNECT__: defaultTestEchConnect };
    return baseHandler.fetch(request, effectiveEnv as never, wrappedCtx);
  },
};
export { createWorkerHandler } from ${JSON.stringify(srcFsPath('index.ts'))};
`,
      'utf8',
    );

    // In-isolate workerd harness for >16KB GET ?dns= and in-isolate __ECH_CONNECT__ / HTTPS hint tests
    fs.writeFileSync(
      workerdHarnessEntryPath,
      `import workerDefault from './worker-default.js';
import workerTestCfg from './worker-testcfg.js';
import { decode, makeFlight, readClientHello } from ${JSON.stringify(supportFsPath)};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/__test_')) {
      return workerTestCfg.fetch(request, env, ctx);
    }

    if (url.pathname === '/forward-doh') {
      const targetUrl = url.searchParams.get('target') || 'https://doh.test/dns-query';
      const country = request.headers.get('X-Test-Country');
      const dohReq = new Request(targetUrl, {
        method: request.method,
        headers: request.headers,
        body: request.method === 'POST' ? await request.arrayBuffer() : undefined,
      });
      if (country) {
        Object.defineProperty(dohReq, 'cf', { value: { country } });
      }
      return workerTestCfg.fetch(dohReq, env, ctx);
    }

    if (url.pathname === '/test-oversized-get-dns') {
      const bigB64 = 'A'.repeat(87384);
      const syntheticReq = new Request('https://doh.test/dns-query?dns=' + bigB64, {
        method: 'GET',
        headers: { Accept: 'application/dns-message' },
      });
      return workerDefault.fetch(syntheticReq, {});
    }

    if (url.pathname === '/test-workerd-meta-ech') {
      const payload = await request.json();
      const rawEch = decode(payload.metaBase64);
      let connects = 0;
      const connectFn = () => {
        connects++;
        let ctrlRef;
        let seen = false;
        const readable = new ReadableStream({ start(c) { ctrlRef = c; } });
        const writable = new WritableStream({
          async write(chunk) {
            if (seen) return;
            seen = true;
            const ch = readClientHello(chunk);
            const flight = await makeFlight(ch, rawEch, { certificates: payload.certificates });
            ctrlRef.enqueue(flight.wire);
            ctrlRef.close();
          },
        });
        return {
          opened: Promise.resolve(),
          closed: Promise.resolve(),
          readable,
          writable,
          close() { return Promise.resolve(); },
        };
      };

      const makeReq = () => {
        const req = new Request('https://doh.test/dns-query?name=www.facebook.com&type=HTTPS', {
          method: 'GET',
          headers: { Accept: 'application/dns-json' },
        });
        Object.defineProperty(req, 'cf', { value: { country: 'CN' } });
        return req;
      };

      const res1 = await workerTestCfg.fetch(makeReq(), { __ECH_CONNECT__: connectFn });
      const body1 = await res1.json();
      const res2 = await workerTestCfg.fetch(makeReq(), { __ECH_CONNECT__: connectFn });
      const body2 = await res2.json();
      return Response.json({ status: res1.status, connects, body1, body2 });
    }

    if (url.pathname === '/test-workerd-real-tcp') {
      const { portA, portB } = await request.json();
      const { createWorkerHandler } = await import('./worker-testcfg.js');
      const tcpWorker = createWorkerHandler({
        upstreams: [
          { name: 'tcp-fast', url: \`tcp://127.0.0.1:\${portA}\`, ecs: true, domestic: false },
          { name: 'tcp-slow', url: \`tcp://127.0.0.1:\${portB}\`, ecs: true, domestic: false },
        ],
        ecsPrefix4: 24,
        ecsPrefix6: 56,
        ecsProtectMs: 20,
        hardTimeoutMs: 500,
        preferredTimeoutMs: 250,
        blockedCidrs: { v4: new Uint32Array(0), v6: [] },
        profiles: [],
      });
      const dohReq = new Request('https://doh.test/dns-query?name=tcp-live.example&type=A', {
        method: 'GET',
        headers: {
          Accept: 'application/dns-json',
          'CF-Connecting-IP': '203.0.114.88',
        },
      });
      return tcpWorker.fetch(dohReq, {});
    }

    return new Response('unknown harness route', { status: 404 });
  },
};
`,
      'utf8',
    );

    // Node test barrel for direct Part 2 core engine unit & edge-case tests
    fs.writeFileSync(
      nodeBarrelEntryPath,
      `export * from ${JSON.stringify(srcFsPath('index.ts'))};
export * from ${JSON.stringify(srcFsPath('config.ts'))};
export * from ${JSON.stringify(srcFsPath('data/cidrs.ts'))};
export * from ${JSON.stringify(srcFsPath('cidr.ts'))};
export * from ${JSON.stringify(srcFsPath('doh.ts'))};
export * from ${JSON.stringify(srcFsPath('edns.ts'))};
export * from ${JSON.stringify(srcFsPath('upstream.ts'))};
export * from ${JSON.stringify(srcFsPath('ech.ts'))};
export * from ${JSON.stringify(srcFsPath('profile.ts'))};
`,
      'utf8',
    );

    const nodeWorkspaceExternalPlugin = {
      name: 'node-workspace-external',
      setup(build) {
        const map = {
          '@superdoh/dns': path.join(REPO_ROOT, 'packages/dns/dist/entry/index.node.js'),
          '@superdoh/dns/doh': path.join(REPO_ROOT, 'packages/dns/dist/entry/doh.node.js'),
          '@superdoh/dns/ech': path.join(REPO_ROOT, 'packages/dns/dist/entry/ech.node.js'),
          '@superdoh/dns/tcp': path.join(REPO_ROOT, 'packages/dns/dist/tcp.js'),
          '@superdoh/ech-probe': path.join(REPO_ROOT, 'packages/ech-probe/dist/entry/index.node.js'),
        };
        build.onResolve({ filter: /^@superdoh\// }, (args) => {
          const target = map[args.path];
          if (!target) throw new Error(`Unmapped workspace import: ${args.path}`);
          return { path: pathToFileURL(target).href, external: true };
        });
      },
    };

    await Promise.all([
      esbuild.build({
        absWorkingDir: REPO_ROOT,
        entryPoints: [path.join(REPO_ROOT, 'src/index.ts')],
        outfile: defaultBundlePath,
        bundle: true,
        format: 'esm',
        conditions: ['workerd'],
        external: ['*.wasm', 'cloudflare:sockets'],
        plugins: [wasmExternalPlugin],
      }),
      esbuild.build({
        absWorkingDir: REPO_ROOT,
        entryPoints: [testCfgEntryPath],
        outfile: testCfgBundlePath,
        bundle: true,
        format: 'esm',
        conditions: ['workerd'],
        external: ['*.wasm', 'cloudflare:sockets'],
        plugins: [wasmExternalPlugin],
      }),
      esbuild.build({
        absWorkingDir: REPO_ROOT,
        entryPoints: [nodeBarrelEntryPath],
        outfile: nodeBarrelBundlePath,
        bundle: true,
        platform: 'node',
        format: 'esm',
        conditions: ['node'],
        external: ['cloudflare:sockets'],
        plugins: [nodeWorkspaceExternalPlugin],
      }),
    ]);

    await esbuild.build({
      absWorkingDir: REPO_ROOT,
      entryPoints: [workerdHarnessEntryPath],
      outfile: workerdHarnessBundlePath,
      bundle: true,
      format: 'esm',
      conditions: ['workerd'],
      external: ['./worker-default.js', './worker-testcfg.js', '*.wasm', 'cloudflare:sockets'],
    });

    nodeBundle = await import(pathToFileURL(nodeBarrelBundlePath).href);

    mfDefault = new Miniflare({
      modules: true,
      scriptPath: defaultBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      outboundService: (req) => defaultOutbound(req),
    });

    mfEntranceNoSlash = new Miniflare({
      modules: true,
      scriptPath: defaultBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      bindings: { ENTRANCE: 's3cr3t' },
      outboundService: (req) => entranceOutbound(req),
    });

    mfEntranceSlashed = new Miniflare({
      modules: true,
      scriptPath: defaultBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      bindings: { ENTRANCE: '/s3cr3t/' },
      outboundService: (req) => entranceOutbound(req),
    });

    mfEntranceInvalid = new Miniflare({
      modules: true,
      scriptPath: defaultBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      bindings: { ENTRANCE: '../bad' },
      outboundService: async () => new MfResponse('unexpected', { status: 500 }),
    });

    mfTestCfg = new Miniflare({
      workers: [
        {
          name: 'main',
          modules: true,
          scriptPath: testCfgBundlePath,
          modulesRoot: tmpDir,
          compatibilityDate: '2026-10-19',
          compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
          modulesRules: WORKERD_MODULE_RULES,
          outboundService: (req) => testCfgOutbound(req),
        },
        {
          name: 'harness',
          modules: true,
          scriptPath: workerdHarnessBundlePath,
          modulesRoot: tmpDir,
          compatibilityDate: '2026-10-19',
          compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
          modulesRules: WORKERD_MODULE_RULES,
          outboundService: (req) => testCfgOutbound(req),
        },
      ],
    });

    await Promise.all([
      mfDefault.ready,
      mfEntranceNoSlash.ready,
      mfEntranceSlashed.ready,
      mfEntranceInvalid.ready,
      mfTestCfg.ready,
    ]);
  } catch (err) {
    await Promise.allSettled([
      mfDefault?.dispose(),
      mfEntranceNoSlash?.dispose(),
      mfEntranceSlashed?.dispose(),
      mfEntranceInvalid?.dispose(),
      mfTestCfg?.dispose(),
    ]);
    cleanupTmpDir();
    throw err;
  }
});

after(async () => {
  await Promise.allSettled([
    mfDefault?.dispose(),
    mfEntranceNoSlash?.dispose(),
    mfEntranceSlashed?.dispose(),
    mfEntranceInvalid?.dispose(),
    mfTestCfg?.dispose(),
  ]);
  cleanupTmpDir();
  assert.equal(
    tmpDir ? fs.existsSync(tmpDir) : false,
    false,
    'Temporary test bundle directory must be completely removed',
  );
});

// ============================================================================
// Part 1: Real Cloudflare workerd Runtime Verification via Miniflare
// ============================================================================

describe('Part 1: Real Cloudflare workerd verification (no_nodejs_compat, no_nodejs_compat_v2)', () => {
  describe('1. Single-Path Pure-API Routing & ENTRANCE Fail-Closed Contract', () => {
    it('serves only /dns-query and /health when ENTRANCE is unset, returns 404 elsewhere, and omits X-DoH-Request-ID', async () => {
      let outboundCount = 0;
      defaultOutbound = async (req) => {
        outboundCount++;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'])),
        );
      };

      // GET /health
      const healthRes = await mfDefault.dispatchFetch('https://superdoh.test/health');
      assert.equal(healthRes.status, 200);
      assert.equal(healthRes.headers.get('Content-Type'), 'application/json;charset=utf-8');
      assert.equal(healthRes.headers.get('Cache-Control'), 'no-store');
      assert.equal(healthRes.headers.get('X-DoH-Request-ID'), null);
      const health = await healthRes.json();
      assert.equal(health.status, 'ok');
      assert.deepEqual(health.upstreams, ['google', 'opendns']);
      assert.deepEqual(health.profiles, ['cf-remap', 'meta', 'google', 'cf', 'cft', 'vrc']);
      assert.equal(health.echEnabled, true);

      // /dns-query works for GET ?dns=, POST wire, and GET DNS-JSON
      const qWire = dns.query('route.example', 'A', { id: 0x1010 });
      const postRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: qWire,
      });
      assert.equal(postRes.status, 200);
      assert.equal(postRes.headers.get('X-DoH-Request-ID'), null);

      const getWireRes = await mfDefault.dispatchFetch(
        `https://superdoh.test/dns-query?dns=${doh.encodeDnsBase64Url(qWire)}`,
      );
      assert.equal(getWireRes.status, 200);
      assert.equal(getWireRes.headers.get('X-DoH-Request-ID'), null);

      const getJsonRes = await mfDefault.dispatchFetch(
        'https://superdoh.test/dns-query?name=route.example&type=A',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      assert.equal(getJsonRes.status, 200);
      assert.equal(getJsonRes.headers.get('X-DoH-Request-ID'), null);
      assert.equal((await getJsonRes.json()).Answer[0].data, '93.184.216.34');

      // Removed frontend/legacy/unknown routes must return 404 with zero upstream calls
      const hitsBefore404 = outboundCount;
      for (const badPath of [
        '/',
        '/en',
        '/config.json',
        '/google/dns-query',
        '/cf/dns-query',
        '/dns-query/health',
        '/dns-query/',
        '/css/style.css',
        '/unknown',
      ]) {
        const res = await mfDefault.dispatchFetch(`https://superdoh.test${badPath}`);
        assert.equal(res.status, 404, `Expected 404 for ${badPath}`);
        assert.equal(await res.text(), 'Not Found');
        assert.equal(res.headers.get('X-DoH-Request-ID'), null);
      }
      assert.equal(outboundCount, hitsBefore404);
    });

    it('mounts DoH directly at /<ENTRANCE> and health at /<ENTRANCE>/health when ENTRANCE is configured (with or without slashes)', async () => {
      let outboundCount = 0;
      entranceOutbound = async (req) => {
        outboundCount++;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['198.51.100.42'])),
        );
      };

      const qWire = dns.query('secret-route.example', 'A', { id: 0x2020 });
      for (const mf of [mfEntranceNoSlash, mfEntranceSlashed]) {
        const healthRes = await mf.dispatchFetch('https://superdoh.test/s3cr3t/health');
        assert.equal(healthRes.status, 200);
        const healthBody = await healthRes.json();
        assert.deepEqual(healthBody, { status: 'ok' });
        assert.equal(healthBody.upstreams, undefined);
        assert.equal(healthBody.profiles, undefined);
        assert.equal(healthBody.echEnabled, undefined);
        assert.equal(healthRes.headers.get('X-DoH-Request-ID'), null);

        const healthHead = await mf.dispatchFetch('https://superdoh.test/s3cr3t/health', {
          method: 'HEAD',
        });
        assert.equal(healthHead.status, 200);
        assert.equal(healthHead.headers.get('Content-Length'), String(JSON.stringify({ status: 'ok' }).length));
        assert.equal((await healthHead.arrayBuffer()).byteLength, 0);

        const healthPost = await mf.dispatchFetch('https://superdoh.test/s3cr3t/health', {
          method: 'POST',
        });
        assert.equal(healthPost.status, 405);
        assert.equal(healthPost.headers.get('Allow'), 'GET, HEAD');

        // Anti-active-probing stealth root decoy page on GET / and HEAD /
        const rootGet = await mf.dispatchFetch('https://superdoh.test/');
        assert.equal(rootGet.status, 200);
        assert.equal(rootGet.headers.get('Content-Type'), 'text/html; charset=utf-8');
        assert.equal(rootGet.headers.get('Cache-Control'), 'public, max-age=3600');
        const rootHtml = await rootGet.text();
        assert.match(rootHtml, /^<!doctype html>/i);
        assert.ok(rootHtml.length >= 900 && rootHtml.length <= 2500);
        assert.doesNotMatch(rootHtml, /\b(?:doh|dns|proxy|cloudflare|workers?|superdoh)\b/i);

        const rootHead = await mf.dispatchFetch('https://superdoh.test/', { method: 'HEAD' });
        assert.equal(rootHead.status, 200);
        assert.equal(
          rootHead.headers.get('Content-Length'),
          String(new TextEncoder().encode(rootHtml).byteLength),
        );
        assert.equal((await rootHead.arrayBuffer()).byteLength, 0);

        const dohPost = await mf.dispatchFetch('https://superdoh.test/s3cr3t', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: qWire,
        });
        assert.equal(dohPost.status, 200);
        assert.equal(dohPost.headers.get('X-DoH-Request-ID'), null);
        const parsed = dns.parse(new Uint8Array(await dohPost.arrayBuffer()));
        assert.equal(parsed.answers[0].rdata.A.addr, '198.51.100.42');

        const dohGet = await mf.dispatchFetch(
          `https://superdoh.test/s3cr3t?dns=${doh.encodeDnsBase64Url(qWire)}`,
        );
        assert.equal(dohGet.status, 200);

        const dohJson = await mf.dispatchFetch(
          'https://superdoh.test/s3cr3t?name=secret-route.example&type=A',
          { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
        );
        assert.equal(dohJson.status, 200);
        assert.equal((await dohJson.json()).Answer[0].data, '198.51.100.42');

        const hitsBefore404 = outboundCount;
        // POST / must still return 404 (zero DoH probing oracle)
        const postRootRes = await mf.dispatchFetch('https://superdoh.test/', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: qWire,
        });
        assert.equal(postRootRes.status, 404);
        assert.equal(postRootRes.headers.get('Content-Type'), 'text/html; charset=utf-8');
        const stealth404Html = await postRootRes.text();
        assert.match(stealth404Html, /404 Not Found/);

        for (const blockedPath of [
          '/dns-query',
          '/dns-query?name=example.com&type=A',
          `/dns-query?dns=${doh.encodeDnsBase64Url(qWire)}`,
          '/health',
          '/s3cr3t/dns-query',
          '/s3cr3t/',
          '/s3cr3t/unknown',
        ]) {
          const res = await mf.dispatchFetch(`https://superdoh.test${blockedPath}`, {
            method: blockedPath === '/dns-query' ? 'POST' : 'GET',
            headers: blockedPath === '/dns-query' ? { 'Content-Type': doh.DNS_MEDIA_TYPE } : {},
            body: blockedPath === '/dns-query' ? qWire : undefined,
          });
          assert.equal(res.status, 404, `Expected 404 for ${blockedPath} when ENTRANCE=s3cr3t`);
          assert.equal(res.headers.get('Content-Type'), 'text/html; charset=utf-8');
          assert.equal(await res.text(), stealth404Html);
        }
        assert.equal(outboundCount, hitsBefore404);
      }
    });

    it('fails closed on malformed ENTRANCE (all routes return 404 in workerd and normalizeEntrance rejects invalid patterns)', async () => {
      for (const pathItem of ['/', '/dns-query', '/health', '/bad', '/../bad']) {
        const res = await mfEntranceInvalid.dispatchFetch(`https://superdoh.test${pathItem}`);
        assert.equal(res.status, 404, `Expected fail-closed 404 for ${pathItem}`);
      }

      // Direct unit checks on normalizeEntrance
      assert.equal(nodeBundle.normalizeEntrance(undefined), '');
      assert.equal(nodeBundle.normalizeEntrance(''), '');
      assert.equal(nodeBundle.normalizeEntrance('   '), '');
      assert.equal(nodeBundle.normalizeEntrance('/'), '');
      assert.equal(nodeBundle.normalizeEntrance('s3cr3t'), '/s3cr3t');
      assert.equal(nodeBundle.normalizeEntrance(' /s3cr3t/ '), '/s3cr3t');
      assert.equal(nodeBundle.normalizeEntrance('v1/doh-api_2'), '/v1/doh-api_2');

      for (const bad of ['../bad', 'a/../b', './x', 'bad?x=1', 'bad#frag', 'bad path', 'bad//x']) {
        assert.equal(
          nodeBundle.normalizeEntrance(bad),
          null,
          `Expected normalizeEntrance(${JSON.stringify(bad)}) to return null`,
        );
      }

      // Also verify bad?x=1 via createWorkerHandler directly
      const handler = nodeBundle.createWorkerHandler();
      const failRes = await handler.fetch(new Request('https://superdoh.test/dns-query'), {
        ENTRANCE: 'bad?x=1',
      });
      assert.equal(failRes.status, 404);
    });
  });

  describe('2. RFC 8484 Wire, Full 38-RR DNS-JSON, HTTP Error Codes & Canary', () => {
    it('enforces 405, 415, 406, 400, 413, and 414 HTTP boundaries with zero upstream calls', async () => {
      let outboundCount = 0;
      defaultOutbound = async () => {
        outboundCount++;
        return new MfResponse('unexpected', { status: 500 });
      };

      const validWire = dns.query('example.com', 'A', { id: 0x1234 });

      // 405 Method Not Allowed + Allow: GET, HEAD, POST, OPTIONS
      const putRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'PUT',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: validWire,
      });
      assert.equal(putRes.status, 405);
      assert.equal(putRes.headers.get('Allow'), 'GET, HEAD, POST, OPTIONS');
      assert.equal(putRes.headers.get('Access-Control-Allow-Origin'), '*');
      assert.equal(putRes.headers.get('X-DoH-Request-ID'), null);
      assert.equal((await putRes.json()).error, 'method_not_allowed');

      // 415 Unsupported Media Type
      const badCtRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: validWire,
      });
      assert.equal(badCtRes.status, 415);
      assert.equal((await badCtRes.json()).error, 'unsupported_media_type');

      // 406 Not Acceptable
      const notAccRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, Accept: 'text/html' },
        body: validWire,
      });
      assert.equal(notAccRes.status, 406);
      assert.equal((await notAccRes.json()).error, 'not_acceptable');

      // 400 Truncated, QR=1, multi-question, non-IN QCLASS, ambiguous ?dns=&name=
      const truncRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: new Uint8Array([0, 1, 1, 0, 0]),
      });
      assert.equal(truncRes.status, 400);
      assert.equal((await truncRes.json()).error, 'invalid_dns_query');

      const qr1Wire = new Uint8Array(validWire);
      qr1Wire[2] |= 0x80;
      const qr1Res = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: qr1Wire,
      });
      assert.equal(qr1Res.status, 400);

      const multiQWire = dns.encode(
        dns.rr.createMessage({
          id: 0x2222,
          flags: dns.FLAGS.RD,
          questions: [
            { name: 'a.example.com', rtype: dns.TYPES.A, class: 1 },
            { name: 'b.example.com', rtype: dns.TYPES.AAAA, class: 1 },
          ],
        }),
      );
      const multiRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: multiQWire,
      });
      assert.equal(multiRes.status, 400);

      // Non-IN QCLASS (CH = 3) returns HTTP 200 OK with DNS RCODE = 5 (REFUSED)
      const chWire = new Uint8Array(validWire);
      chWire[chWire.byteLength - 1] = 3;
      const chRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: chWire,
      });
      assert.equal(chRes.status, 200);
      assert.equal(chRes.headers.get('Cache-Control'), 'private, no-store');
      const chParsed = dns.parse(new Uint8Array(await chRes.arrayBuffer()));
      assert.equal(chParsed.rcode, 5);
      assert.equal(chParsed.questions[0].class, 3);

      const b64Query = doh.encodeDnsBase64Url(validWire);
      const ambigRes = await mfDefault.dispatchFetch(
        `https://superdoh.test/dns-query?dns=${b64Query}&name=example.com`,
      );
      assert.equal(ambigRes.status, 400);
      assert.equal((await ambigRes.json()).error, 'ambiguous_query');

      // 413 Oversized POST (> 65535 bytes) & in-isolate GET ?dns= (> 65535 decoded bytes)
      const oversizedPostRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: new Uint8Array(65536),
      });
      assert.equal(oversizedPostRes.status, 413);
      assert.equal((await oversizedPostRes.json()).error, 'dns_message_too_large');

      const harness = await mfTestCfg.getWorker('harness');
      const oversizedGetRes = await harness.fetch('https://harness.test/test-oversized-get-dns');
      assert.equal(oversizedGetRes.status, 413);
      assert.equal(oversizedGetRes.headers.get('X-DoH-Request-ID'), null);
      assert.equal((await oversizedGetRes.json()).error, 'dns_message_too_large');

      // 414 URI Too Long on DNS-JSON ?name= exceeding 2048 chars
      const longName = 'a'.repeat(2100);
      const uriLongRes = await mfDefault.dispatchFetch(
        `https://superdoh.test/dns-query?name=${longName}&type=A`,
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      assert.equal(uriLongRes.status, 414);
      assert.equal((await uriLongRes.json()).error, 'uri_too_long');

      assert.equal(outboundCount, 0);
    });

    it('supports POST wire, GET ?dns=, GET DNS-JSON, POST Accept: application/dns-json, all 38 RR types, and use-application-dns.net NXDOMAIN', async () => {
      let outboundCount = 0;
      defaultOutbound = async (req) => {
        outboundCount++;
        const qWire = new Uint8Array(await req.arrayBuffer());
        const qMsg = dns.parse(qWire);
        const q = qMsg.questions[0];

        if (q.name === 'rich.example.com' && q.rtype === dns.TYPES.HTTPS) {
          const httpsRec = {
            name: 'alias.example.com',
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 120,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(httpsRec, dns.SVC_PARAMS.ALPN, ['h2', 'h3']);
          ech.setHttpsEch(httpsRec, CF_ECH_BASE64);

          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: q.name,
                rtype: dns.TYPES.CNAME,
                class: 1,
                ttl: 120,
                rdata: { Cname: { cname: 'alias.example.com' } },
              },
              httpsRec,
            ]),
          );
        }

        if (q.name === 'mail-txt.example.com') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: 'mail-txt.example.com',
                rtype: dns.TYPES.MX,
                class: 1,
                ttl: 300,
                rdata: { Mx: { preference: 10, exchange: 'mx1.example.com' } },
              },
              {
                name: 'mail-txt.example.com',
                rtype: dns.TYPES.TXT,
                class: 1,
                ttl: 300,
                rdata: { Txt: ['v=spf1 include:example.com ~all'] },
              },
            ]),
          );
        }

        if (q.name === 'all38.example') {
          const allAnswers = recordFixtures.map((row) => ({
            name: 'all38.example',
            rtype: row.rtype,
            class: 1,
            ttl: 60,
            rdata: dns.rr.decodeRdata(row.rtype, row.bytes),
          }));
          return dnsWireResponse(makeDnsAnswerWire(qMsg, allAnswers));
        }

        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'], 300)),
        );
      };

      const checkHeaders = (res, expectedCtPrefix, expectedCacheControl) => {
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('Cache-Control'), expectedCacheControl);
        assert.equal(res.headers.get('Vary'), 'Accept');
        assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
        assert.equal(res.headers.get('X-DoH-Request-ID'), null);
        assert.equal(res.headers.get('X-Upstream-Time'), null);
        assert.ok(res.headers.get('Content-Length') !== null);
        assert.ok(res.headers.get('Content-Type')?.startsWith(expectedCtPrefix));
      };

      // Canary use-application-dns.net A & AAAA -> immediate NXDOMAIN with 0 upstream calls
      const hitsBeforeCanary = outboundCount;
      for (const qtype of ['A', 'AAAA']) {
        const res = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.query('use-application-dns.net', qtype, { id: 0x1001 }),
        });
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('Cache-Control'), 'private, max-age=300');
        assert.equal(res.headers.get('X-DoH-Request-ID'), null);
        assert.equal(res.headers.get('X-Upstream-Time'), null);
        const parsed = dns.parse(new Uint8Array(await res.arrayBuffer()));
        assert.equal(parsed.rcode, 3);
        assert.equal(parsed.answers.length, 0);
      }
      assert.equal(outboundCount, hitsBeforeCanary);

      // 1. POST wire
      const qWire = dns.query('example.com', 'A', { id: 0x4455 });
      const postRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, Accept: doh.DNS_MEDIA_TYPE },
        body: qWire,
      });
      checkHeaders(postRes, doh.DNS_MEDIA_TYPE, 'private, max-age=300');
      const postParsed = dns.parse(new Uint8Array(await postRes.arrayBuffer()));
      assert.equal(postParsed.id, 0x4455);
      assert.equal(postParsed.answers[0].rdata.A.addr, '93.184.216.34');

      // 2. GET ?dns=
      const getWireRes = await mfDefault.dispatchFetch(
        `https://superdoh.test/dns-query?dns=${doh.encodeDnsBase64Url(qWire)}`,
        { headers: { Accept: doh.DNS_MEDIA_TYPE } },
      );
      checkHeaders(getWireRes, doh.DNS_MEDIA_TYPE, 'private, max-age=300');
      const getParsed = dns.parse(new Uint8Array(await getWireRes.arrayBuffer()));
      assert.equal(getParsed.id, 0x4455);

      // 3. GET DNS-JSON HTTPS
      const getJsonRes = await mfDefault.dispatchFetch(
        'https://superdoh.test/dns-query?name=rich.example.com&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      checkHeaders(getJsonRes, doh.DNS_JSON_MEDIA_TYPE, 'private, max-age=120');
      const richJson = await getJsonRes.json();
      assert.equal(richJson.Status, 0);
      assert.equal(richJson.Answer.find((a) => a.type === dns.TYPES.CNAME).data, 'alias.example.com.');
      assert.ok(richJson.Answer.find((a) => a.type === dns.TYPES.HTTPS).data.includes(CF_ECH_BASE64));

      // 4. POST wire with Accept: application/dns-json
      const mxTxtWire = dns.query('mail-txt.example.com', 'ANY', { id: 0x5678 });
      const postJsonRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          Accept: doh.DNS_JSON_MEDIA_TYPE,
        },
        body: mxTxtWire,
      });
      checkHeaders(postJsonRes, doh.DNS_JSON_MEDIA_TYPE, 'private, max-age=300');
      const mxTxtJson = await postJsonRes.json();
      assert.equal(mxTxtJson.Answer.find((a) => a.type === dns.TYPES.MX).data, '10 mx1.example.com.');
      assert.equal(
        mxTxtJson.Answer.find((a) => a.type === dns.TYPES.TXT).data,
        '"v=spf1 include:example.com ~all"',
      );

      // 5. All 38 native RR types in DNS-JSON
      const all38Res = await mfDefault.dispatchFetch(
        'https://superdoh.test/dns-query?name=all38.example&type=ANY',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      checkHeaders(all38Res, doh.DNS_JSON_MEDIA_TYPE, 'private, max-age=60');
      const all38Json = await all38Res.json();
      assert.equal(all38Json.Answer.length, 38);
      for (let i = 0; i < recordFixtures.length; i++) {
        assert.equal(all38Json.Answer[i].type, recordFixtures[i].rtype);
        assert.equal(typeof all38Json.Answer[i].data, 'string');
        assert.ok(all38Json.Answer[i].data.length > 0);
      }
    });
  });

  describe('3. Upstream Security, EDNS0/ECS & blockedCidrs', () => {
    it('injects ECS /24 and /56 + DO + payload=4096 for public IPs and omits ECS for private/CGNAT/link-local IPs', async () => {
      let lastUpstreamQuery = null;
      defaultOutbound = async (req) => {
        const qWire = new Uint8Array(await req.arrayBuffer());
        lastUpstreamQuery = dns.parse(qWire);
        return dnsWireResponse(
          makeDnsAnswerWire(
            lastUpstreamQuery,
            makeARecords(lastUpstreamQuery.questions[0].name, ['93.184.216.34']),
          ),
        );
      };

      const rawQuery = dns.query('ecs-check.example', 'A', { id: 0x1111 });

      const resV4 = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '203.0.114.55',
        },
        body: rawQuery,
      });
      assert.equal(resV4.status, 200);
      const ednsV4 = dns.edns.get(lastUpstreamQuery);
      assert.equal(ednsV4.udpPayloadSize, 4096);
      assert.notEqual(ednsV4.flags & 0x8000, 0);
      assert.deepEqual(dns.edns.ecs.get(lastUpstreamQuery), {
        address: '203.0.114.0',
        sourcePrefix: 24,
        scopePrefix: 0,
      });

      const resV6 = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '2400:cb00::1',
        },
        body: rawQuery,
      });
      assert.equal(resV6.status, 200);
      const ednsV6 = dns.edns.get(lastUpstreamQuery);
      assert.equal(ednsV6.udpPayloadSize, 4096);
      assert.notEqual(ednsV6.flags & 0x8000, 0);
      const ecsV6 = dns.edns.ecs.get(lastUpstreamQuery);
      assert.equal(ecsV6.sourcePrefix, 56);
      assert.equal(ecsV6.scopePrefix, 0);
      assert.match(ecsV6.address, /^2400:cb00:/);

      for (const nonPublicIp of ['10.0.0.1', '100.64.1.1', '127.0.0.1', 'fe80::1']) {
        const resPriv = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: {
            'Content-Type': doh.DNS_MEDIA_TYPE,
            'CF-Connecting-IP': nonPublicIp,
          },
          body: rawQuery,
        });
        assert.equal(resPriv.status, 200);
        const ednsPriv = dns.edns.get(lastUpstreamQuery);
        assert.equal(ednsPriv.udpPayloadSize, 4096);
        assert.notEqual(ednsPriv.flags & 0x8000, 0);
        assert.equal(dns.edns.ecs.get(lastUpstreamQuery), null);
      }
    });

    it('rejects non-200, oversized bodies, mismatched ID/QNAME/QTYPE/QR=0, and blockedCidrs (EDE 17 when OPT sent), while preserving NXDOMAIN/NODATA', async () => {
      defaultOutbound = async (req) => {
        const qWire = new Uint8Array(await req.arrayBuffer());
        const qMsg = dns.parse(qWire);
        const q = qMsg.questions[0];

        if (q.name === 'http503.example') {
          return new MfResponse('upstream gateway failure', { status: 503 });
        }
        if (q.name === 'cl65536.example') {
          return new MfResponse(new Uint8Array(65536), {
            status: 200,
            headers: {
              'Content-Type': doh.DNS_MEDIA_TYPE,
              'Content-Length': '65536',
            },
          });
        }
        if (q.name === 'stream-oversize.example') {
          let step = 0;
          const stream = new ReadableStream({
            pull(ctrl) {
              step++;
              if (step <= 2) ctrl.enqueue(new Uint8Array(40000));
              else ctrl.close();
            },
          });
          return new MfResponse(stream, {
            status: 200,
            headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          });
        }
        if (q.name === 'bad-id.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34']), {
              id: (qMsg.id + 1) & 0xffff,
            }),
          );
        }
        if (q.name === 'bad-qname.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords('spoofed.example', ['93.184.216.34']), {
              questions: [{ name: 'spoofed.example', rtype: q.rtype, class: 1 }],
            }),
          );
        }
        if (q.name === 'bad-qtype.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:2800:220:1::1']), {
              questions: [{ name: q.name, rtype: dns.TYPES.AAAA, class: 1 }],
            }),
          );
        }
        if (q.name === 'qr0.example') {
          return dnsWireResponse(qWire);
        }
        if (q.name === 'loopback4.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['127.0.0.1'])));
        }
        if (q.name === 'zero4.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['0.0.0.0'])));
        }
        if (q.name === 'loopback6.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['::1'])));
        }
        if (q.name === 'nxdomain.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [], { rcode: 3, authority: [makeSoaRecord('example')] }),
          );
        }
        if (q.name === 'nodata.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [], { rcode: 0, authority: [makeSoaRecord('example')] }),
          );
        }
        return new MfResponse('unexpected', { status: 500 });
      };

      const sendQuery = async (name, qtype, withOpt) => {
        const msg = dns.rr.createMessage({
          id: 0x3344,
          flags: dns.FLAGS.RD,
          questions: [{ name, rtype: dns.typeCode(qtype), class: 1 }],
        });
        if (withOpt) {
          dns.edns.set(msg, { udpPayloadSize: 1232 });
        }
        const res = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.encode(msg),
        });
        assert.equal(res.status, 200);
        return dns.parse(new Uint8Array(await res.arrayBuffer()));
      };

      // Blocked IP cases -> EDE 17 Filtered (only when client sent OPT)
      for (const [domain, qtype] of [
        ['loopback4.example', 'A'],
        ['zero4.example', 'A'],
        ['loopback6.example', 'AAAA'],
      ]) {
        const withOptResp = await sendQuery(domain, qtype, true);
        assert.equal(withOptResp.rcode, 2, `Expected SERVFAIL for ${domain}`);
        assert.deepEqual(dns.edns.ede.get(withOptResp), { code: 17, text: 'Filtered' });

        const noOptResp = await sendQuery(domain, qtype, false);
        assert.equal(noOptResp.rcode, 2);
        assert.equal(dns.edns.get(noOptResp), null);
      }

      // Non-200 / validation / oversize failures -> SERVFAIL + EDE 22 No reachable upstream (only when OPT sent)
      for (const [domain, qtype] of [
        ['http503.example', 'A'],
        ['cl65536.example', 'A'],
        ['stream-oversize.example', 'A'],
        ['bad-id.example', 'A'],
        ['bad-qname.example', 'A'],
        ['bad-qtype.example', 'A'],
        ['qr0.example', 'A'],
      ]) {
        const withOptResp = await sendQuery(domain, qtype, true);
        assert.equal(withOptResp.rcode, 2, `Expected SERVFAIL for ${domain}`);
        assert.deepEqual(dns.edns.ede.get(withOptResp), { code: 22, text: 'No reachable upstream' });

        const noOptResp = await sendQuery(domain, qtype, false);
        assert.equal(noOptResp.rcode, 2);
        assert.equal(dns.edns.get(noOptResp), null);
      }

      // Stream cancellation spy verification
      {
        let clPulled = 0;
        let clCancelled = 0;
        await assert.rejects(
          () =>
            nodeBundle.readDnsResponseBody({
              headers: new Headers({ 'Content-Length': '65536' }),
              body: new ReadableStream(
                {
                  pull(ctrl) {
                    clPulled++;
                    ctrl.enqueue(new Uint8Array(1024));
                  },
                  cancel() {
                    clCancelled++;
                  },
                },
                { highWaterMark: 0 },
              ),
            }),
          RangeError,
        );
        assert.equal(clPulled, 0);
        assert.equal(clCancelled, 1);

        let streamPulled = 0;
        let streamCancelled = 0;
        await assert.rejects(
          () =>
            nodeBundle.readDnsResponseBody({
              headers: new Headers(),
              body: new ReadableStream(
                {
                  pull(ctrl) {
                    streamPulled++;
                    ctrl.enqueue(new Uint8Array(40000));
                  },
                  cancel() {
                    streamCancelled++;
                  },
                },
                { highWaterMark: 0 },
              ),
            }),
          RangeError,
        );
        assert.equal(streamPulled, 2);
        assert.equal(streamCancelled, 1);
      }

      const nxResp = await sendQuery('nxdomain.example', 'A', false);
      assert.equal(nxResp.rcode, 3);
      assert.equal(nxResp.authority[0].rtype, dns.TYPES.SOA);

      const nodataResp = await sendQuery('nodata.example', 'AAAA', false);
      assert.equal(nodataResp.rcode, 0);
      assert.equal(nodataResp.answers.length, 0);
      assert.equal(nodataResp.authority[0].rtype, dns.TYPES.SOA);
    });
  });

  describe('4. Unified Dual-Path Scheduler, Declarative ServiceProfiles & Dynamic ECH in workerd', () => {
    it('enforces dual-path ECS protect window and max 2 concurrent paths in workerd', async () => {
      const seenHostsByQname = new Map();

      testCfgOutbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;

        const list = seenHostsByQname.get(qname) ?? [];
        list.push(host);
        seenHostsByQname.set(qname, list);

        if (qname === 'ecs-wins.example') {
          if (host === 'noecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.10'])));
          }
          if (host === 'domestic.doh.test') {
            await sleep(15);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.20'])));
          }
          return new MfResponse('unexpected third upstream', { status: 500 });
        }

        if (qname === 'ecs-fails.example') {
          if (host === 'noecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.11'])));
          }
          return new MfResponse('down', { status: 503 });
        }

        if (qname === 'ecs-stalls.example') {
          if (host === 'noecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.12'])));
          }
          await sleep(220);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.99'])));
        }

        if (qname === 'neg-then-pos.example') {
          if (host === 'domestic.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
          }
          await sleep(25);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.33'])));
        }

        if (qname === 'all-neg.example') {
          if (host === 'domestic.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
          }
          return new MfResponse('down', { status: 503 });
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      const queryCN = async (qname) => {
        const res = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: {
            'Content-Type': doh.DNS_MEDIA_TYPE,
            'CF-Connecting-IP': '203.0.114.88',
          },
          body: dns.query(qname, 'A', { id: 0x2000 }),
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200);
        return dns.parse(new Uint8Array(await res.arrayBuffer()));
      };

      const winMsg = await queryCN('ecs-wins.example');
      assert.deepEqual(winMsg.answers.map((a) => a.rdata.A.addr), ['198.51.100.20']);
      assert.deepEqual(
        seenHostsByQname.get('ecs-wins.example').sort(),
        ['domestic.doh.test', 'noecs.doh.test'],
      );
      assert.equal(seenHostsByQname.get('ecs-wins.example').length, 2);

      const failMsg = await queryCN('ecs-fails.example');
      assert.deepEqual(failMsg.answers.map((a) => a.rdata.A.addr), ['198.51.100.11']);
      assert.ok(seenHostsByQname.get('ecs-fails.example').length <= 2);

      const stallMsg = await queryCN('ecs-stalls.example');
      assert.deepEqual(stallMsg.answers.map((a) => a.rdata.A.addr), ['198.51.100.12']);

      const negPosMsg = await queryCN('neg-then-pos.example');
      assert.deepEqual(negPosMsg.answers.map((a) => a.rdata.A.addr), ['198.51.100.33']);

      const allNegMsg = await queryCN('all-neg.example');
      assert.equal(allNegMsg.rcode, 3);
      assert.equal(allNegMsg.answers.length, 0);
    });

    it('executes declarative ServiceProfiles (regions, blockIpv6, preferred + foreignOnly + verifyCidrs + fallback, static replace & prepend) in workerd', async () => {
      await mfTestCfg.dispatchFetch('https://superdoh.test/__test_reset__');
      const harness = await mfTestCfg.getWorker('harness');
      await harness.fetch('https://harness.test/__test_reset__');

      const stage2PreferredHosts = new Set();
      let preferredShouldFail = false;
      let igStage1Hits = 0;
      let xStage1Hits = 0;

      testCfgOutbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;

        if (qname === 'cloudflare-ech.com' && qMsg.questions[0].rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(rewriteWireId(realCaptures['cloudflare-ech.com:65'], qMsg.id));
        }

        // Preferred domain resolution (must run on foreignOnly: never hits domestic.doh.test)
        if (
          qname === 'worker.cloudfront.182682.xyz' ||
          qname === 'worker.vercel.182682.xyz'
        ) {
          stage2PreferredHosts.add(host);
          if (preferredShouldFail) {
            return new MfResponse('preferred down', { status: 503 });
          }
          if (qname === 'worker.cloudfront.182682.xyz') {
            if (host === 'ecs.doh.test') {
              // Mixed CFT + non-CFT IP -> verifyCidrs keeps only CFT IP
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(qname, ['13.32.10.10', '198.51.100.250'])),
              );
            }
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['13.32.10.11'])));
          }
          if (qname === 'worker.vercel.182682.xyz') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['76.76.21.99'])));
          }
        }

        // Stage 1 responses
        if (qname === 'x.com') {
          xStage1Hits++;
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['104.244.42.1'])));
        }
        if (qname === 'geoip-cf.example') {
          if (qMsg.questions[0].rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(qname, ['2606:4700::1'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['104.16.1.1'])));
        }
        if (qname === 'geoip-cft.example' || qname === 'geoip-cft-fallback.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['13.32.1.1'])));
        }
        if (qname === 'geoip-vrc.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['76.76.21.21'])));
        }
        if (qname === 'instagram.com') {
          igStage1Hits++;
          if (qMsg.questions[0].rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(qname, ['2a03:2880::1'])));
          }
          return dnsWireResponse(
            makeDnsAnswerWire(
              qMsg,
              makeARecords(qname, ['198.51.100.222', '57.144.44.99', '157.240.1.1', '157.240.1.2', '157.240.1.3']),
            ),
          );
        }
        if (qname === 'gemini.google.com') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['142.250.4.100'])));
        }
        if (qname === 'www.google.com') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['142.250.72.100'])));
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      const queryWithCountry = async (qname, qtype, country) => {
        const res = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.query(qname, qtype, { id: 0x3001 }),
          cf: country ? { country } : undefined,
        });
        assert.equal(res.status, 200);
        return dns.parse(new Uint8Array(await res.arrayBuffer()));
      };

      // 1. Remap AAAA blocked immediately; A uses Pre-Stage-1 static replace with CF_PREFERRED_IPS (0 Stage-1 queries!)
      const xHitsBeforeCn = xStage1Hits;
      const xAaaa = await queryWithCountry('x.com', 'AAAA', 'CN');
      assert.equal(xAaaa.rcode, 0);
      assert.equal(xAaaa.answers.length, 0);

      const xA = await queryWithCountry('x.com', 'A', 'CN');
      assert.deepEqual(xA.answers.map((a) => a.rdata.A.addr), [
        '104.18.33.47',
        '104.19.54.28',
        '198.41.192.1',
        '172.64.153.208',
      ]);
      assert.equal(xA.answers[0].ttl, 300);
      assert.equal(xStage1Hits, xHitsBeforeCn, 'CF remap CN A/AAAA must take 0 Stage-1 upstream queries');

      // 2. GeoIP CF static replace + AAAA block, and CFT / VRC preferred routing; domestic.doh.test excluded
      const cfMsg = await queryWithCountry('geoip-cf.example', 'A', 'CN');
      assert.deepEqual(cfMsg.answers.map((a) => a.rdata.A.addr), [
        '104.18.33.47',
        '104.19.54.28',
        '198.41.192.1',
        '172.64.153.208',
      ]);
      const cfAaaaMsg = await queryWithCountry('geoip-cf.example', 'AAAA', 'CN');
      assert.equal(cfAaaaMsg.rcode, 0);
      assert.equal(cfAaaaMsg.answers.length, 0);

      const cftMsg = await queryWithCountry('geoip-cft.example', 'A', 'CN');
      assert.deepEqual(cftMsg.answers.map((a) => a.rdata.A.addr), ['13.32.10.10']);

      const vrcMsg = await queryWithCountry('geoip-vrc.example', 'A', 'CN');
      assert.deepEqual(vrcMsg.answers.map((a) => a.rdata.A.addr), ['76.76.21.99']);

      assert.equal(stage2PreferredHosts.has('domestic.doh.test'), false);

      // Preferred fallback to Stage 1 when preferred fails
      preferredShouldFail = true;
      const cftFallback = await queryWithCountry('geoip-cft-fallback.example', 'A', 'CN');
      assert.deepEqual(cftFallback.answers.map((a) => a.rdata.A.addr), ['13.32.1.1']);
      preferredShouldFail = false;

      // 3. Meta profile: AAAA blocked, A uses Pre-Stage-1 static replace with META_IG_IPS (0 Stage-1 upstream queries!)
      const igHitsBeforeCn = igStage1Hits;
      const igAaaa = await queryWithCountry('instagram.com', 'AAAA', 'CN');
      assert.equal(igAaaa.rcode, 0);
      assert.equal(igAaaa.answers.length, 0);

      const igA = await queryWithCountry('instagram.com', 'A', 'CN');
      assert.deepEqual(igA.answers.map((a) => a.rdata.A.addr), [
        '57.144.20.35',
        '31.13.89.174',
        '157.240.26.174',
        '57.144.202.35',
      ]);
      assert.equal(igStage1Hits, igHitsBeforeCn, 'Meta CN A/AAAA must take 0 Stage-1 upstream queries');

      // 4. Google profile: gemini.google.com prepends 47.102.115.14; www.google.com non-IP rule falls back to Stage 1
      const gemA = await queryWithCountry('gemini.google.com', 'A', 'CN');
      assert.deepEqual(gemA.answers.map((a) => a.rdata.A.addr), ['47.102.115.14', '142.250.4.100']);

      const googA = await queryWithCountry('www.google.com', 'A', 'CN');
      assert.deepEqual(googA.answers.map((a) => a.rdata.A.addr), ['142.250.72.100']);

      // 5. Non-CN region skips CN-only profiles and returns Stage 1 unmodified
      const igUsAaaa = await queryWithCountry('instagram.com', 'AAAA', 'US');
      assert.deepEqual(igUsAaaa.answers.map((a) => a.rdata.Aaaa.addr), ['2a03:2880::1']);
      const xUsA = await queryWithCountry('x.com', 'A', 'US');
      assert.deepEqual(xUsA.answers.map((a) => a.rdata.A.addr), ['104.244.42.1']);
    });

    it('runs dynamic ECH (dns mode + tls-probe mode + ipv4hint shortcut vs cached probe) inside no_nodejs_compat workerd', async () => {
      await mfTestCfg.dispatchFetch('https://superdoh.test/__test_reset__');
      const harnessInit = await mfTestCfg.getWorker('harness');
      await harnessInit.fetch('https://harness.test/__test_reset__');

      let echDnsHits = 0;
      let aProbeHits = 0;

      testCfgOutbound = async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          echDnsHits++;
          return dnsWireResponse(rewriteWireId(realCaptures['cloudflare-ech.com:65'], qMsg.id));
        }

        if (q.name === 'www.facebook.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: 'www.facebook.com',
                rtype: dns.TYPES.CNAME,
                class: 1,
                ttl: 300,
                rdata: { Cname: { cname: 'star-mini.c10r.facebook.com' } },
              },
            ]),
          );
        }

        if (q.name === 'hint-cf.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: 'cdn.hint-cf.example',
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 120,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.ALPN, ['h3', 'h2']);
          dns.svcb.setParam(rec, dns.SVC_PARAMS.IPV4HINT, ['104.16.0.1']);
          return dnsWireResponse(
            makeDnsAnswerWire(
              qMsg,
              [
                {
                  name: q.name,
                  rtype: dns.TYPES.CNAME,
                  class: 1,
                  ttl: 120,
                  rdata: { Cname: { cname: 'cdn.hint-cf.example' } },
                },
                {
                  name: q.name,
                  rtype: dns.TYPES.RRSIG,
                  class: 1,
                  ttl: 120,
                  rdata: makeRrsigRdata(dns.TYPES.CNAME, 'hint-cf.example'),
                },
                rec,
                {
                  name: 'cdn.hint-cf.example',
                  rtype: dns.TYPES.RRSIG,
                  class: 1,
                  ttl: 120,
                  rdata: makeRrsigRdata(dns.TYPES.HTTPS, 'hint-cf.example'),
                },
              ],
              { flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.AD },
            ),
          );
        }

        if (q.name === 'hint-noncf.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: q.name,
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 120,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.ALPN, ['h2']);
          dns.svcb.setParam(rec, dns.SVC_PARAMS.IPV4HINT, ['93.184.216.34']);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }

        if (q.name === 'nohint-cf.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: q.name,
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 120,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.ALPN, ['h2']);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }

        if (q.name === 'nohint-cf.example' && q.rtype === dns.TYPES.A) {
          aProbeHits++;
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.0.2'])));
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      const harness = await mfTestCfg.getWorker('harness');

      // 1. Meta tls-probe inside workerd + cache hit on 2nd query
      const metaRes = await harness.fetch('https://harness.test/test-workerd-meta-ech', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ metaBase64: metaFixture.base64, certificates: certFixture }),
      });
      assert.equal(metaRes.status, 200);
      const metaJson = await metaRes.json();
      assert.equal(metaJson.connects, 1);
      assert.equal(metaJson.body1.Answer.length, 1);
      assert.equal(metaJson.body1.Answer[0].type, dns.TYPES.HTTPS);
      const metaAnswerData = metaJson.body1.Answer[0].data;
      assert.match(metaAnswerData, /\balpn=(?:"h2"|h2)(?:\s|$)/);
      assert.equal(metaAnswerData.includes('h3'), false);
      const metaEchMatch = metaAnswerData.match(/\bech=([^\s"]+)/);
      assert.ok(metaEchMatch, `expected ech=... in ${metaAnswerData}`);
      const parsedMetaEch = ech.parseEchConfigList(metaEchMatch[1]);
      assert.equal(parsedMetaEch.configs.length, 1);
      assert.equal(parsedMetaEch.configs[0].publicName, 'ech-public.atmeta.com');
      assert.equal(
        parsedMetaEch.configs.some((c) => c.known && c.publicName === 'scontent.xx.fbcdn.net'),
        false,
      );
      assert.ok(metaJson.body2.Answer[0].data.includes(`ech=${parsedMetaEch.base64}`));

      // 2. CF ipv4hint shortcut inside workerd: strips CNAME for Chromium CNAME sync, injects ECH on owner hint-cf.example, strips ipv4hint, overrides alpn to h2, clears AD/TC, strips RRSIG(HTTPS), 0 A-probes
      const hintCfWireRes = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.query('hint-cf.example', 'HTTPS', { id: 0x4141 }),
        cf: { country: 'CN' },
      });
      assert.equal(hintCfWireRes.status, 200);
      const hintCfWire = new Uint8Array(await hintCfWireRes.arrayBuffer());
      const hintCfHttps = ech.inspectHttps(hintCfWire);
      assert.equal(hintCfHttps.ipv4Hints.length, 0);
      assert.deepEqual(hintCfHttps.alpn, ['h2']);
      const hintCfMsg = dns.parse(hintCfWire);
      assert.equal(hintCfMsg.flags & dns.FLAGS.AD, 0);
      assert.equal(hintCfMsg.flags & dns.FLAGS.TC, 0);
      assert.equal(hintCfMsg.answers.length, 1);
      assert.equal(hintCfMsg.answers[0].rtype, dns.TYPES.HTTPS);
      assert.equal(hintCfMsg.answers[0].name, 'hint-cf.example');
      assert.equal(hintCfMsg.answers.some((r) => r.rtype === dns.TYPES.CNAME), false);
      assert.equal(
        hintCfMsg.answers.some(
          (r) => r.rtype === dns.TYPES.RRSIG && r.rdata.Rrsig.type_covered === 'HTTPS',
        ),
        false,
      );
      assert.deepEqual(ech.extractHttpsEch(hintCfMsg), [CF_ECH_BASE64]);
      assert.equal(aProbeHits, 0);
      const echDnsHitsAfterHintCf = echDnsHits;
      assert.ok(echDnsHitsAfterHintCf >= 1 && echDnsHitsAfterHintCf <= 2);

      // 3. Non-CF ipv4hint shortcut: passes through unchanged with 0 A-probes
      const nonCfRes = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=hint-noncf.example&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE }, cf: { country: 'CN' } },
      );
      const nonCfJson = await nonCfRes.json();
      assert.equal(nonCfJson.Answer[0].data.includes('ech='), false);
      assert.equal(aProbeHits, 0);

      // 4. No hints: falls back to cached A-probe once, reuses cached ECH & probe cache on second request
      const noHint1 = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=nohint-cf.example&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE }, cf: { country: 'CN' } },
      );
      const noHint1Json = await noHint1.json();
      assert.ok(noHint1Json.Answer[0].data.includes(`ech=${CF_ECH_BASE64}`));
      const aProbeHitsAfterFirst = aProbeHits;
      assert.ok(aProbeHitsAfterFirst >= 1 && aProbeHitsAfterFirst <= 2);
      assert.equal(echDnsHits, echDnsHitsAfterHintCf, 'ECH config cache from hint-cf must be reused');

      const noHint2 = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=nohint-cf.example&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE }, cf: { country: 'CN' } },
      );
      const noHint2Json = await noHint2.json();
      assert.ok(noHint2Json.Answer[0].data.includes(`ech=${CF_ECH_BASE64}`));
      assert.equal(aProbeHits, aProbeHitsAfterFirst, '2nd query must hit probe cache with 0 outbound A queries');
      assert.equal(echDnsHits, echDnsHitsAfterHintCf, 'ECH config cache must be reused with 0 new DNS queries');
    });

    it('shares L2 caches.default ECH configs (dns + tls-probe) and concurrent A <-> HTTPS classification across L1 resets and separate workerd isolates', async () => {
      await mfTestCfg.dispatchFetch('https://superdoh.test/__test_reset__');
      const harness = await mfTestCfg.getWorker('harness');
      await harness.fetch('https://harness.test/__test_reset__');

      let echDnsHits = 0;
      let cfConcurrentAHits = 0;
      let cfConcurrentHttpsStage1Hits = 0;
      let echDelayMs = 0;

      testCfgOutbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          echDnsHits++;
          if (echDelayMs > 0) await sleep(echDelayMs);
          return dnsWireResponse(rewriteWireId(realCaptures['cloudflare-ech.com:65'], qMsg.id));
        }

        if (q.name === 'cf-concurrent.example' && q.rtype === dns.TYPES.A) {
          if (host === 'noecs.doh.test') {
            await sleep(120);
          }
          cfConcurrentAHits++;
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.2.2'])));
        }

        if (q.name === 'cf-concurrent.example' && q.rtype === dns.TYPES.HTTPS) {
          cfConcurrentHttpsStage1Hits++;
          return new MfResponse('unexpected Stage-1 HTTPS query', { status: 500 });
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      // 1. Meta tls-probe L2 caches.default sharing:
      //    Query 1 on main warms L2 caches.default (1 TLS probe connect).
      const fbRes1 = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=www.facebook.com&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE }, cf: { country: 'CN' } },
      );
      assert.equal(fbRes1.status, 200);
      const fbJson1 = await fbRes1.json();
      assert.equal(fbJson1.Answer.length, 1);
      assert.ok(fbJson1.Answer[0].data.includes('ech='));

      const statsAfterFb1 = await (
        await mfTestCfg.dispatchFetch('https://superdoh.test/__test_reset_l1_only__')
      ).json();
      assert.equal(statsAfterFb1.defaultEchConnectCalls, 1);

      //    Query 2 on main after L1 clear hits L2 caches.default with 0 new TLS probe connects!
      const fbRes2 = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=www.facebook.com&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE }, cf: { country: 'CN' } },
      );
      assert.equal(fbRes2.status, 200);
      const fbJson2 = await fbRes2.json();
      assert.equal(fbJson2.Answer[0].data, fbJson1.Answer[0].data);
      const statsAfterFb2 = await (
        await mfTestCfg.dispatchFetch('https://superdoh.test/__test_stats__')
      ).json();
      assert.equal(statsAfterFb2.defaultEchConnectCalls, 1, 'L2 caches.default hit must take 0 TLS probes');

      //    Query 3 on separate harness workerd isolate (cold L1) ALSO hits L2 caches.default with 0 TLS probes!
      const fbRes3 = await harness.fetch(
        'https://harness.test/forward-doh?target=' +
          encodeURIComponent('https://doh.test/dns-query?name=www.facebook.com&type=HTTPS'),
        {
          headers: { Accept: doh.DNS_JSON_MEDIA_TYPE, 'X-Test-Country': 'CN' },
        },
      );
      assert.equal(fbRes3.status, 200);
      const fbJson3 = await fbRes3.json();
      assert.equal(fbJson3.Answer[0].data, fbJson1.Answer[0].data);
      const harnessStats = await (await harness.fetch('https://harness.test/__test_stats__')).json();
      assert.equal(harnessStats.defaultEchConnectCalls, 0, 'Separate isolate must hit L2 caches.default with 0 TLS probes');

      // 2. Concurrent A + HTTPS piggybacking & cold-start synchronization on CIDR-matched cf-concurrent.example:
      echDelayMs = 70;
      let aFinishedAt = 0;
      let httpsFinishedAt = 0;
      const [concARes, concHttpsRes] = await Promise.all([
        mfTestCfg
          .dispatchFetch('https://superdoh.test/dns-query', {
            method: 'POST',
            headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
            body: dns.query('cf-concurrent.example', 'A', { id: 0x6101 }),
            cf: { country: 'CN' },
          })
          .then(async (r) => {
            aFinishedAt = performance.now();
            return dns.parse(new Uint8Array(await r.arrayBuffer()));
          }),
        mfTestCfg
          .dispatchFetch('https://superdoh.test/dns-query', {
            method: 'POST',
            headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
            body: dns.query('cf-concurrent.example', 'HTTPS', { id: 0x6102 }),
            cf: { country: 'CN' },
          })
          .then(async (r) => {
            httpsFinishedAt = performance.now();
            return dns.parse(new Uint8Array(await r.arrayBuffer()));
          }),
      ]);
      echDelayMs = 0;

      assert.deepEqual(concARes.answers.map((a) => a.rdata.A.addr), [
        '104.18.33.47',
        '104.19.54.28',
        '198.41.192.1',
        '172.64.153.208',
      ]);
      assert.equal(concHttpsRes.answers.length, 1);
      assert.deepEqual(ech.extractHttpsEch(concHttpsRes), [CF_ECH_BASE64]);
      assert.equal(
        cfConcurrentHttpsStage1Hits,
        0,
        'Concurrent HTTPS must classify via A probeInFlight/L1/L2 with 0 Stage-1 HTTPS queries',
      );
      assert.ok(cfConcurrentAHits >= 1 && cfConcurrentAHits <= 2, 'Only the single concurrent A resolution should run');
      assert.ok(echDnsHits >= 1 && echDnsHits <= 2, 'Cold ECH DNS refresh runs once across dual-path');
      assert.ok(
        Math.abs(aFinishedAt - httpsFinishedAt) < 45,
        `Stage-2 CF A and HTTPS must stay synchronized inside 50ms window (delta=${Math.abs(aFinishedAt - httpsFinishedAt).toFixed(1)}ms)`,
      );

      // 3. Clear L1 memory caches on main, then verify subsequent HTTPS query hits L2 IP cache + L2 ECH cache with 0 upstream queries total!
      await mfTestCfg.dispatchFetch('https://superdoh.test/__test_reset_l1_only__');
      const aHitsBeforeL2 = cfConcurrentAHits;
      const echHitsBeforeL2 = echDnsHits;

      const l2HttpsRes = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.query('cf-concurrent.example', 'HTTPS', { id: 0x6103 }),
        cf: { country: 'CN' },
      });
      assert.equal(l2HttpsRes.status, 200);
      const l2HttpsMsg = dns.parse(new Uint8Array(await l2HttpsRes.arrayBuffer()));
      assert.deepEqual(ech.extractHttpsEch(l2HttpsMsg), [CF_ECH_BASE64]);
      assert.equal(cfConcurrentAHits, aHitsBeforeL2, 'L2 IP cache hit must perform 0 A queries');
      assert.equal(cfConcurrentHttpsStage1Hits, 0, 'L2 IP cache hit must perform 0 Stage-1 HTTPS queries');
      assert.equal(echDnsHits, echHitsBeforeL2, 'L2 ECH cache hit must perform 0 ECH DNS queries');

      // 4. Separate harness isolate (cold L1) ALSO serves cf-concurrent.example HTTPS with 0 upstream queries!
      const crossIsoHttpsRes = await harness.fetch(
        'https://harness.test/forward-doh?target=' +
          encodeURIComponent('https://doh.test/dns-query?name=cf-concurrent.example&type=HTTPS'),
        {
          headers: { Accept: doh.DNS_JSON_MEDIA_TYPE, 'X-Test-Country': 'CN' },
        },
      );
      assert.equal(crossIsoHttpsRes.status, 200);
      const crossIsoJson = await crossIsoHttpsRes.json();
      assert.ok(crossIsoJson.Answer[0].data.includes(`ech=${CF_ECH_BASE64}`));
      assert.equal(cfConcurrentAHits, aHitsBeforeL2, 'Cross-isolate L2 hit must perform 0 A queries');
      assert.equal(cfConcurrentHttpsStage1Hits, 0, 'Cross-isolate L2 hit must perform 0 Stage-1 HTTPS queries');
      assert.equal(echDnsHits, echHitsBeforeL2, 'Cross-isolate L2 hit must perform 0 ECH DNS queries');
    });
  });

  describe('5. RFC Compliance, 468-Byte Padding, Cache-Control, HEAD/CORS, DNS-JSON Params, Sanitization, Bogon/TC=1 & Meta Subdomains', () => {
    it('applies RFC 8467 468-byte wire padding when client sends OPT, HTTP X-Padding without OPT or on JSON, and never emits X-Upstream-Time', async () => {
      defaultOutbound = async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'], 180)),
        );
      };

      // 1. Wire query WITH OPT -> 468-byte aligned wire via EDNS Option 12, no X-Padding header
      const optQuery = dns.query('pad-opt.example', 'A', { id: 0x9001, edns: true });
      const optRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: optQuery,
      });
      assert.equal(optRes.status, 200);
      assert.equal(optRes.headers.get('X-Upstream-Time'), null);
      assert.equal(optRes.headers.get('X-Padding'), null);
      const optWire = new Uint8Array(await optRes.arrayBuffer());
      assert.equal(optWire.byteLength % 468, 0);
      assert.equal(optRes.headers.get('Content-Length'), String(optWire.byteLength));
      const optParsed = dns.parse(optWire);
      assert.notEqual(dns.edns.padding.get(optParsed), null);

      // 2. Wire query WITHOUT OPT -> no OPT added on wire, HTTP X-Padding aligns body to 468-byte block
      const plainQuery = dns.query('pad-noopt.example', 'A', { id: 0x9002 });
      const plainRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: plainQuery,
      });
      assert.equal(plainRes.status, 200);
      assert.equal(plainRes.headers.get('X-Upstream-Time'), null);
      const plainWire = new Uint8Array(await plainRes.arrayBuffer());
      assert.equal(dns.edns.get(dns.parse(plainWire)), null);
      const plainXPad = plainRes.headers.get('X-Padding');
      assert.ok(plainXPad !== null && /^X+$/.test(plainXPad));
      assert.ok(plainXPad.length >= 1 && plainXPad.length <= 468);
      assert.equal((plainWire.byteLength + plainXPad.length) % 468, 0);
      assert.equal(plainRes.headers.get('Content-Length'), String(plainWire.byteLength));

      // 3. application/dns-json -> HTTP X-Padding aligns UTF-8 JSON body to 468-byte block
      const jsonRes = await mfDefault.dispatchFetch(
        'https://superdoh.test/dns-query?name=pad-json.example&type=A',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      assert.equal(jsonRes.status, 200);
      assert.equal(jsonRes.headers.get('X-Upstream-Time'), null);
      const jsonBytes = new Uint8Array(await jsonRes.arrayBuffer());
      const jsonXPad = jsonRes.headers.get('X-Padding');
      assert.ok(jsonXPad !== null && /^X+$/.test(jsonXPad));
      assert.ok(jsonXPad.length >= 1 && jsonXPad.length <= 468);
      assert.equal((jsonBytes.byteLength + jsonXPad.length) % 468, 0);
      assert.equal(jsonRes.headers.get('Content-Length'), String(jsonBytes.byteLength));
    });

    it('computes RFC 8484 §5.1 + RFC 2308 §5 Cache-Control across positive, negative SOA, blockIpv6, ttl=0, and error responses', async () => {
      testCfgOutbound = async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;

        if (qname === 'multi-ttl.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              ...makeARecords(qname, ['198.51.100.1'], 300),
              ...makeARecords(qname, ['198.51.100.2'], 95),
            ]),
          );
        }
        if (qname === 'huge-ttl.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.3'], 172800)),
          );
        }
        if (qname === 'zero-ttl.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.4'], 0)),
          );
        }
        if (qname === 'neg-soa.example') {
          const soa = makeSoaRecord('example', 300);
          soa.rdata.Soa.minimum = 140;
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3, authority: [soa] }));
        }
        if (qname === 'neg-nosoa.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
        }
        if (qname === 'geoip-cf-v6.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(qname, ['2606:4700::1'], 300)),
          );
        }
        return new MfResponse('down', { status: 503 });
      };

      const fetchCc = async (qname, qtype = 'A', country = 'US') => {
        const res = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.query(qname, qtype, { id: 0x9100, edns: true }),
          cf: { country },
        });
        assert.equal(res.status, 200);
        return res.headers.get('Cache-Control');
      };

      assert.equal(await fetchCc('multi-ttl.example'), 'private, max-age=95');
      assert.equal(await fetchCc('huge-ttl.example'), 'private, max-age=86400');
      assert.equal(await fetchCc('zero-ttl.example'), 'private, no-store');
      assert.equal(await fetchCc('neg-soa.example'), 'private, max-age=140');
      assert.equal(await fetchCc('neg-nosoa.example'), 'private, no-store');
      assert.equal(await fetchCc('servfail-cc.example'), 'private, no-store');
      // blockIpv6 synthetic NODATA (Pre-Stage-1 and Stage-2) -> private, max-age=60
      assert.equal(await fetchCc('x.com', 'AAAA', 'CN'), 'private, max-age=60');
      assert.equal(await fetchCc('geoip-cf-v6.example', 'AAAA', 'CN'), 'private, max-age=60');
    });

    it('supports CORS OPTIONS preflight (204), HTTP HEAD with matching Content-Length and empty body, and /health HEAD/405', async () => {
      defaultOutbound = async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'], 240)),
        );
      };

      // CORS preflight OPTIONS
      const optPreflight = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'OPTIONS',
      });
      assert.equal(optPreflight.status, 204);
      assert.equal((await optPreflight.arrayBuffer()).byteLength, 0);
      assert.equal(optPreflight.headers.get('Allow'), 'GET, HEAD, POST, OPTIONS');
      assert.equal(optPreflight.headers.get('Access-Control-Allow-Origin'), '*');
      assert.equal(optPreflight.headers.get('Access-Control-Allow-Methods'), 'GET, HEAD, POST, OPTIONS');
      assert.equal(optPreflight.headers.get('Access-Control-Allow-Headers'), 'Content-Type, Accept');
      assert.equal(optPreflight.headers.get('Access-Control-Expose-Headers'), 'Content-Length, Cache-Control');
      assert.equal(optPreflight.headers.get('Access-Control-Max-Age'), '86400');

      // HEAD ?dns= matches GET ?dns= Content-Length with empty body
      const qWire = dns.query('head-wire.example', 'A', { id: 0x9201, edns: true });
      const b64 = doh.encodeDnsBase64Url(qWire);
      const getWire = await mfDefault.dispatchFetch(`https://superdoh.test/dns-query?dns=${b64}`);
      const getWireBytes = new Uint8Array(await getWire.arrayBuffer());
      const headWire = await mfDefault.dispatchFetch(`https://superdoh.test/dns-query?dns=${b64}`, {
        method: 'HEAD',
      });
      assert.equal(headWire.status, 200);
      assert.equal(headWire.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
      assert.equal(headWire.headers.get('Content-Length'), String(getWireBytes.byteLength));
      assert.equal(headWire.headers.get('Cache-Control'), 'private, max-age=240');
      assert.equal((await headWire.arrayBuffer()).byteLength, 0);

      // HEAD DNS-JSON (with fixed ID via ?dns= + Accept: application/dns-json) matches exact Content-Length
      const getJson = await mfDefault.dispatchFetch(`https://superdoh.test/dns-query?dns=${b64}`, {
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      });
      const getJsonBytes = new Uint8Array(await getJson.arrayBuffer());
      const headJson = await mfDefault.dispatchFetch(`https://superdoh.test/dns-query?dns=${b64}`, {
        method: 'HEAD',
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      });
      assert.equal(headJson.status, 200);
      assert.equal(headJson.headers.get('Content-Length'), String(getJsonBytes.byteLength));
      assert.equal((await headJson.arrayBuffer()).byteLength, 0);

      // /health HEAD & 405 on POST
      const healthGet = await mfDefault.dispatchFetch('https://superdoh.test/health');
      const healthGetBytes = new Uint8Array(await healthGet.arrayBuffer());
      const healthHead = await mfDefault.dispatchFetch('https://superdoh.test/health', {
        method: 'HEAD',
      });
      assert.equal(healthHead.status, 200);
      assert.equal(healthHead.headers.get('Content-Length'), String(healthGetBytes.byteLength));
      assert.equal((await healthHead.arrayBuffer()).byteLength, 0);

      const healthPost = await mfDefault.dispatchFetch('https://superdoh.test/health', {
        method: 'POST',
      });
      assert.equal(healthPost.status, 405);
      assert.equal(healthPost.headers.get('Allow'), 'GET, HEAD');
    });

    it('returns HTTP 200 DNS BADVERS (16) on EDNS v1, NOTIMP (4) on OPCODE=1, and REFUSED (5) on QCLASS=3 with 0 upstream calls', async () => {
      let outboundCount = 0;
      defaultOutbound = async () => {
        outboundCount++;
        return new MfResponse('unexpected', { status: 500 });
      };

      // 1. EDNS version = 1 -> BADVERS = 16
      const badVersMsg = dns.rr.createMessage({
        id: 0x9301,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'badvers.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(badVersMsg, { udpPayloadSize: 1232, version: 1 });
      const badVersWire = dns.encode(badVersMsg);

      const bvRes = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: badVersWire,
      });
      assert.equal(bvRes.status, 200);
      assert.equal(bvRes.headers.get('Cache-Control'), 'private, no-store');
      const bvRespWire = new Uint8Array(await bvRes.arrayBuffer());
      assert.equal(bvRespWire.byteLength % 468, 0);
      assert.equal(dns.inspect(bvRespWire).rcode, 16);
      assert.equal(dns.edns.get(dns.parse(bvRespWire)).version, 0);

      const bvJsonRes = await mfDefault.dispatchFetch(
        `https://superdoh.test/dns-query?dns=${doh.encodeDnsBase64Url(badVersWire)}`,
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      assert.equal(bvJsonRes.status, 200);
      assert.equal((await bvJsonRes.json()).Status, 16);

      // 2. OPCODE = 1 (IQUERY) via both POST and GET ?dns= -> NOTIMP = 4
      const opcode1Wire = dns.query('opcode1.example', 'A', {
        id: 0x9302,
        flags: (1 << 11) | dns.FLAGS.RD,
      });
      for (const reqInit of [
        ['https://superdoh.test/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: opcode1Wire }],
        [`https://superdoh.test/dns-query?dns=${doh.encodeDnsBase64Url(opcode1Wire)}`, { method: 'GET' }],
      ]) {
        const opRes = await mfDefault.dispatchFetch(reqInit[0], reqInit[1]);
        assert.equal(opRes.status, 200);
        assert.equal(opRes.headers.get('Cache-Control'), 'private, no-store');
        const opParsed = dns.parse(new Uint8Array(await opRes.arrayBuffer()));
        assert.equal(opParsed.rcode, 4);
        assert.equal(opParsed.opcode, 1);
      }

      // 3. QCLASS = 3 (CH) via GET ?dns= -> REFUSED = 5
      const qclass3Wire = dns.query('version.bind', 'TXT', { id: 0x9303, class: 3 });
      const qcRes = await mfDefault.dispatchFetch(
        `https://superdoh.test/dns-query?dns=${doh.encodeDnsBase64Url(qclass3Wire)}`,
      );
      assert.equal(qcRes.status, 200);
      assert.equal(qcRes.headers.get('Cache-Control'), 'private, no-store');
      const qcParsed = dns.parse(new Uint8Array(await qcRes.arrayBuffer()));
      assert.equal(qcParsed.rcode, 5);
      assert.equal(qcParsed.questions[0].class, 3);

      assert.equal(outboundCount, 0);
    });

    it('supports full dns-json query params (cd, do, TYPE65, ct, random_padding) and enforces edns_client_subnet=0.0.0.0/0 privacy across Stage 1 and Stage 2', async () => {
      const seenEcsByQname = new Map();
      let lastUpstreamFlags = 0;

      testCfgOutbound = async (req) => {
        const qWire = new Uint8Array(await req.arrayBuffer());
        const qMsg = dns.parse(qWire);
        const q = qMsg.questions[0];
        lastUpstreamFlags = qMsg.flags;
        seenEcsByQname.set(q.name, dns.edns.ecs.get(qMsg));

        if (q.name === 'dnssec-json.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              ...makeARecords(q.name, ['93.184.216.34'], 300),
              {
                name: q.name,
                rtype: dns.TYPES.RRSIG,
                class: 1,
                ttl: 300,
                rdata: makeRrsigRdata(dns.TYPES.A, 'example'),
              },
            ]),
          );
        }
        if (q.name === 'type65-json.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: q.name,
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 300,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.ALPN, ['h2']);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }
        if (q.name === 'optout-cft.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['13.32.1.1'], 60)));
        }
        if (q.name === 'worker.cloudfront.182682.xyz') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['13.32.20.20'], 60)));
        }
        return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'], 120)));
      };

      // 1. do=0 (default) strips unsolicited RRSIG; do=1 & cd=1 preserves RRSIG and sets CD=1
      const do0Res = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=dnssec-json.example&type=A&do=0&random_padding=ZZZZ',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      const do0Json = await do0Res.json();
      assert.equal(do0Json.Answer.some((r) => r.type === dns.TYPES.RRSIG), false);

      const do1Res = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=dnssec-json.example&type=A&do=1&cd=1&random_padding=YYYY',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      const do1Json = await do1Res.json();
      assert.notEqual(lastUpstreamFlags & dns.FLAGS.CD, 0);
      assert.equal(do1Json.CD, true);
      assert.equal(do1Json.Answer.some((r) => r.type === dns.TYPES.RRSIG), true);

      // 2. type=TYPE65 & ct=application/dns-message
      const type65WireRes = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=type65-json.example&type=TYPE65&ct=application/dns-message',
      );
      assert.equal(type65WireRes.status, 200);
      assert.equal(type65WireRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
      const type65Parsed = dns.parse(new Uint8Array(await type65WireRes.arrayBuffer()));
      assert.equal(type65Parsed.questions[0].rtype, dns.TYPES.HTTPS);
      assert.equal(type65Parsed.answers[0].rtype, dns.TYPES.HTTPS);

      // 3. edns_client_subnet=0.0.0.0/0 must NOT leak CF-Connecting-IP in Stage 1 OR Stage 2 (preferred)
      const optOutRes = await mfTestCfg.dispatchFetch(
        'https://superdoh.test/dns-query?name=optout-cft.example&type=A&edns_client_subnet=0.0.0.0/0&ct=application/dns-message',
        {
          headers: { 'CF-Connecting-IP': '203.0.114.88' },
          cf: { country: 'CN' },
        },
      );
      assert.equal(optOutRes.status, 200);
      const optOutParsed = dns.parse(new Uint8Array(await optOutRes.arrayBuffer()));
      assert.deepEqual(optOutParsed.answers.map((a) => a.rdata.A.addr), ['13.32.20.20']);
      assert.deepEqual(seenEcsByQname.get('optout-cft.example'), {
        address: '0.0.0.0',
        sourcePrefix: 0,
        scopePrefix: 0,
      });
      assert.deepEqual(seenEcsByQname.get('worker.cloudfront.182682.xyz'), {
        address: '0.0.0.0',
        sourcePrefix: 0,
        scopePrefix: 0,
      });
      assert.deepEqual(dns.edns.ecs.get(optOutParsed), {
        address: '0.0.0.0',
        sourcePrefix: 0,
        scopePrefix: 0,
      });
    });

    it('sanitizes hop-by-hop COOKIE/PADDING/KEEPALIVE, strips server-injected ECS while preserving client-requested ECS, and strips DO=0 RRSIGs', async () => {
      let upstreamQueryMsg = null;

      defaultOutbound = async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        upstreamQueryMsg = qMsg;
        const upstreamEcs = dns.edns.ecs.get(qMsg);

        const respMsg = dns.rr.createMessage({
          id: qMsg.id,
          flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.RD,
          questions: qMsg.questions.map((q) => ({ ...q })),
          answers: [
            ...makeARecords(qMsg.questions[0].name, ['93.184.216.34'], 300),
            {
              name: qMsg.questions[0].name,
              rtype: dns.TYPES.RRSIG,
              class: 1,
              ttl: 300,
              rdata: makeRrsigRdata(dns.TYPES.A, 'example'),
            },
          ],
        });
        dns.edns.set(respMsg, { udpPayloadSize: 4096, dnssecOk: true });
        if (upstreamEcs) {
          dns.edns.ecs.set(respMsg, {
            address: upstreamEcs.address,
            sourcePrefix: upstreamEcs.sourcePrefix,
            scopePrefix: upstreamEcs.sourcePrefix,
          });
        }
        dns.edns.cookie.set(respMsg, {
          client: [1, 2, 3, 4, 5, 6, 7, 8],
          server: [9, 10, 11, 12, 13, 14, 15, 16],
        });
        return dnsWireResponse(dns.encode(respMsg));
      };

      // Case A: Client sends COOKIE + PADDING + KEEPALIVE, DO=0, NO ECS (Worker injects ECS from CF-Connecting-IP)
      const noEcsClientMsg = dns.rr.createMessage({
        id: 0x9401,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'privacy-sanitize.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(noEcsClientMsg, { udpPayloadSize: 4096, dnssecOk: false });
      dns.edns.cookie.set(noEcsClientMsg, { client: [1, 2, 3, 4, 5, 6, 7, 8] });
      dns.edns.keepalive.set(noEcsClientMsg, { timeout: 100 });
      dns.edns.padding.set(noEcsClientMsg, 32);

      const resA = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '203.0.114.55',
        },
        body: dns.encode(noEcsClientMsg),
      });
      assert.equal(resA.status, 200);
      // Upstream must NOT see client COOKIE, KEEPALIVE, or PADDING, and MUST see masked ECS + DO=1
      assert.equal(dns.edns.cookie.get(upstreamQueryMsg), null);
      assert.equal(dns.edns.keepalive.get(upstreamQueryMsg), null);
      assert.equal(dns.edns.padding.get(upstreamQueryMsg), null);
      assert.deepEqual(dns.edns.ecs.get(upstreamQueryMsg), {
        address: '203.0.114.0',
        sourcePrefix: 24,
        scopePrefix: 0,
      });

      const respWireA = new Uint8Array(await resA.arrayBuffer());
      assert.equal(respWireA.byteLength % 468, 0);
      const respMsgA = dns.parse(respWireA);
      // Client did NOT send ECS or DO=1 -> echoed ECS, upstream COOKIE, and unsolicited RRSIG all stripped!
      assert.equal(dns.edns.ecs.get(respMsgA), null);
      assert.equal(dns.edns.cookie.get(respMsgA), null);
      assert.equal(respMsgA.answers.some((r) => r.rtype === dns.TYPES.RRSIG), false);

      // Case B: Client sends wide ECS (198.51.100.77/32) -> clamped to /24 upstream and preserved in response
      const withEcsClientMsg = dns.rr.createMessage({
        id: 0x9402,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'client-ecs.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(withEcsClientMsg, { udpPayloadSize: 4096, dnssecOk: false });
      dns.edns.ecs.set(withEcsClientMsg, { address: '198.51.100.77', sourcePrefix: 32 });

      const resB = await mfDefault.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '203.0.114.55',
        },
        body: dns.encode(withEcsClientMsg),
      });
      assert.equal(resB.status, 200);
      assert.deepEqual(dns.edns.ecs.get(upstreamQueryMsg), {
        address: '198.51.100.0',
        sourcePrefix: 24,
        scopePrefix: 0,
      });
      const respMsgB = dns.parse(new Uint8Array(await resB.arrayBuffer()));
      assert.deepEqual(dns.edns.ecs.get(respMsgB), {
        address: '198.51.100.0',
        sourcePrefix: 24,
        scopePrefix: 24,
      });
    });

    it('filters expanded RFC 6890 bogon CIDRs, rejects TC=1 truncated upstream responses, and routes edge-chat.instagram.com & ech-public.atmeta.com to META_FB_IPS', async () => {
      let metaStage1Hits = 0;

      testCfgOutbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (
          q.name === 'edge-chat.instagram.com' ||
          q.name === 'edge-chat-latest.instagram.com' ||
          q.name === 'ech-public.atmeta.com' ||
          q.name === 'meta.ai'
        ) {
          metaStage1Hits++;
        }

        const bogonMap = {
          'rfc1918-10.example': ['A', '10.0.0.1'],
          'rfc1918-192.example': ['A', '192.168.1.1'],
          'benchmark-198.example': ['A', '198.18.0.1'],
          'v4mapped.example': ['AAAA', '::ffff:127.0.0.1'],
          'linklocal6.example': ['AAAA', 'fe80::1'],
        };
        if (bogonMap[q.name]) {
          const [kind, addr] = bogonMap[q.name];
          return dnsWireResponse(
            makeDnsAnswerWire(
              qMsg,
              kind === 'A' ? makeARecords(q.name, [addr]) : makeAaaaRecords(q.name, [addr]),
            ),
          );
        }

        if (q.name === 'tc-failover.example') {
          if (host === 'domestic.doh.test') {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['198.51.100.1']), {
                flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.TC,
              }),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['198.51.100.88'])));
        }

        if (q.name === 'tc-all.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['198.51.100.1']), {
              flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.TC,
            }),
          );
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      // 1. Expanded bogon CIDRs -> SERVFAIL + EDE 17 Filtered
      for (const [domain, qtype] of [
        ['rfc1918-10.example', 'A'],
        ['rfc1918-192.example', 'A'],
        ['benchmark-198.example', 'A'],
        ['v4mapped.example', 'AAAA'],
        ['linklocal6.example', 'AAAA'],
      ]) {
        const res = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.query(domain, qtype, { id: 0x9501, edns: true }),
        });
        const msg = dns.parse(new Uint8Array(await res.arrayBuffer()));
        assert.equal(msg.rcode, 2, `Expected SERVFAIL for bogon ${domain}`);
        assert.deepEqual(dns.edns.ede.get(msg), { code: 17, text: 'Filtered' });
      }

      // 2. TC=1 rejected: fails over to clean sibling, or returns SERVFAIL EDE 22 when all truncated
      const tcFailoverRes = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.query('tc-failover.example', 'A', { id: 0x9502, edns: true }),
      });
      const tcFailoverMsg = dns.parse(new Uint8Array(await tcFailoverRes.arrayBuffer()));
      assert.deepEqual(tcFailoverMsg.answers.map((a) => a.rdata.A.addr), ['198.51.100.88']);

      const tcAllRes = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.query('tc-all.example', 'A', { id: 0x9503, edns: true }),
      });
      const tcAllMsg = dns.parse(new Uint8Array(await tcAllRes.arrayBuffer()));
      assert.equal(tcAllMsg.rcode, 2);
      assert.deepEqual(dns.edns.ede.get(tcAllMsg), { code: 22, text: 'No reachable upstream' });

      // 3. Meta exact & wildcard overrides in CN -> META_FB_IPS with 0 Stage-1 queries
      const expectedMetaFbIps = ['163.70.151.35', '157.240.209.35', '157.240.241.35'];
      for (const metaHost of [
        'edge-chat.instagram.com',
        'edge-chat-latest.instagram.com',
        'ech-public.atmeta.com',
        'meta.ai',
      ]) {
        const res = await mfTestCfg.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.query(metaHost, 'A', { id: 0x9504 }),
          cf: { country: 'CN' },
        });
        const msg = dns.parse(new Uint8Array(await res.arrayBuffer()));
        assert.deepEqual(msg.answers.map((a) => a.rdata.A.addr), expectedMetaFbIps);
      }
      assert.equal(metaStage1Hits, 0);
    });
  });
});

function rewriteWireId(base64Wire, id) {
  const bytes = new Uint8Array(Buffer.from(base64Wire, 'base64'));
  new DataView(bytes.buffer, bytes.byteOffset, 2).setUint16(0, id);
  return bytes;
}

// ============================================================================
// Part 2: Core Engine Unit & Edge-Case Tests
// ============================================================================

describe('Part 2: Core Engine Unit & Edge-Case Tests', () => {
  it('src/upstream.ts: selectDualUpstreams and queryDualPath enforce max-2, immediate abort, ECS protect window, accept predicate, and timeout', async () => {
    const upstreams = [
      { name: 'dom1', url: 'https://dom1.test/dns-query', ecs: true, domestic: true },
      { name: 'ecs1', url: 'https://ecs1.test/dns-query', ecs: true, domestic: false },
      { name: 'ecs2', url: 'https://ecs2.test/dns-query', ecs: true, domestic: false },
      { name: 'noecs1', url: 'https://noecs1.test/dns-query', ecs: false, domestic: false },
      { name: 'noecs2', url: 'https://noecs2.test/dns-query', ecs: false, domestic: false },
    ];

    assert.deepEqual(
      nodeBundle.selectDualUpstreams(upstreams, false).map((u) => u.name),
      ['dom1', 'noecs1'],
    );
    assert.deepEqual(
      nodeBundle.selectDualUpstreams(upstreams, true).map((u) => u.name),
      ['ecs1', 'noecs1'],
    );
    assert.deepEqual(
      nodeBundle
        .selectDualUpstreams(
          [
            { name: 'a', url: 'https://a.test/dns-query', ecs: false },
            { name: 'b', url: 'https://b.test/dns-query', ecs: false },
            { name: 'c', url: 'https://c.test/dns-query', ecs: false },
          ],
          false,
        )
        .map((u) => u.name),
      ['a', 'b'],
    );

    const qWire = dns.query('unit-upstream.example', 'A', { id: 0x5555 });
    const qMsg = dns.parse(qWire);

    // Empty upstream list -> 0 fetch calls
    const emptyRes = await nodeBundle.queryDualPath(qWire, []);
    assert.deepEqual(emptyRes, { ok: false, time: 0, filtered: false });

    const origFetch = globalThis.fetch;
    try {
      // Case 1: max 2 concurrent fetch() even with 4 foreign upstreams + immediate abort on losing path
      const launched = [];
      let ecsAborted = false;
      globalThis.fetch = async (url, init) => {
        launched.push(String(url));
        const host = new URL(String(url)).hostname;
        if (host === 'ecs1.test') {
          init.signal.addEventListener('abort', () => {
            ecsAborted = true;
          });
          await sleep(200);
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['1.2.3.4'])));
        }
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['5.6.7.8'])));
      };

      const protectExpireRes = await nodeBundle.queryDualPath(qWire, upstreams, {
        foreignOnly: true,
        ecsProtectMs: 25,
        timeoutMs: 300,
      });
      assert.equal(launched.length, 2);
      assert.equal(protectExpireRes.ok, true);
      assert.deepEqual(Array.from(protectExpireRes.ips[0].bytes), [5, 6, 7, 8]);
      assert.equal(ecsAborted, true, 'Slow ECS controller must be aborted immediately when protect window expires with held positive');

      // Case 2: ecsProtectMs firing with NO held positive must NOT abort either path
      let abortedEarly = false;
      globalThis.fetch = async (url, init) => {
        const host = new URL(String(url)).hostname;
        init.signal.addEventListener('abort', () => {
          abortedEarly = true;
        });
        if (host === 'ecs1.test') {
          await sleep(60);
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['1.1.1.2'])));
        }
        await sleep(120);
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['9.9.9.9'])));
      };
      const noHoldRes = await nodeBundle.queryDualPath(qWire, upstreams, {
        foreignOnly: true,
        ecsProtectMs: 15,
        timeoutMs: 300,
      });
      assert.equal(noHoldRes.ok, true);
      assert.deepEqual(Array.from(noHoldRes.ips[0].bytes), [1, 1, 1, 2]);
      assert.equal(abortedEarly, true); // noecs1 aborted ONLY when ecs1 won at 60ms, not at 15ms!

      // Verify neither path aborted at 25ms when both take >= 60ms
      let abortedAt25Ms = false;
      globalThis.fetch = async (url, init) => {
        const host = new URL(String(url)).hostname;
        init.signal.addEventListener('abort', () => {
          abortedAt25Ms = true;
        });
        await sleep(host === 'ecs1.test' ? 60 : 120);
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['1.1.1.3'])));
      };
      const pNoAbort = nodeBundle.queryDualPath(qWire, upstreams, {
        foreignOnly: true,
        ecsProtectMs: 10,
        timeoutMs: 300,
      });
      await sleep(30);
      assert.equal(abortedAt25Ms, false, 'Must not abort pending paths when ecsProtectMs fires without heldPositive');
      await pNoAbort;

      // Case 3: accept predicate rejecting fast bad positive does NOT abort sibling
      let badSiblingAborted = false;
      globalThis.fetch = async (url, init) => {
        const host = new URL(String(url)).hostname;
        if (host === 'ecs1.test') {
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['198.51.100.1'])));
        }
        init.signal.addEventListener('abort', () => {
          badSiblingAborted = true;
        });
        await sleep(25);
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['104.16.1.1'])));
      };
      const acceptRes = await nodeBundle.queryDualPath(qWire, upstreams, {
        foreignOnly: true,
        ecsProtectMs: 20,
        timeoutMs: 300,
        accept: (evalRes) =>
          evalRes.ips.some((ip) => Array.from(ip.bytes).join('.') === '104.16.1.1'),
      });
      assert.equal(acceptRes.ok, true);
      assert.deepEqual(Array.from(acceptRes.ips[0].bytes), [104, 16, 1, 1]);
      assert.equal(badSiblingAborted, false);

      // Case 4: accept rejecting all positives returns ok: false, filtered: true
      globalThis.fetch = async () =>
        nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('unit-upstream.example', ['198.51.100.1'])));
      const rejectedAll = await nodeBundle.queryDualPath(qWire, upstreams, {
        foreignOnly: true,
        accept: () => false,
      });
      assert.equal(rejectedAll.ok, false);
      assert.equal(rejectedAll.filtered, true);

      // Case 5: hard timeout cancels all pending controllers
      let timeoutAborts = 0;
      globalThis.fetch = async (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener('abort', () => {
            timeoutAborts++;
            reject(new Error('aborted'));
          });
        });
      const timedOut = await nodeBundle.queryDualPath(qWire, upstreams, {
        foreignOnly: true,
        timeoutMs: 25,
      });
      assert.equal(timedOut.ok, false);
      assert.equal(timeoutAborts, 2);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('src/profile.ts: covers static replace/merge-cidr/prepend, preferred fallback, and HTTPS(65) domain/hint/probe precedence', async () => {
    nodeBundle.__resetEchCachesForTests();
    nodeBundle.__resetProbeCacheForTests();

    const makeReqObj = (domain, qtypeCode, withOpt = true) => {
      const msg = dns.rr.createMessage({
        id: 0x7777,
        flags: dns.FLAGS.RD,
        questions: [{ name: domain, rtype: qtypeCode, class: 1 }],
      });
      if (withOpt) dns.edns.set(msg, { udpPayloadSize: 1232 });
      const wire = dns.encode(msg);
      return {
        wire,
        query: dns.parse(wire),
        format: 'wire',
        qname: nodeBundle.normalizeDomain(domain),
        qtype: qtypeCode,
        qclass: 1,
        opcode: 0,
        ednsVersion: withOpt ? 0 : null,
        hasClientEcs: false,
        clientEcsOptOut: false,
        isHead: false,
        clientHadOpt: withOpt,
      };
    };

    const customCidrs = nodeBundle.compileCidrs(['104.16.0.0/16']);
    const testConfig = {
      upstreams: [{ name: 'ecs', url: 'https://ecs.unit.test/dns-query', ecs: true }],
      ecsPrefix4: 24,
      ecsPrefix6: 56,
      ecsProtectMs: 10,
      hardTimeoutMs: 300,
      preferredTimeoutMs: 200,
      blockedCidrs: nodeBundle.BLOCKED_CIDRS,
      profiles: [
        {
          id: 'static-replace',
          regions: ['*'],
          match: { domains: ['replace.test'] },
          address: {
            kind: 'static',
            mode: 'replace',
            rules: [{ domains: ['replace.test'], ips: ['192.0.2.10', '192.0.2.10'] }],
            ttl: 180,
          },
        },
        {
          id: 'static-merge-empty',
          regions: ['CN'],
          match: { domains: ['empty-merge.test'] },
          address: {
            kind: 'static',
            mode: 'merge-cidr',
            rules: [],
            allowedCidrs: customCidrs,
            maxIps: 4,
          },
        },
        {
          id: 'ech-domain',
          regions: ['CN'],
          match: { domains: ['dom-ech.test'] },
          ech: { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: false },
        },
        {
          id: 'ech-cidr',
          regions: ['CN'],
          match: { cidrs: customCidrs },
          ech: { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: false },
        },
      ],
    };

    const origFetch = globalThis.fetch;
    try {
      assert.equal(nodeBundle.matchesDomainPattern('sub.any.example', '*'), true);
      assert.equal(nodeBundle.matchesDomainPattern('', '*'), false);

      // 1. static replace (region '*', Pre-Stage-1 0 upstream calls!) + static merge-cidr empty (SERVFAIL EDE 22)
      let stage1ReplaceCalls = 0;
      globalThis.fetch = async (_url, init) => {
        const qMsg = dns.parse(new Uint8Array(init.body));
        const q = qMsg.questions[0];
        if (q.name === 'sub.replace.test' || q.name === 'replace.test') {
          stage1ReplaceCalls++;
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'])));
        }
        if (q.name === 'empty-merge.test') {
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'])));
        }
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, []));
      };

      const replaceRes = await nodeBundle.resolveWithProfiles(
        makeReqObj('sub.replace.test', dns.TYPES.A),
        '203.0.114.5',
        'US',
        testConfig,
      );
      assert.equal(stage1ReplaceCalls, 0);
      const replaceMsg = dns.parse(replaceRes.wire);
      assert.deepEqual(replaceMsg.answers.map((a) => a.rdata.A.addr), ['192.0.2.10']);
      assert.equal(replaceMsg.answers[0].ttl, 180);

      // Concurrent preferredInFlight single-flight deduplication across same ECS /24 subnet
      let prefCalls = 0;
      const prefConfig = {
        ...testConfig,
        upstreams: [{ name: 'ecs', url: 'https://pref-dedup.unit.test/dns-query', ecs: true }],
        profiles: [
          {
            id: 'pref-dedup',
            regions: ['CN'],
            match: { domains: ['a.dedup.test', 'b.dedup.test'] },
            address: {
              kind: 'preferred',
              domain: 'vip.dedup.test',
              verifyCidrs: customCidrs,
              ttl: 60,
            },
          },
        ],
      };
      globalThis.fetch = async (_url, init) => {
        const qMsg = dns.parse(new Uint8Array(init.body));
        const q = qMsg.questions[0];
        if (q.name === 'vip.dedup.test') {
          prefCalls++;
          await sleep(20);
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.9.9'])));
        }
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['198.51.100.1'])));
      };

      const [dedupA, dedupB, dedupOtherSubnet] = await Promise.all([
        nodeBundle.resolveWithProfiles(makeReqObj('a.dedup.test', dns.TYPES.A), '203.0.114.10', 'CN', prefConfig),
        nodeBundle.resolveWithProfiles(makeReqObj('b.dedup.test', dns.TYPES.A), '203.0.114.200', 'CN', prefConfig),
        nodeBundle.resolveWithProfiles(makeReqObj('a.dedup.test', dns.TYPES.A), '203.0.115.10', 'CN', prefConfig),
      ]);
      assert.equal(prefCalls, 2, 'Same /24 subnet must coalesce into 1 in-flight preferred query');
      assert.deepEqual(dns.parse(dedupA.wire).answers.map((a) => a.rdata.A.addr), ['104.16.9.9']);
      assert.equal(dns.parse(dedupB.wire).questions[0].name, 'b.dedup.test');
      assert.deepEqual(dns.parse(dedupB.wire).answers.map((a) => a.rdata.A.addr), ['104.16.9.9']);
      assert.deepEqual(dns.parse(dedupOtherSubnet.wire).answers.map((a) => a.rdata.A.addr), ['104.16.9.9']);

      // Re-attach empty-merge mock for emptyMergeRes
      globalThis.fetch = async (_url, init) => {
        const qMsg = dns.parse(new Uint8Array(init.body));
        const q = qMsg.questions[0];
        if (q.name === 'empty-merge.test') {
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'])));
        }
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, []));
      };

      const emptyMergeRes = await nodeBundle.resolveWithProfiles(
        makeReqObj('empty-merge.test', dns.TYPES.A, true),
        null,
        'CN',
        testConfig,
      );
      const emptyMergeMsg = dns.parse(emptyMergeRes.wire);
      assert.equal(emptyMergeMsg.rcode, 2);
      assert.deepEqual(dns.edns.ede.get(emptyMergeMsg), { code: 22, text: 'No reachable IP' });

      // 2. applyHttpsEchPolicy precedence:
      //    (a) domain match first -> 0 probeDomainIps
      //    (b) ipv6hint matching customCidrs (after adding v6 CIDR) -> 0 probeDomainIps
      //    (c) ipv4hint NOT matching -> 0 probeDomainIps
      //    (d) no hints -> probeDomainIps once, cached on 2nd call
      const v6AndV4Cidrs = nodeBundle.compileCidrs(['104.16.0.0/16', '2606:4700::/32']);
      const echTestConfig = {
        ...testConfig,
        profiles: [
          {
            id: 'ech-domain',
            regions: ['CN'],
            match: { domains: ['dom-ech.test'] },
            ech: { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: false },
          },
          {
            id: 'ech-cidr',
            regions: ['CN'],
            match: { cidrs: v6AndV4Cidrs },
            ech: { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: false },
          },
        ],
      };

      let aProbeCalls = 0;
      globalThis.fetch = async (_url, init) => {
        const qMsg = dns.parse(new Uint8Array(init.body));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return nodeDnsWireResponse(rewriteWireId(realCaptures['cloudflare-ech.com:65'], qMsg.id));
        }
        if (q.rtype === dns.TYPES.A) {
          aProbeCalls++;
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.0.9'])));
        }
        if (q.name === 'dom-ech.test' && q.rtype === dns.TYPES.HTTPS) {
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }
        if (q.name === 'v6hint.test' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: q.name,
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 60,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.IPV6HINT, ['2606:4700::1']);
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }
        if (q.name === 'otherhint.test' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: q.name,
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 60,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.IPV4HINT, ['93.184.216.34']);
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }
        if (q.name === 'nohint.test' && q.rtype === dns.TYPES.HTTPS) {
          const rec = {
            name: q.name,
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 60,
            rdata: { Https: { priority: 1, target: '.', params: [] } },
          };
          dns.svcb.setParam(rec, dns.SVC_PARAMS.ALPN, ['h2']);
          return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }
        return nodeDnsWireResponse(makeDnsAnswerWire(qMsg, []));
      };

      const domHttps = await nodeBundle.resolveWithProfiles(
        makeReqObj('dom-ech.test', dns.TYPES.HTTPS),
        null,
        'CN',
        echTestConfig,
      );
      assert.deepEqual(ech.extractHttpsEch(domHttps.wire), [CF_ECH_BASE64]);
      assert.equal(aProbeCalls, 0);

      const v6HintHttps = await nodeBundle.resolveWithProfiles(
        makeReqObj('v6hint.test', dns.TYPES.HTTPS),
        null,
        'CN',
        echTestConfig,
      );
      assert.deepEqual(ech.extractHttpsEch(v6HintHttps.wire), [CF_ECH_BASE64]);
      assert.equal(aProbeCalls, 0);

      const otherHintHttps = await nodeBundle.resolveWithProfiles(
        makeReqObj('otherhint.test', dns.TYPES.HTTPS),
        null,
        'CN',
        echTestConfig,
      );
      assert.deepEqual(ech.extractHttpsEch(otherHintHttps.wire), []);
      assert.equal(aProbeCalls, 0);

      const noHint1 = await nodeBundle.resolveWithProfiles(
        makeReqObj('nohint.test', dns.TYPES.HTTPS),
        null,
        'CN',
        echTestConfig,
      );
      assert.deepEqual(ech.extractHttpsEch(noHint1.wire), [CF_ECH_BASE64]);
      assert.equal(aProbeCalls, 1);

      const noHint2 = await nodeBundle.resolveWithProfiles(
        makeReqObj('nohint.test', dns.TYPES.HTTPS),
        null,
        'CN',
        echTestConfig,
      );
      assert.deepEqual(ech.extractHttpsEch(noHint2.wire), [CF_ECH_BASE64]);
      assert.equal(aProbeCalls, 1);
    } finally {
      globalThis.fetch = origFetch;
      nodeBundle.__resetEchCachesForTests();
      nodeBundle.__resetProbeCacheForTests();
    }
  });

  it('src/ech.ts: covers single-flight dedup, target failover, 10m fresh / 1h stale fallback, filterEchConfigListBase64, and injectHttpsEch edge cases', async () => {
    nodeBundle.__resetEchCachesForTests();

    // filterEchConfigListBase64 priority ordering, case-insensitivity, and fallback on 0 matches
    const reorderedMeta = ech.parseEchConfigList(
      nodeBundle.filterEchConfigListBase64(metaFixture.base64, [
        'FACEBOOK.COM',
        'ECH-PUBLIC.ATMETA.COM',
      ]),
    );
    assert.deepEqual(
      reorderedMeta.configs.map((c) => c.publicName),
      ['facebook.com', 'ech-public.atmeta.com'],
    );
    assert.equal(
      nodeBundle.filterEchConfigListBase64(metaFixture.base64, ['nonexistent.public.example']),
      ech.parseEchConfigList(metaFixture.base64).base64,
    );
    assert.equal(
      nodeBundle.filterEchConfigListBase64(metaFixture.base64, []),
      ech.parseEchConfigList(metaFixture.base64).base64,
    );

    const echConfigObj = {
      upstreams: [{ name: 'ecs', url: 'https://ecs.ech.test/dns-query', ecs: true }],
      ecsPrefix4: 24,
      ecsPrefix6: 56,
      ecsProtectMs: 10,
      hardTimeoutMs: 300,
      preferredTimeoutMs: 200,
      blockedCidrs: nodeBundle.BLOCKED_CIDRS,
      profiles: [],
    };

    const tlsPolicy = {
      kind: 'tls-probe',
      targets: [
        { hostname: 'bad-target.test', serverName: 'scontent.xx.fbcdn.net' },
        { hostname: 'good-target.test', serverName: 'scontent.xx.fbcdn.net' },
      ],
      stripCname: true,
    };

    let probeAttempts = 0;
    let shouldFail = false;
    const connectFn = (opts) => {
      probeAttempts++;
      if (shouldFail || opts.hostname === 'bad-target.test') {
        return makeMockProbeSocket({ failOpen: true }).socket;
      }
      return makeMockProbeSocket({ delayMs: 20 }).socket;
    };

    // Concurrent single-flight dedup + target failover: 3 callers -> 1 bad attempt + 1 good attempt
    const [r1, r2, r3] = await Promise.all([
      nodeBundle.getEchConfig(tlsPolicy, echConfigObj, { __ECH_CONNECT__: connectFn }),
      nodeBundle.getEchConfig(tlsPolicy, echConfigObj, { __ECH_CONNECT__: connectFn }),
      nodeBundle.getEchConfig(tlsPolicy, echConfigObj, { __ECH_CONNECT__: connectFn }),
    ]);
    assert.equal(probeAttempts, 2);
    assert.equal(r1.base64, metaFixture.base64);
    assert.equal(r2.base64, metaFixture.base64);
    assert.equal(r3.base64, metaFixture.base64);
    assert.equal(r1.stale, undefined);

    // Fresh cache hit -> 0 new probes
    const freshHit = await nodeBundle.getEchConfig(tlsPolicy, echConfigObj, { __ECH_CONNECT__: connectFn });
    assert.equal(probeAttempts, 2);
    assert.equal(freshHit.base64, metaFixture.base64);

    // Advance clock past 10m FRESH_TTL_MS (< 1h STALE_TTL_MS) and fail live probes -> stale fallback
    const origNow = Date.now;
    const baseNow = origNow();
    try {
      shouldFail = true;
      Date.now = () => baseNow + 700_000;
      const staleRes = await nodeBundle.getEchConfig(tlsPolicy, echConfigObj, {
        __ECH_CONNECT__: connectFn,
      });
      assert.equal(staleRes.base64, metaFixture.base64);
      assert.equal(staleRes.stale, true);

      // Advance past 1h STALE_TTL_MS -> returns null
      Date.now = () => baseNow + 4_000_000;
      const expiredRes = await nodeBundle.getEchConfig(tlsPolicy, echConfigObj, {
        __ECH_CONNECT__: connectFn,
      });
      assert.equal(expiredRes, null);
    } finally {
      Date.now = origNow;
      nodeBundle.__resetEchCachesForTests();
    }

    // injectHttpsEch: rcode != 0 unchanged, stripCname false vs true
    const qWire = dns.query('edge.example', 'HTTPS', { id: 0x8888 });
    const qMsg = dns.parse(qWire);
    const nxWire = makeDnsAnswerWire(qMsg, [], { rcode: 3 });
    const nxRes = nodeBundle.injectHttpsEch(
      nxWire,
      qMsg,
      qWire,
      { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: false },
      { base64: CF_ECH_BASE64, alpn: ['h2', 'h3'] },
    );
    assert.equal(nxRes.changed, false);
    assert.equal(nxRes.status, 'rcode_not_noerror');

    const withCnameWire = makeDnsAnswerWire(
      qMsg,
      [
        {
          name: 'edge.example',
          rtype: dns.TYPES.CNAME,
          class: 1,
          ttl: 60,
          rdata: { Cname: { cname: 'target.example' } },
        },
        {
          name: 'edge.example',
          rtype: dns.TYPES.RRSIG,
          class: 1,
          ttl: 60,
          rdata: makeRrsigRdata(dns.TYPES.CNAME, 'example'),
        },
        {
          name: 'target.example',
          rtype: dns.TYPES.HTTPS,
          class: 1,
          ttl: 60,
          rdata: { Https: { priority: 1, target: '.', params: [] } },
        },
        {
          name: 'target.example',
          rtype: dns.TYPES.RRSIG,
          class: 1,
          ttl: 60,
          rdata: makeRrsigRdata(dns.TYPES.HTTPS, 'example'),
        },
      ],
      { flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.AD | dns.FLAGS.TC },
    );

    const keepCnameRes = nodeBundle.injectHttpsEch(
      withCnameWire,
      qMsg,
      qWire,
      { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: false },
      { base64: CF_ECH_BASE64, alpn: ['h2', 'h3'] },
    );
    assert.equal(keepCnameRes.changed, true);
    assert.equal(keepCnameRes.status, 'injected');
    const keepCnameMsg = dns.parse(keepCnameRes.wire);
    assert.equal(keepCnameMsg.flags & dns.FLAGS.AD, 0);
    assert.equal(keepCnameMsg.flags & dns.FLAGS.TC, 0);
    assert.ok(keepCnameMsg.answers.some((r) => r.rtype === dns.TYPES.CNAME));
    assert.ok(
      keepCnameMsg.answers.some(
        (r) => r.rtype === dns.TYPES.RRSIG && r.rdata.Rrsig.type_covered === 'CNAME',
      ),
    );
    assert.equal(
      keepCnameMsg.answers.some(
        (r) => r.rtype === dns.TYPES.RRSIG && r.rdata.Rrsig.type_covered === 'HTTPS',
      ),
      false,
    );

    const stripCnameRes = nodeBundle.injectHttpsEch(
      withCnameWire,
      qMsg,
      qWire,
      { kind: 'dns', domain: 'cloudflare-ech.com', stripCname: true },
      { base64: CF_ECH_BASE64, alpn: ['h2', 'h3'] },
    );
    assert.equal(stripCnameRes.changed, true);
    assert.equal(stripCnameRes.status, 'built');
    const strippedMsg = dns.parse(stripCnameRes.wire);
    assert.equal(strippedMsg.answers.length, 1);
    assert.equal(strippedMsg.answers[0].rtype, dns.TYPES.HTTPS);
    assert.equal(strippedMsg.answers[0].name, 'edge.example');

    // Also verify forceStripCname strips CNAME when policy.stripCname is undefined
    const forcedStripRes = nodeBundle.injectHttpsEch(
      withCnameWire,
      qMsg,
      qWire,
      { kind: 'dns', domain: 'cloudflare-ech.com' },
      { base64: CF_ECH_BASE64, alpn: ['h2'] },
      false,
      true,
    );
    assert.equal(forcedStripRes.changed, true);
    assert.equal(forcedStripRes.status, 'built');
    assert.equal(dns.parse(forcedStripRes.wire).answers.length, 1);

    // Verify Stale-While-Revalidate (SWR) with ExecutionContext.waitUntil & edns: true on DNS ECH refresh
    nodeBundle.__resetEchCachesForTests();
    const origFetch = globalThis.fetch;
    const origDateNow = Date.now;
    const t0 = origDateNow();
    try {
      let currentEchBase64 = CF_ECH_BASE64;
      let dnsEchRefreshHits = 0;
      let refreshDelayMs = 0;
      let sawEdnsOnRefresh = false;

      globalThis.fetch = async (_url, init) => {
        dnsEchRefreshHits++;
        const rq = dns.parse(new Uint8Array(init.body));
        sawEdnsOnRefresh = dns.edns.get(rq)?.udpPayloadSize === 4096;
        if (refreshDelayMs > 0) await sleep(refreshDelayMs);
        const httpsRec = {
          name: 'cloudflare-ech.com',
          rtype: dns.TYPES.HTTPS,
          class: 1,
          ttl: 300,
          rdata: { Https: { priority: 1, target: '.', params: [] } },
        };
        dns.svcb.setParam(httpsRec, dns.SVC_PARAMS.ALPN, ['h2']);
        ech.setHttpsEch(httpsRec, currentEchBase64);
        return nodeDnsWireResponse(makeDnsAnswerWire(rq, [httpsRec]));
      };

      const dnsEchPolicy = { kind: 'dns', domain: 'cloudflare-ech.com' };
      const initialCfg = await nodeBundle.getEchConfig(dnsEchPolicy, echConfigObj);
      assert.equal(initialCfg.base64, CF_ECH_BASE64);
      assert.equal(initialCfg.stale, undefined);
      assert.equal(sawEdnsOnRefresh, true);
      assert.equal(dnsEchRefreshHits, 1);

      // Advance clock into stale window (FRESH_TTL_MS < elapsed < STALE_TTL_MS)
      Date.now = () => t0 + 700_000;
      currentEchBase64 = metaFixture.base64;
      refreshDelayMs = 60;

      const waitUntilTasks = [];
      const mockExecCtx = {
        waitUntil(promise) {
          waitUntilTasks.push(promise);
        },
        passThroughOnException() {},
      };

      const swrStart = origDateNow();
      const swrRes = await nodeBundle.getEchConfig(
        dnsEchPolicy,
        echConfigObj,
        undefined,
        mockExecCtx,
      );
      const swrElapsed = origDateNow() - swrStart;
      // Must return cached stale config immediately without awaiting 60ms refresh
      assert.equal(swrRes.base64, CF_ECH_BASE64);
      assert.equal(swrRes.stale, true);
      assert.ok(swrElapsed < 45, `Expected immediate SWR return, took ${swrElapsed}ms`);
      assert.equal(waitUntilTasks.length, 1);

      // Wait for background refresh registered with waitUntil to finish
      await Promise.all(waitUntilTasks);
      assert.equal(dnsEchRefreshHits, 2);

      // Next call sees fresh updated ECH config with 0 extra network calls
      const refreshedCfg = await nodeBundle.getEchConfig(
        dnsEchPolicy,
        echConfigObj,
        undefined,
        mockExecCtx,
      );
      assert.equal(refreshedCfg.base64, metaFixture.base64);
      assert.equal(refreshedCfg.stale, undefined);
      assert.equal(dnsEchRefreshHits, 2);
    } finally {
      globalThis.fetch = origFetch;
      Date.now = origDateNow;
      nodeBundle.__resetEchCachesForTests();
    }

    // Direct unit check on evaluateUpstreamResponse rejecting TC=1 as 'truncated'
    const tcQuery = dns.query('tc-unit.test', 'A', { id: 0x4242 });
    const tcResp = makeDnsAnswerWire(
      dns.parse(tcQuery),
      makeARecords('tc-unit.test', ['93.184.216.34']),
      { flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.TC },
    );
    const tcEval = nodeBundle.evaluateUpstreamResponse(tcResp, tcQuery);
    assert.equal(tcEval.passed, false);
    assert.equal(tcEval.classification, 'invalid');
    assert.equal(tcEval.reason, 'truncated');
  });

  it('src/doh.ts: returns 408 on aborted request body and omits X-DoH-Request-ID on responses', async () => {
    const ac = new AbortController();
    const pendingBody = new ReadableStream({
      start() {},
    });
    const req = new Request('https://superdoh.test/dns-query', {
      method: 'POST',
      headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
      body: pendingBody,
      duplex: 'half',
      signal: ac.signal,
    });
    ac.abort();
    const parsed = await nodeBundle.parseClientDohRequest(req);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.response.status, 408);
    assert.equal((await parsed.response.json()).error, 'request_timeout');

    const unitQueryWire = dns.query('ok.test', 'A', { id: 1 });
    const unitRespWire = makeDnsAnswerWire(
      dns.parse(unitQueryWire),
      makeARecords('ok.test', ['93.184.216.34'], 120),
    );
    const finalRes = nodeBundle.createFinalDohResponse(
      { wire: unitRespWire, upstreamTime: 12, rcode: 0, answerCount: 1 },
      { wire: unitQueryWire, format: 'wire', clientHadOpt: false, isHead: false },
    );
    assert.equal(finalRes.status, 200);
    assert.equal(finalRes.headers.get('X-DoH-Request-ID'), null);
    assert.equal(finalRes.headers.get('X-Upstream-Time'), null);
    assert.equal(finalRes.headers.get('Cache-Control'), 'private, max-age=120');
    assert.equal(finalRes.headers.get('Vary'), 'Accept');
    assert.equal(finalRes.headers.get('Access-Control-Allow-Origin'), '*');
    const unitBody = new Uint8Array(await finalRes.arrayBuffer());
    const xPad = finalRes.headers.get('X-Padding');
    assert.ok(xPad !== null && xPad.length >= 1 && xPad.length <= 468);
    assert.equal((unitBody.byteLength + xPad.length) % 468, 0);
  });

  it('supports real cloudflare:sockets DNS-in-TCP (tcp://) inside no_nodejs_compat workerd and DoT (tls:// / dot://) framing + abort', async () => {
    // 1. Parse upstream URL schemes (`https://`, `tcp://`, `tls://`, `dot://`, IPv6 brackets, defaults)
    assert.deepEqual(nodeBundle.parseUpstreamUrl('https://dns.google/dns-query'), {
      kind: 'doh',
      url: 'https://dns.google/dns-query',
    });
    assert.deepEqual(nodeBundle.parseUpstreamUrl('tcp://8.8.8.8'), {
      kind: 'socket',
      hostname: '8.8.8.8',
      port: 53,
      secureTransport: 'off',
    });
    assert.deepEqual(nodeBundle.parseUpstreamUrl('tls://dns.google:853'), {
      kind: 'socket',
      hostname: 'dns.google',
      port: 853,
      secureTransport: 'on',
    });
    assert.deepEqual(nodeBundle.parseUpstreamUrl('dot://[2620:fe::11]'), {
      kind: 'socket',
      hostname: '2620:fe::11',
      port: 853,
      secureTransport: 'on',
    });
    for (const invalidUrl of [
      'http://insecure.example/dns-query',
      'tls://dns.google/extra-path',
      'tcp://8.8.8.8?foo=1',
      'tls://user:pass@dns.google:853',
      'tcp://8.8.8.8:70000',
    ]) {
      assert.throws(() => nodeBundle.parseUpstreamUrl(invalidUrl));
    }

    // 2. Real OS loopback TCP server (`127.0.0.1:0`) queried from inside `no_nodejs_compat` workerd
    //    via native `cloudflare:sockets` (`tcp://127.0.0.1:<port>`), testing fragmented TCP chunks
    //    and immediate losing-socket termination!
    let fastReceivedEcs = null;
    let slowSocketClosed = false;
    let resolveSlowClosed;
    const slowClosedPromise = new Promise((r) => {
      resolveSlowClosed = r;
    });

    const serverFast = net.createServer((sock) => {
      const framer = tcp.createTcpFramer();
      sock.on('data', (chunk) => {
        const frames = framer.push(new Uint8Array(chunk));
        for (const qWire of frames) {
          const qMsg = dns.parse(qWire);
          fastReceivedEcs = dns.edns.ecs.get(qMsg);
          const ansWire = makeDnsAnswerWire(
            qMsg,
            makeARecords(qMsg.questions[0].name, ['9.9.9.11']),
          );
          const framed = tcp.frameTcpMessage(ansWire);
          // Deliberately split 2-byte length header + DNS payload across 3 TCP writes
          sock.write(framed.subarray(0, 1));
          setTimeout(() => {
            sock.write(framed.subarray(1, 5));
            setTimeout(() => {
              sock.write(framed.subarray(5));
            }, 5);
          }, 5);
        }
      });
    });

    const serverSlow = net.createServer((sock) => {
      sock.resume();
      sock.on('close', () => {
        slowSocketClosed = true;
        resolveSlowClosed();
      });
      sock.on('error', () => {});
    });

    await Promise.all([
      new Promise((r) => serverFast.listen(0, '127.0.0.1', r)),
      new Promise((r) => serverSlow.listen(0, '127.0.0.1', r)),
    ]);

    try {
      const portA = serverFast.address().port;
      const portB = serverSlow.address().port;
      const harness = await mfTestCfg.getWorker('harness');
      const res = await harness.fetch('https://harness.test/test-workerd-real-tcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ portA, portB }),
      });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.Status, 0);
      assert.deepEqual(
        body.Answer.map((a) => a.data),
        ['9.9.9.11'],
      );
      assert.deepEqual(fastReceivedEcs, {
        address: '203.0.114.0',
        sourcePrefix: 24,
        scopePrefix: 0,
      });

      await Promise.race([slowClosedPromise, sleep(300)]);
      assert.equal(slowSocketClosed, true, 'losing TCP socket must be closed immediately on win');
    } finally {
      serverFast.close();
      serverSlow.close();
    }

    // 3. Unit check: DoT (`tls://`) dual-path `secureTransport: 'on'` + premature EOF failover to 2nd DoT upstream
    const connectCalls = [];
    let closedSecond = 0;
    const dotQuery = dns.query('dot-failover.test', 'A', { id: 0x7777 });
    const dotRes = await nodeBundle.queryDualPath(
      dotQuery,
      [
        { name: 'google-dot', url: 'tls://dns.google:853', ecs: true, domestic: false },
        { name: 'quad9-dot', url: 'tls://dns.quad9.net:853', ecs: false, domestic: false },
      ],
      {
        timeoutMs: 300,
        connectFn: (target, opts) => {
          connectCalls.push({ target, opts });
          if (target.hostname === 'dns.google') {
            // Simulate premature EOF
            return {
              opened: Promise.resolve(),
              closed: Promise.resolve(),
              readable: new ReadableStream({
                start(c) {
                  c.close();
                },
              }),
              writable: new WritableStream({ write() {} }),
              close: () => Promise.resolve(),
            };
          }
          let rCtrl;
          return {
            opened: Promise.resolve(),
            closed: Promise.resolve(),
            readable: new ReadableStream({
              start(c) {
                rCtrl = c;
              },
            }),
            writable: new WritableStream({
              write(chunk) {
                const [unframed] = tcp.createTcpFramer().push(chunk);
                const qMsg = dns.parse(unframed);
                const ans = makeDnsAnswerWire(qMsg, makeARecords('dot-failover.test', ['149.112.112.11']));
                rCtrl.enqueue(tcp.frameTcpMessage(ans));
              },
            }),
            close: () => {
              closedSecond++;
              return Promise.resolve();
            },
          };
        },
      },
    );
    assert.equal(dotRes.ok, true);
    assert.deepEqual(dotRes.ips.map((i) => i.address), ['149.112.112.11']);
    assert.equal(connectCalls.length, 2);
    assert.equal(connectCalls[0].opts.secureTransport, 'on');
    assert.equal(connectCalls[1].opts.secureTransport, 'on');
    assert.equal(closedSecond, 1);
  });

  it('synchronizes Pre-Stage-1 A with cold in-flight HTTPS(65) ECH synthesis (0 Stage-1 queries, inside Chromium 50ms window)', async () => {
    nodeBundle.__resetEchCachesForTests();
    nodeBundle.__resetProbeCacheForTests();

    const origFetch = globalThis.fetch;
    let stage1Hits = 0;
    let echDnsHits = 0;
    try {
      globalThis.fetch = async (reqOrUrl, init) => {
        const req = reqOrUrl instanceof Request ? reqOrUrl : new Request(reqOrUrl, init);
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;
        if (qname === 'cloudflare-ech.com') {
          echDnsHits++;
          await sleep(120);
          return nodeDnsWireResponse(rewriteWireId(realCaptures['cloudflare-ech.com:65'], qMsg.id));
        }
        stage1Hits++;
        return new Response('unexpected stage1', { status: 500 });
      };

      const cfg = {
        upstreams: [{ name: 'ecs', url: 'https://ecs.sync.test/dns-query', ecs: true }],
        ecsPrefix4: 24,
        ecsPrefix6: 56,
        ecsProtectMs: 10,
        hardTimeoutMs: 500,
        preferredTimeoutMs: 300,
        blockedCidrs: nodeBundle.BLOCKED_CIDRS,
        profiles: [
          {
            id: 'sync-test',
            regions: ['CN'],
            match: { domains: ['sync.example'] },
            blockIpv6: true,
            address: {
              kind: 'static',
              mode: 'replace',
              rules: [{ domains: ['*'], ips: ['104.18.33.47'] }],
              ttl: 300,
            },
            ech: {
              kind: 'dns',
              domain: 'cloudflare-ech.com',
              stripCname: true,
              defaultAlpn: ['h2'],
            },
          },
        ],
      };

      const buildClientReq = (rtype) => {
        const wire = dns.query('sync.example', rtype, { id: 0x3333, edns: true });
        return {
          wire,
          query: dns.parse(wire),
          format: 'wire',
          qname: 'sync.example',
          qtype: rtype,
          qclass: 1,
          opcode: 0,
          ednsVersion: 0,
          hasClientEcs: false,
          clientEcsOptOut: false,
          isHead: false,
          clientHadOpt: true,
        };
      };

      let httpsDoneAt = 0;
      let aDoneAt = 0;
      const [httpsRes, aRes] = await Promise.all([
        nodeBundle.resolveWithProfiles(buildClientReq(dns.TYPES.HTTPS), null, 'CN', cfg).then((r) => {
          httpsDoneAt = performance.now();
          return r;
        }),
        nodeBundle.resolveWithProfiles(buildClientReq(dns.TYPES.A), null, 'CN', cfg).then((r) => {
          aDoneAt = performance.now();
          return r;
        }),
      ]);

      assert.equal(stage1Hits, 0, 'Pre-Stage-1 HTTPS + A must perform 0 Stage-1 queries');
      assert.equal(echDnsHits, 1, 'Cold ECH refresh must run once');
      assert.equal(httpsRes.answerCount, 1);
      assert.equal(aRes.answerCount, 1);
      assert.ok(
        Math.abs(aDoneAt - httpsDoneAt) < 35,
        `Expected A and cold HTTPS to complete within 35ms (got delta=${Math.abs(aDoneAt - httpsDoneAt).toFixed(1)}ms)`,
      );
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
