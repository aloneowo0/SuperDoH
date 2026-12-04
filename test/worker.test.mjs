import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import esbuild from 'esbuild';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';

import { decode, makeFlight, readClientHello } from '../packages/ech-probe/test/support.mjs';
import { generateConfigTs, resolveAndValidateConfig } from '../scripts/build-config.mjs';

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
  const msg = dns.parseMessage(Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64'));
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

function rewriteWireId(base64Wire, id) {
  const bytes = new Uint8Array(Buffer.from(base64Wire, 'base64'));
  new DataView(bytes.buffer, bytes.byteOffset, 2).setUint16(0, id);
  return bytes;
}

function makeDnsAnswerWire(queryMsg, answers, extra = {}) {
  const msg = dns.createMessage({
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
    dns.setRcode(msg, extra.rcode);
  }
  return dns.encodeMessage(msg);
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

function createMockProbeSocket({ delayMs = 0, failOpen = false, echBytes = RAW_META_ECH } = {}) {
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
let mfCfg0 = null;
let mfCamo = null;
let mfCfg1 = null;
let nodeBundle = null;

let cfg0Outbound = async () => new MfResponse('unexpected outbound call', { status: 500 });
let camoOutbound = async () => new MfResponse('unexpected camo outbound call', { status: 500 });
let cfg1Outbound = async () => new MfResponse('unexpected cfg1 outbound call', { status: 500 });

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

  // Copy CompiledWasm alongside bundled Workers in os.tmpdir()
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

  // Generate configured=1 config.ts source (with regions.CN + GeoIP CIDRs + Google proxy) in memory / tmpDir
  const cfg1Validated = resolveAndValidateConfig({
    configured: 1,
    ecsProtectMs: 80,
    hardTimeoutMs: 500,
    metaHardTimeoutMs: 400,
    metaCollectWindowMs: 45,
    metaMaxIps: 4,
    preferredTimeoutMs: 250,
    autoConcurrency: 6,
    logLevel: 'none',
    upstreams: {
      google: { url: 'https://ecs.doh.test/dns-query', ecs: true },
      cloudflare_Public: { url: 'https://noecs.doh.test/dns-query', ecs: false },
      quad9: { url: 'https://quad9.doh.test/dns-query', ecs: true },
      dnspod: { url: 'https://dnspod.doh.test/dns-query', ecs: true },
      alidns: { url: 'https://alidns.doh.test/dns-query', ecs: true },
      '360': { url: 'https://360.doh.test/dns-query', ecs: true },
    },
    regions: {
      CN: {
        preferredCf: 'cf.090227.xyz',
        preferredCft: 'cft.preferred.test',
        preferredVrc: 'vrc.preferred.test',
        remap: 'twimg.com, twitter.com, x.com',
        ech: true,
        google: true,
      },
    },
  });

  const sampleGeoipCidrs = {
    CF: ['104.16.0.0/13', '172.67.0.0/16', '2606:4700::/32'],
    CFT: ['13.224.0.0/14', '2600:9000::/28'],
    META: ['157.240.0.0/16', '31.13.64.0/18', '57.144.0.0/14'],
    FASTLY: ['151.101.0.0/16'],
    NETFLIX: [],
    TELEGRAM: [],
    TWITTER: ['104.244.40.0/21'],
    TOR: [],
  };

  const sampleGoogleProxy = [
    {
      ips: ['142.250.4.100', '142.250.4.101'],
      sni: 'g.cn',
      match: ['google.com', '.google.com', 'youtube.com', '.youtube.com'],
    },
  ];

  const cfg1ConfigTs = generateConfigTs(cfg1Validated, sampleGeoipCidrs, sampleGoogleProxy);
  const generatedConfigPath = path.join(REPO_ROOT, 'src/generated/config.ts');

  const cfg1OverridePlugin = {
    name: 'override-generated-config',
    setup(build) {
      build.onLoad(
        {
          filter: new RegExp(
            generatedConfigPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$',
          ),
        },
        () => ({
          contents: cfg1ConfigTs,
          loader: 'ts',
          resolveDir: path.dirname(generatedConfigPath),
        }),
      );
    },
  };

  const cfg0BundlePath = path.join(tmpDir, 'worker-cfg0.js');
  const cfg1BundlePath = path.join(tmpDir, 'worker-cfg1.js');
  const workerdHarnessEntryPath = path.join(tmpDir, 'workerd-harness-entry.js');
  const workerdHarnessBundlePath = path.join(tmpDir, 'workerd-harness.js');
  const nodeBarrelEntryPath = path.join(tmpDir, 'node-barrel-entry.ts');
  const nodeBarrelBundlePath = path.join(tmpDir, 'node-barrel.mjs');

  // Tiny in-isolate workerd helper to test 88KB GET ?dns=... (which exceeds kj::HttpServer's 16KB socket URL line cap)
  // AND in-isolate env.__ECH_CONNECT__ inside no_nodejs_compat workerd!
  const supportFsPath = path
    .join(REPO_ROOT, 'packages/ech-probe/test/support.mjs')
    .replaceAll('\\', '/');
  fs.writeFileSync(
    workerdHarnessEntryPath,
    `import workerCfg0 from './worker-cfg0.js';
import workerCfg1 from './worker-cfg1.js';
import { decode, makeFlight, readClientHello } from ${JSON.stringify(supportFsPath)};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/test-oversized-get-dns') {
      const bigB64 = 'A'.repeat(87384);
      const syntheticReq = new Request('https://doh.test/dns-query?dns=' + bigB64, {
        method: 'GET',
        headers: { Accept: 'application/dns-message' },
      });
      return workerCfg0.fetch(syntheticReq, {});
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
      const dohReq = new Request('https://doh.test/dns-query?name=www.facebook.com&type=HTTPS', {
        method: 'GET',
        headers: { Accept: 'application/dns-json' },
      });
      Object.defineProperty(dohReq, 'cf', { value: { country: 'CN' } });
      const res = await workerCfg1.fetch(dohReq, { __ECH_CONNECT__: connectFn });
      const body = await res.json();
      return Response.json({ status: res.status, connects, body });
    }
    return new Response('unknown harness route', { status: 404 });
  },
};
`,
    'utf8',
  );

  // Barrel for Part 2 direct module & unit/integration verification with configured=1
  const srcFsPath = (rel) => path.join(REPO_ROOT, 'src', rel).replaceAll('\\', '/');
  fs.writeFileSync(
    nodeBarrelEntryPath,
    `export { default as worker } from ${JSON.stringify(srcFsPath('index.ts'))};
export * from ${JSON.stringify(srcFsPath('doh.ts'))};
export * from ${JSON.stringify(srcFsPath('edns.ts'))};
export * from ${JSON.stringify(srcFsPath('auto.ts'))};
export * from ${JSON.stringify(srcFsPath('ech.ts'))};
export * from ${JSON.stringify(srcFsPath('cdn.ts'))};
export * from ${JSON.stringify(srcFsPath('cidr.ts'))};
export * from ${JSON.stringify(srcFsPath('camouflage.ts'))};
export * from ${JSON.stringify(srcFsPath('logger.ts'))};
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
      outfile: cfg0BundlePath,
      bundle: true,
      format: 'esm',
      conditions: ['workerd'],
      external: ['*.wasm', 'cloudflare:sockets'],
      plugins: [wasmExternalPlugin],
    }),
    esbuild.build({
      absWorkingDir: REPO_ROOT,
      entryPoints: [path.join(REPO_ROOT, 'src/index.ts')],
      outfile: cfg1BundlePath,
      bundle: true,
      format: 'esm',
      conditions: ['workerd'],
      external: ['*.wasm', 'cloudflare:sockets'],
      plugins: [wasmExternalPlugin, cfg1OverridePlugin],
    }),
    esbuild.build({
      absWorkingDir: REPO_ROOT,
      entryPoints: [nodeBarrelEntryPath],
      outfile: nodeBarrelBundlePath,
      bundle: true,
      platform: 'node',
      format: 'esm',
      conditions: ['node'],
      plugins: [cfg1OverridePlugin, nodeWorkspaceExternalPlugin],
    }),
  ]);

  await esbuild.build({
    absWorkingDir: REPO_ROOT,
    entryPoints: [workerdHarnessEntryPath],
    outfile: workerdHarnessBundlePath,
    bundle: true,
    format: 'esm',
    conditions: ['workerd'],
    external: ['./worker-cfg0.js', './worker-cfg1.js', '*.wasm', 'cloudflare:sockets'],
  });

  nodeBundle = await import(pathToFileURL(nodeBarrelBundlePath).href);

  mfCfg0 = new Miniflare({
    modules: true,
    scriptPath: cfg0BundlePath,
    modulesRoot: tmpDir,
    compatibilityDate: '2026-10-19',
    compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
    modulesRules: WORKERD_MODULE_RULES,
    outboundService: (req) => cfg0Outbound(req),
  });

  mfCamo = new Miniflare({
    modules: true,
    scriptPath: cfg0BundlePath,
    modulesRoot: tmpDir,
    compatibilityDate: '2026-10-19',
    compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
    modulesRules: WORKERD_MODULE_RULES,
    bindings: {
      ENTRANCE: 'secret-gate',
      PROXY: '  https://disguise.example/base  ',
      CUSTOM_PRIV: 'https://priv.doh.test/dns-query',
    },
    outboundService: (req) => camoOutbound(req),
  });

  mfCfg1 = new Miniflare({
    workers: [
      {
        name: 'main',
        modules: true,
        scriptPath: cfg1BundlePath,
        modulesRoot: tmpDir,
        compatibilityDate: '2026-10-19',
        compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
        modulesRules: WORKERD_MODULE_RULES,
        outboundService: (req) => cfg1Outbound(req),
      },
      {
        name: 'harness',
        modules: true,
        scriptPath: workerdHarnessBundlePath,
        modulesRoot: tmpDir,
        compatibilityDate: '2026-10-19',
        compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
        modulesRules: WORKERD_MODULE_RULES,
        outboundService: (req) => cfg1Outbound(req),
      },
    ],
  });

  await Promise.all([mfCfg0.ready, mfCamo.ready, mfCfg1.ready]);
  } catch (err) {
    await Promise.allSettled([mfCfg0?.dispose(), mfCamo?.dispose(), mfCfg1?.dispose()]);
    cleanupTmpDir();
    throw err;
  }
});

after(async () => {
  await Promise.allSettled([mfCfg0?.dispose(), mfCamo?.dispose(), mfCfg1?.dispose()]);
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
  describe('1. HTTP Routes & UI', () => {
    it('serves /, /en, /health, /config.json, static CSS/JS, and 404 with X-DoH-Request-ID on every response', async () => {
      let outboundCount = 0;
      cfg0Outbound = async () => {
        outboundCount++;
        return new MfResponse('unexpected', { status: 500 });
      };

      const checkReqId = (res) => {
        const reqId = res.headers.get('X-DoH-Request-ID');
        assert.ok(reqId && /^[0-9a-f]{16}$/.test(reqId), `Expected 16-hex X-DoH-Request-ID, got ${reqId}`);
      };

      // GET /
      const homeRes = await mfCfg0.dispatchFetch('https://superdoh.test/');
      assert.equal(homeRes.status, 200);
      assert.equal(homeRes.headers.get('Content-Type'), 'text/html;charset=utf-8');
      checkReqId(homeRes);
      const homeHtml = await homeRes.text();
      assert.match(homeHtml, /window\.__CONFIGURED__ = 0;/);
      assert.match(homeHtml, /window\.__BASE_PATH__ = "";/);
      assert.match(homeHtml, /\/auto\/dns-query/);
      assert.match(homeHtml, /\/google\/dns-query/);

      // GET /en
      const enRes = await mfCfg0.dispatchFetch('https://superdoh.test/en');
      assert.equal(enRes.status, 200);
      assert.equal(enRes.headers.get('Content-Type'), 'text/html;charset=utf-8');
      checkReqId(enRes);
      const enHtml = await enRes.text();
      assert.match(enHtml, /window\.__CONFIGURED__ = 0;/);
      assert.match(enHtml, /href="\/"/);

      // GET /health
      const healthRes = await mfCfg0.dispatchFetch('https://superdoh.test/health');
      assert.equal(healthRes.status, 200);
      assert.equal(healthRes.headers.get('Content-Type'), 'application/json;charset=utf-8');
      checkReqId(healthRes);
      const health = await healthRes.json();
      assert.equal(health.status, 'ok');
      assert.equal(health.configured, 0);
      assert.deepEqual(health.upstreams, ['auto', 'google', 'cloudflare_Public']);
      assert.equal(health.echEnabled, false);

  // GET /config.json (configured=0) & /health + /config.json on configured=1
      const cfgRes = await mfCfg0.dispatchFetch('https://superdoh.test/config.json');
      assert.equal(cfgRes.status, 200);
      assert.equal(cfgRes.headers.get('Content-Type'), 'application/json;charset=utf-8');
      checkReqId(cfgRes);
      const cfgJson = await cfgRes.json();
      assert.equal(cfgJson.configured, 0);
      assert.deepEqual(cfgJson.foreignUpstreams, ['google', 'cloudflare_Public']);
      assert.equal(cfgJson.ecsPrefix4, 24);
      assert.equal(cfgJson.ecsPrefix6, 56);

      const healthCfg1Res = await mfCfg1.dispatchFetch('https://superdoh.test/health');
      assert.equal(healthCfg1Res.status, 200);
      checkReqId(healthCfg1Res);
      const healthCfg1 = await healthCfg1Res.json();
      assert.equal(healthCfg1.configured, 1);
      assert.equal(healthCfg1.region, 'CN');
      assert.equal(healthCfg1.echEnabled, true);

      const cfg1JsonRes = await mfCfg1.dispatchFetch('https://superdoh.test/config.json');
      assert.equal(cfg1JsonRes.status, 200);
      checkReqId(cfg1JsonRes);
      const cfg1Json = await cfg1JsonRes.json();
      assert.equal(cfg1Json.configured, 1);
      assert.deepEqual(cfg1Json.foreignUpstreams, ['google', 'cloudflare_Public', 'quad9']);

      // GET /css/style.css, /js/resolver.js, /js/config-wizard.js
      for (const [routePath, expectedType] of [
        ['/css/style.css', 'text/css;charset=utf-8'],
        ['/js/resolver.js', 'application/javascript;charset=utf-8'],
        ['/js/config-wizard.js', 'application/javascript;charset=utf-8'],
      ]) {
        const assetRes = await mfCfg0.dispatchFetch(`https://superdoh.test${routePath}`);
        assert.equal(assetRes.status, 200);
        assert.equal(assetRes.headers.get('Content-Type'), expectedType);
        assert.equal(assetRes.headers.get('Cache-Control'), 'no-cache');
        checkReqId(assetRes);
        const text = await assetRes.text();
        assert.ok(text.length > 50, `Expected non-empty asset for ${routePath}`);
      }

      // 404 on unknown path
      const notFoundRes = await mfCfg0.dispatchFetch('https://superdoh.test/does-not-exist');
      assert.equal(notFoundRes.status, 404);
      checkReqId(notFoundRes);
      const notFoundBody = await notFoundRes.json();
      assert.equal(notFoundBody.error, 'not_found');

      assert.equal(outboundCount, 0);
    });
  });

  describe('2. DoH HTTP Boundary & Full 38-RR DNS-JSON', () => {
    it('rejects PUT (405 + Allow), wrong Content-Type (415), invalid/ambiguous queries (400), and oversized POST/GET > 65535 (413) with zero upstream calls', async () => {
      let outboundCount = 0;
      cfg0Outbound = async () => {
        outboundCount++;
        return new MfResponse('unexpected', { status: 500 });
      };

      const validWire = dns.buildQuery('example.com', 'A', 0x1234);

      // 405 Method Not Allowed + Allow: GET, POST
      const putRes = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'PUT',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: validWire,
      });
      assert.equal(putRes.status, 405);
      assert.equal(putRes.headers.get('Allow'), 'GET, POST');
      assert.ok(putRes.headers.get('X-DoH-Request-ID'));
      assert.equal((await putRes.json()).error, 'method_not_allowed');

      // 415 Unsupported Media Type
      const badCtRes = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: validWire,
      });
      assert.equal(badCtRes.status, 415);
      assert.ok(badCtRes.headers.get('X-DoH-Request-ID'));
      assert.equal((await badCtRes.json()).error, 'unsupported_media_type');

      // 400 Truncated wire (< 12 bytes)
      const truncRes = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: new Uint8Array([0, 1, 1, 0, 0]),
      });
      assert.equal(truncRes.status, 400);
      assert.equal((await truncRes.json()).error, 'invalid_dns_query');

      // 400 QR=1 (response packet sent as client query)
      const qr1Wire = new Uint8Array(validWire);
      qr1Wire[2] |= 0x80;
      const qr1Res = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: qr1Wire,
      });
      assert.equal(qr1Res.status, 400);
      assert.equal((await qr1Res.json()).error, 'invalid_dns_query');

      // 400 Multi-question wire (QDCOUNT = 2)
      const multiQWire = dns.encodeMessage(
        dns.createMessage({
          id: 0x2222,
          flags: dns.FLAGS.RD,
          questions: [
            { name: 'a.example.com', rtype: dns.TYPES.A, class: 1 },
            { name: 'b.example.com', rtype: dns.TYPES.AAAA, class: 1 },
          ],
        }),
      );
      const multiRes = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: multiQWire,
      });
      assert.equal(multiRes.status, 400);
      assert.equal((await multiRes.json()).error, 'invalid_dns_query');

      // 400 Non-IN QCLASS (CH = 3)
      const chWire = new Uint8Array(validWire);
      chWire[chWire.byteLength - 1] = 3;
      const chRes = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: chWire,
      });
      assert.equal(chRes.status, 400);
      assert.equal((await chRes.json()).error, 'invalid_dns_query');

      // 400 Ambiguous GET ?dns=...&name=...
      const b64Query = doh.encodeDnsBase64Url(validWire);
      const ambigRes = await mfCfg0.dispatchFetch(
        `https://superdoh.test/dns-query?dns=${b64Query}&name=example.com`,
      );
      assert.equal(ambigRes.status, 400);
      assert.equal((await ambigRes.json()).error, 'ambiguous_query');

      // 413 Oversized POST (> 65535 bytes)
      const oversizedPostRes = await mfCfg0.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: new Uint8Array(65536),
      });
      assert.equal(oversizedPostRes.status, 413);
      assert.equal((await oversizedPostRes.json()).error, 'dns_message_too_large');

      // 413 Oversized GET ?dns=... (> 65535 decoded bytes, tested inside workerd V8 isolate)
      const harness = await mfCfg1.getWorker('harness');
      const oversizedGetRes = await harness.fetch('https://harness.test/test-oversized-get-dns');
      assert.equal(oversizedGetRes.status, 413);
      assert.ok(oversizedGetRes.headers.get('X-DoH-Request-ID'));
      assert.equal((await oversizedGetRes.json()).error, 'dns_message_too_large');

      assert.equal(outboundCount, 0);
    });

    it('supports POST wire, GET ?dns=, GET DNS-JSON, POST with Accept: application/dns-json, response headers, and all 38 native RR types in DNS-JSON', async () => {
      cfg0Outbound = async (req) => {
        const qWire = new Uint8Array(await req.arrayBuffer());
        const qMsg = dns.parseMessage(qWire);
        const q = qMsg.questions[0];

        if ((q.name === 'rich.example.com' || q.name === 'example.com') && q.rtype === dns.TYPES.HTTPS) {
          const httpsRec = {
            name: 'alias.example.com',
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 120,
            rdata: {
              Https: {
                priority: 1,
                target: '.',
                params: [],
              },
            },
          };
          dns.setSvcParam(httpsRec, dns.SVC_PARAMS.ALPN, ['h2', 'h3']);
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
            rdata: dns.decodeRdata(row.rtype, row.bytes),
          }));
          return dnsWireResponse(makeDnsAnswerWire(qMsg, allAnswers));
        }

        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'], 300)),
        );
      };

      const checkDohHeaders = (res, expectedCtPrefix) => {
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('Cache-Control'), 'no-store');
        assert.equal(res.headers.get('Vary'), 'Accept');
        assert.ok(res.headers.get('X-DoH-Request-ID'));
        const upTime = res.headers.get('X-Upstream-Time');
        assert.ok(upTime !== null && /^\d+$/.test(upTime), `Expected numeric X-Upstream-Time, got ${upTime}`);
        assert.ok(res.headers.get('Content-Type')?.startsWith(expectedCtPrefix));
      };

      // 1. POST application/dns-message
      const qWire = dns.buildQuery('example.com', 'A', 0x4455);
      const postRes = await mfCfg0.dispatchFetch('https://superdoh.test/google/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, Accept: doh.DNS_MEDIA_TYPE },
        body: qWire,
      });
      checkDohHeaders(postRes, doh.DNS_MEDIA_TYPE);
      const postParsed = dns.parseMessage(new Uint8Array(await postRes.arrayBuffer()));
      assert.equal(postParsed.id, 0x4455);
      assert.equal(postParsed.answers[0].rdata.A.addr, '93.184.216.34');

      // 2. GET ?dns=<base64url>
      const b64 = doh.encodeDnsBase64Url(qWire);
      const getWireRes = await mfCfg0.dispatchFetch(
        `https://superdoh.test/google/dns-query?dns=${b64}`,
        { headers: { Accept: doh.DNS_MEDIA_TYPE } },
      );
      checkDohHeaders(getWireRes, doh.DNS_MEDIA_TYPE);
      const getParsed = dns.parseMessage(new Uint8Array(await getWireRes.arrayBuffer()));
      assert.equal(getParsed.id, 0x4455);
      assert.equal(getParsed.answers[0].rdata.A.addr, '93.184.216.34');

      // 3. GET ?name=example.com&type=HTTPS (Accept: application/dns-json) -> CNAME + HTTPS presentation
      const getJsonRes = await mfCfg0.dispatchFetch(
        'https://superdoh.test/google/dns-query?name=example.com&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      checkDohHeaders(getJsonRes, doh.DNS_JSON_MEDIA_TYPE);
      const richJson = await getJsonRes.json();
      assert.equal(richJson.Status, 0);
      const cnameAns = richJson.Answer.find((a) => a.type === dns.TYPES.CNAME);
      const httpsAns = richJson.Answer.find((a) => a.type === dns.TYPES.HTTPS);
      assert.equal(cnameAns.data, 'alias.example.com.');
      assert.match(httpsAns.data, /^1 \. alpn=h2,h3 ech=/);
      assert.ok(httpsAns.data.includes(CF_ECH_BASE64));

      // 4. POST wire with Accept: application/dns-json -> MX + TXT presentation (not raw base64/hex)
      const mxTxtWire = dns.buildQuery('mail-txt.example.com', 'ANY', 0x5678);
      const postJsonRes = await mfCfg0.dispatchFetch('https://superdoh.test/google/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          Accept: doh.DNS_JSON_MEDIA_TYPE,
        },
        body: mxTxtWire,
      });
      checkDohHeaders(postJsonRes, doh.DNS_JSON_MEDIA_TYPE);
      const mxTxtJson = await postJsonRes.json();
      const mxAns = mxTxtJson.Answer.find((a) => a.type === dns.TYPES.MX);
      const txtAns = mxTxtJson.Answer.find((a) => a.type === dns.TYPES.TXT);
      assert.equal(mxAns.data, '10 mx1.example.com.');
      assert.equal(txtAns.data, '"v=spf1 include:example.com ~all"');

      // 5. Full 38-RR DNS-JSON verification inside workerd
      const all38Res = await mfCfg0.dispatchFetch(
        'https://superdoh.test/google/dns-query?name=all38.example&type=ANY',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      checkDohHeaders(all38Res, doh.DNS_JSON_MEDIA_TYPE);
      const all38Json = await all38Res.json();
      assert.equal(all38Json.Answer.length, 38);
      for (let i = 0; i < recordFixtures.length; i++) {
        assert.equal(all38Json.Answer[i].type, recordFixtures[i].rtype);
        assert.equal(typeof all38Json.Answer[i].data, 'string');
        assert.ok(all38Json.Answer[i].data.length > 0);
      }
    });
  });

  describe('3. Upstream Response Security & EDNS/ECS', () => {
    it('injects ECS /24 and /56 + DO + payload=4096 for public IPs and omits ECS for private/CGNAT/link-local IPs', async () => {
      let lastUpstreamQuery = null;
      cfg0Outbound = async (req) => {
        const qWire = new Uint8Array(await req.arrayBuffer());
        lastUpstreamQuery = dns.parseMessage(qWire);
        return dnsWireResponse(
          makeDnsAnswerWire(
            lastUpstreamQuery,
            makeARecords(lastUpstreamQuery.questions[0].name, ['93.184.216.34']),
          ),
        );
      };

      const rawQuery = dns.buildQuery('ecs-check.example', 'A', 0x1111);

      // Public IPv4 -> /24 ECS + DO + 4096
      const resV4 = await mfCfg0.dispatchFetch('https://superdoh.test/google/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '203.0.114.55',
        },
        body: rawQuery,
      });
      assert.equal(resV4.status, 200);
      const ednsV4 = dns.getEdns(lastUpstreamQuery);
      assert.equal(ednsV4.udp_payload_size, 4096);
      assert.notEqual(ednsV4.flags & 0x8000, 0);
      assert.deepEqual(dns.getEcs(lastUpstreamQuery), {
        address: '203.0.114.0',
        source_prefix: 24,
        scope_prefix: 0,
      });

      // Public IPv6 -> /56 ECS + DO + 4096
      const resV6 = await mfCfg0.dispatchFetch('https://superdoh.test/google/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '2400:cb00::1',
        },
        body: rawQuery,
      });
      assert.equal(resV6.status, 200);
      const ednsV6 = dns.getEdns(lastUpstreamQuery);
      assert.equal(ednsV6.udp_payload_size, 4096);
      assert.notEqual(ednsV6.flags & 0x8000, 0);
      const ecsV6 = dns.getEcs(lastUpstreamQuery);
      assert.equal(ecsV6.source_prefix, 56);
      assert.equal(ecsV6.scope_prefix, 0);
      assert.match(ecsV6.address, /^2400:cb00:/);

      // Private, CGNAT, loopback, link-local -> DO + 4096 set, ECS MUST NOT be injected
      for (const nonPublicIp of ['10.0.0.1', '100.64.1.1', '127.0.0.1', 'fe80::1']) {
        const resPriv = await mfCfg0.dispatchFetch('https://superdoh.test/google/dns-query', {
          method: 'POST',
          headers: {
            'Content-Type': doh.DNS_MEDIA_TYPE,
            'CF-Connecting-IP': nonPublicIp,
          },
          body: rawQuery,
        });
        assert.equal(resPriv.status, 200);
        const ednsPriv = dns.getEdns(lastUpstreamQuery);
        assert.equal(ednsPriv.udp_payload_size, 4096);
        assert.notEqual(ednsPriv.flags & 0x8000, 0);
        assert.equal(
          dns.getEcs(lastUpstreamQuery),
          null,
          `ECS must not be injected for ${nonPublicIp}`,
        );
      }
    });

    it('rejects non-200, Content-Length: 65536, streaming >65535, mismatched ID/QNAME/QTYPE/QR=0, and blocked IPs (EDE 17 Filtered only when client sent OPT), while preserving NXDOMAIN and NODATA', async () => {
      cfg0Outbound = async (req) => {
        const qWire = new Uint8Array(await req.arrayBuffer());
        const qMsg = dns.parseMessage(qWire);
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
              if (step <= 2) {
                ctrl.enqueue(new Uint8Array(40000));
              } else {
                ctrl.close();
              }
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
          return dnsWireResponse(qWire); // QR=0 echo of query
        }
        if (q.name === 'loopback4.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['127.0.0.1'])));
        }
        if (q.name === 'loopback6.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['::1'])));
        }
        if (q.name === 'nxdomain.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [], {
              rcode: 3,
              authority: [makeSoaRecord('example')],
            }),
          );
        }
        if (q.name === 'nodata.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [], {
              rcode: 0,
              authority: [makeSoaRecord('example')],
            }),
          );
        }
        return new MfResponse('unexpected', { status: 500 });
      };

      const sendQuery = async (name, qtype, withOpt) => {
        const msg = dns.createMessage({
          id: 0x3344,
          flags: dns.FLAGS.RD,
          questions: [{ name, rtype: dns.typeCode(qtype), class: 1 }],
        });
        if (withOpt) {
          dns.setEdns(msg, { udp_payload_size: 1232 });
        }
        const wire = dns.encodeMessage(msg);
        const res = await mfCfg0.dispatchFetch('https://superdoh.test/google/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: wire,
        });
        assert.equal(res.status, 200);
        return dns.parseMessage(new Uint8Array(await res.arrayBuffer()));
      };

      // EDE 17 'Filtered' cases: present ONLY when client sent EDNS OPT
      for (const [domain, qtype] of [
        ['http503.example', 'A'],
        ['bad-id.example', 'A'],
        ['bad-qname.example', 'A'],
        ['bad-qtype.example', 'A'],
        ['qr0.example', 'A'],
        ['loopback4.example', 'A'],
        ['loopback6.example', 'AAAA'],
      ]) {
        const withOptResp = await sendQuery(domain, qtype, true);
        assert.equal(withOptResp.rcode, 2, `Expected SERVFAIL for ${domain} (with OPT)`);
        assert.deepEqual(dns.getEde(withOptResp), { code: 17, text: 'Filtered' });

        const noOptResp = await sendQuery(domain, qtype, false);
        assert.equal(noOptResp.rcode, 2, `Expected SERVFAIL for ${domain} (without OPT)`);
        assert.equal(dns.getEdns(noOptResp), null, `Must not attach OPT/EDE when client omitted OPT (${domain})`);
        assert.equal(dns.getEde(noOptResp), null);
      }

      // Oversized upstream body cases (Content-Length: 65536 and streaming > 65535 bytes) -> SERVFAIL
      for (const domain of ['cl65536.example', 'stream-oversize.example']) {
        const resp = await sendQuery(domain, 'A', true);
        assert.equal(resp.rcode, 2, `Expected SERVFAIL for ${domain}`);
        assert.equal(resp.answers.length, 0);
      }

      // Direct stream spy verification for zero-read body cancellation on non-200 & Content-Length: 65536,
      // and immediate mid-stream cancellation when chunks exceed 65535 bytes
      {
        let non200Pulled = 0;
        let non200Cancelled = 0;
        const origFetch = globalThis.fetch;
        try {
          globalThis.fetch = async () =>
            new Response(
              new ReadableStream(
                {
                  pull(ctrl) {
                    non200Pulled++;
                    ctrl.enqueue(new Uint8Array([1, 2, 3]));
                  },
                  cancel() {
                    non200Cancelled++;
                  },
                },
                { highWaterMark: 0 },
              ),
              { status: 502 },
            );
          const qRes = await nodeBundle.queryUpstream(
            'https://bad.doh.test/dns-query',
            dns.buildQuery('spy.example', 'A', 1),
            Date.now(),
            new AbortController().signal,
            'bad',
          );
          assert.equal(qRes.valid, false);
          assert.equal(non200Pulled, 0);
          assert.equal(non200Cancelled, 1);
        } finally {
          globalThis.fetch = origFetch;
        }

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

      // Valid NXDOMAIN & NODATA preserved with SOA authority
      const nxResp = await sendQuery('nxdomain.example', 'A', false);
      assert.equal(nxResp.rcode, 3);
      assert.equal(nxResp.answers.length, 0);
      assert.equal(nxResp.authority.length, 1);
      assert.equal(nxResp.authority[0].rtype, dns.TYPES.SOA);

      const nodataResp = await sendQuery('nodata.example', 'AAAA', false);
      assert.equal(nodataResp.rcode, 0);
      assert.equal(nodataResp.answers.length, 0);
      assert.equal(nodataResp.authority.length, 1);
      assert.equal(nodataResp.authority[0].rtype, dns.TYPES.SOA);
    });
  });

  describe('4. Camouflage (ENTRANCE + PROXY) & CUSTOM_* Upstreams', () => {
    it('serves /secret-gate/, routes /secret-gate/priv/dns-query to CUSTOM_PRIV, reverse-proxies / & /about safely, and blocks misrouted DoH with 404', async () => {
      const originHits = [];
      let privHits = 0;

      camoOutbound = async (req) => {
        const url = new URL(req.url);

        if (url.origin === 'https://priv.doh.test' && url.pathname === '/dns-query') {
          privHits++;
          const qMsg = dns.parseMessage(new Uint8Array(await req.arrayBuffer()));
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['198.51.100.77'], 120)),
          );
        }

        if (url.origin === 'https://disguise.example') {
          originHits.push({
            url: url.toString(),
            headers: Object.fromEntries(req.headers.entries()),
          });

          if (url.pathname === '/base/redirect-same') {
            return new MfResponse(null, {
              status: 302,
              headers: {
                Location: 'https://disguise.example/base/login',
                'Set-Cookie': 'session=leaked; HttpOnly',
              },
            });
          }

          if (url.pathname === '/base/redirect-escape') {
            return new MfResponse('escaping base path', {
              status: 302,
              headers: {
                Location: 'https://disguise.example/outside-base',
              },
            });
          }

          if (url.pathname === '/base/redirect-cross') {
            return new MfResponse('redirecting away', {
              status: 302,
              headers: {
                Location: 'https://evil.example/phish',
              },
            });
          }

          return new MfResponse(`disguised:${url.pathname}${url.search}`, {
            status: 200,
            headers: {
              'Content-Type': 'text/plain;charset=utf-8',
              'Set-Cookie': 'track=secret; Path=/',
            },
          });
        }

        return new MfResponse('unexpected camo target', { status: 500 });
      };

      // 1. /secret-gate/ serves homepage with /secret-gate base path and lists /secret-gate/priv/dns-query
      const gateHomeRes = await mfCamo.dispatchFetch('https://camo.test/secret-gate/');
      assert.equal(gateHomeRes.status, 200);
      assert.ok(gateHomeRes.headers.get('X-DoH-Request-ID'));
      const gateHtml = await gateHomeRes.text();
      assert.match(gateHtml, /window\.__BASE_PATH__ = "\/secret-gate";/);
      assert.match(gateHtml, /\/secret-gate\/priv\/dns-query/);

      // 2. /secret-gate/priv/dns-query queries CUSTOM_PRIV
      const qWire = dns.buildQuery('private.example', 'A', 0x7788);
      const privRes = await mfCamo.dispatchFetch('https://camo.test/secret-gate/priv/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: qWire,
      });
      assert.equal(privRes.status, 200);
      assert.equal(privHits, 1);
      const privMsg = dns.parseMessage(new Uint8Array(await privRes.arrayBuffer()));
      assert.equal(privMsg.answers[0].rdata.A.addr, '198.51.100.77');

      // 3. / and /about reverse-proxy to https://disguise.example/base/... with sensitive headers & Set-Cookie stripped
      const rootProxyRes = await mfCamo.dispatchFetch('https://camo.test/', {
        headers: {
          Cookie: 'secret=1',
          Authorization: 'Bearer top-secret',
          'Proxy-Authorization': 'Basic abc',
          'CF-Connecting-IP': '203.0.114.9',
          'X-Forwarded-For': '203.0.114.9',
          'X-Real-IP': '203.0.114.9',
          'True-Client-IP': '203.0.114.9',
          Referer: 'https://camo.test/secret-gate/',
          Origin: 'https://camo.test',
          'CF-Access-Jwt-Assertion': 'jwt',
          'CF-Access-Client-Id': 'id',
          'CF-Access-Client-Secret': 'sec',
          'X-Safe-Header': 'keep-me',
        },
      });
      assert.equal(rootProxyRes.status, 200);
      assert.equal(await rootProxyRes.text(), 'disguised:/base/');
      assert.equal(rootProxyRes.headers.get('set-cookie'), null);

      const aboutProxyRes = await mfCamo.dispatchFetch('https://camo.test/about?tab=team');
      assert.equal(aboutProxyRes.status, 200);
      assert.equal(await aboutProxyRes.text(), 'disguised:/base/about?tab=team');
      assert.equal(aboutProxyRes.headers.get('set-cookie'), null);

      assert.equal(originHits.length, 2);
      assert.equal(originHits[0].url, 'https://disguise.example/base/');
      assert.equal(originHits[1].url, 'https://disguise.example/base/about?tab=team');
      for (const stripped of [
        'cookie',
        'authorization',
        'proxy-authorization',
        'cf-connecting-ip',
        'x-forwarded-for',
        'x-real-ip',
        'true-client-ip',
        'referer',
        'origin',
        'cf-access-jwt-assertion',
        'cf-access-client-id',
        'cf-access-client-secret',
      ]) {
        assert.equal(
          originHits[0].headers[stripped],
          undefined,
          `Expected header ${stripped} to be stripped before hitting camouflage origin`,
        );
      }
      assert.equal(originHits[0].headers['x-safe-header'], 'keep-me');

      // 4. Same-origin 302 Location rewritten to public /login; cross-origin & base-escaping redirects rejected with 502
      const sameRedirRes = await mfCamo.dispatchFetch('https://camo.test/redirect-same', {
        redirect: 'manual',
      });
      assert.equal(sameRedirRes.status, 302);
      assert.equal(sameRedirRes.headers.get('set-cookie'), null);
      assert.equal(new URL(sameRedirRes.headers.get('location')).pathname, '/login');
      assert.equal(sameRedirRes.headers.get('location'), 'https://camo.test/login');

      const escapeRedirRes = await mfCamo.dispatchFetch('https://camo.test/redirect-escape', {
        redirect: 'manual',
      });
      assert.equal(escapeRedirRes.status, 502);

      const crossRedirRes = await mfCamo.dispatchFetch('https://camo.test/redirect-cross', {
        redirect: 'manual',
      });
      assert.equal(crossRedirRes.status, 502);

      // 5. Misrouted DoH on /dns-query returns 404 Not Found and NEVER hits camouflage origin
      const hitsBeforeMisrouted = originHits.length;

      const misroutedPost = await mfCamo.dispatchFetch('https://camo.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: qWire,
      });
      assert.equal(misroutedPost.status, 404);
      assert.equal(await misroutedPost.text(), 'Not Found');
      assert.ok(misroutedPost.headers.get('X-DoH-Request-ID'));

      const misroutedGet = await mfCamo.dispatchFetch(
        `https://camo.test/dns-query?dns=${doh.encodeDnsBase64Url(qWire)}`,
      );
      assert.equal(misroutedGet.status, 404);
      assert.equal(await misroutedGet.text(), 'Not Found');

      const misroutedJsonGet = await mfCamo.dispatchFetch(
        'https://camo.test/dns-query?name=example.com&type=A',
      );
      assert.equal(misroutedJsonGet.status, 404);

      assert.equal(
        originHits.length,
        hitsBeforeMisrouted,
        'Misrouted DoH requests must never leak to camouflage proxy origin',
      );
    });
  });

  describe('5. Two-Stage autoFlow, ECS Protect Window, Canary & Remap (configured: 1, country: CN)', () => {
    it('blocks use-application-dns.net A/AAAA with immediate NXDOMAIN and remap x.com AAAA with immediate NODATA (zero upstream calls)', async () => {
      let outboundCount = 0;
      cfg1Outbound = async () => {
        outboundCount++;
        return new MfResponse('unexpected', { status: 500 });
      };

      for (const qtype of ['A', 'AAAA']) {
        const res = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.buildQuery('use-application-dns.net', qtype, 0x1001),
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200);
        const parsed = dns.parseMessage(new Uint8Array(await res.arrayBuffer()));
        assert.equal(parsed.rcode, 3);
        assert.equal(parsed.answers.length, 0);
      }

      for (const remapHost of ['x.com', 'pbs.twimg.com']) {
        const res = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.buildQuery(remapHost, 'AAAA', 0x1002),
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200);
        const parsed = dns.parseMessage(new Uint8Array(await res.arrayBuffer()));
        assert.equal(parsed.rcode, 0);
        assert.equal(parsed.answers.length, 0);
      }

      assert.equal(outboundCount, 0);
    });

    it('enforces ECS protect window: fast non-ECS held so fast ECS wins, held non-ECS wins if ECS fails/times out, and negative only used if no positive arrives', async () => {
      cfg1Outbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parseMessage(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;

        // Case A: non-ECS responds in 0ms (198.51.100.10), ECS responds in 15ms (198.51.100.20) inside 80ms protect window
        if (qname === 'ecs-wins.example') {
          if (host === 'noecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.10'])));
          }
          if (host === 'ecs.doh.test') {
            await sleep(15);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.20'])));
          }
          await sleep(250);
          return new MfResponse('slow', { status: 504 });
        }

        // Case B1: non-ECS responds in 0ms (198.51.100.11), all ECS upstreams fail (503)
        if (qname === 'ecs-fails.example') {
          if (host === 'noecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.11'])));
          }
          return new MfResponse('upstream down', { status: 503 });
        }

        // Case B2: non-ECS responds in 0ms (198.51.100.12), all ECS upstreams stall past protect window (220ms)
        if (qname === 'ecs-stalls.example') {
          if (host === 'noecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.12'])));
          }
          await sleep(220);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.99'])));
        }

        // Case C1: ECS returns NXDOMAIN in 0ms, another upstream returns positive in 25ms -> positive wins
        if (qname === 'neg-then-pos.example') {
          if (host === 'ecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
          }
          if (host === 'quad9.doh.test') {
            await sleep(25);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.33'])));
          }
          return new MfResponse('down', { status: 503 });
        }

        // Case C2: Only NXDOMAIN + errors arrive -> NXDOMAIN returned as fallback
        if (qname === 'all-neg.example') {
          if (host === 'ecs.doh.test') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
          }
          return new MfResponse('down', { status: 503 });
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      const queryAutoA = async (qname) => {
        const res = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: {
            'Content-Type': doh.DNS_MEDIA_TYPE,
            'CF-Connecting-IP': '203.0.114.88',
          },
          body: dns.buildQuery(qname, 'A', 0x2000),
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200);
        return dns.parseMessage(new Uint8Array(await res.arrayBuffer()));
      };

      const winMsg = await queryAutoA('ecs-wins.example');
      assert.equal(winMsg.rcode, 0);
      assert.deepEqual(
        winMsg.answers.map((a) => a.rdata.A.addr),
        ['198.51.100.20'],
      );

      const failMsg = await queryAutoA('ecs-fails.example');
      assert.equal(failMsg.rcode, 0);
      assert.deepEqual(
        failMsg.answers.map((a) => a.rdata.A.addr),
        ['198.51.100.11'],
      );

      const stallMsg = await queryAutoA('ecs-stalls.example');
      assert.equal(stallMsg.rcode, 0);
      assert.deepEqual(
        stallMsg.answers.map((a) => a.rdata.A.addr),
        ['198.51.100.12'],
      );

      const negPosMsg = await queryAutoA('neg-then-pos.example');
      assert.equal(negPosMsg.rcode, 0);
      assert.deepEqual(
        negPosMsg.answers.map((a) => a.rdata.A.addr),
        ['198.51.100.33'],
      );

      const allNegMsg = await queryAutoA('all-neg.example');
      assert.equal(allNegMsg.rcode, 3);
      assert.equal(allNegMsg.answers.length, 0);
    });

    it('runs Stage 2 CF / CFT / VRC preferred routing across foreignUpstreams only (excluding dnspod/alidns/360), filters by owner CIDR, and falls back to Stage 1 if preferred is empty', async () => {
      const stage2HitsByHost = new Map();
      let preferredShouldBeEmpty = false;

      cfg1Outbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parseMessage(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;

        // Track Stage-2 preferred domain lookups by upstream host
        if (
          qname === 'cf.090227.xyz' ||
          qname === 'cft.preferred.test' ||
          qname === 'vrc.preferred.test'
        ) {
          stage2HitsByHost.set(host, (stage2HitsByHost.get(host) ?? 0) + 1);
          if (preferredShouldBeEmpty) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
          }
          if (qname === 'cf.090227.xyz') {
            if (host === 'ecs.doh.test') {
              return dnsWireResponse(
                makeDnsAnswerWire(
                  qMsg,
                  makeARecords(qname, ['104.16.88.1', '198.51.100.250'], 300),
                ),
              );
            }
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(qname, ['172.67.10.2', '104.16.88.1'], 300)),
            );
          }
          if (qname === 'cft.preferred.test') {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(qname, ['13.225.4.5', '104.16.1.1'], 300)),
            );
          }
          if (qname === 'vrc.preferred.test') {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(qname, ['76.76.21.99', '198.51.100.9'], 300)),
            );
          }
        }

        // Stage 1 responses
        if (qname === 'x.com') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['104.244.42.1'], 300)));
        }
        if (qname === 'geoip-cf.example' || qname === 'geoip-cf-fallback.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['104.16.1.1'], 300)));
        }
        if (qname === 'geoip-cft.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['13.224.8.8'], 300)));
        }
        if (qname === 'geoip-vrc.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['76.76.21.21'], 300)));
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      const queryCN = async (qname) => {
        const res = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
          body: dns.buildQuery(qname, 'A', 0x3001),
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200);
        return dns.parseMessage(new Uint8Array(await res.arrayBuffer()));
      };

      // 1. Remap domain x.com -> CF preferred
      const xMsg = await queryCN('x.com');
      assert.deepEqual(
        xMsg.answers.map((a) => a.rdata.A.addr),
        ['104.16.88.1', '172.67.10.2'],
      );
      assert.ok(xMsg.answers.every((a) => a.ttl === 60));

      // 2. Stage-1 GeoIP 104.16.1.1 -> CF preferred
      const cfMsg = await queryCN('geoip-cf.example');
      assert.deepEqual(
        cfMsg.answers.map((a) => a.rdata.A.addr),
        ['104.16.88.1', '172.67.10.2'],
      );
      assert.equal(cfMsg.answers[0].ttl, 60);

      // 3. Stage-1 GeoIP 13.224.8.8 -> CFT preferred (filters out non-CFT 104.16.1.1)
      const cftMsg = await queryCN('geoip-cft.example');
      assert.deepEqual(
        cftMsg.answers.map((a) => a.rdata.A.addr),
        ['13.225.4.5'],
      );
      assert.equal(cftMsg.answers[0].ttl, 60);

      // 4. Stage-1 CIDR 76.76.21.21 -> VRC preferred (filters out non-VRC 198.51.100.9)
      const vrcMsg = await queryCN('geoip-vrc.example');
      assert.deepEqual(
        vrcMsg.answers.map((a) => a.rdata.A.addr),
        ['76.76.21.99'],
      );
      assert.equal(vrcMsg.answers[0].ttl, 60);

      // Verify domestic upstreams (dnspod, alidns, 360) were NEVER queried in Stage 2
      assert.equal(stage2HitsByHost.get('dnspod.doh.test') ?? 0, 0);
      assert.equal(stage2HitsByHost.get('alidns.doh.test') ?? 0, 0);
      assert.equal(stage2HitsByHost.get('360.doh.test') ?? 0, 0);
      assert.ok((stage2HitsByHost.get('ecs.doh.test') ?? 0) >= 4);
      assert.ok((stage2HitsByHost.get('noecs.doh.test') ?? 0) >= 4);
      assert.ok((stage2HitsByHost.get('quad9.doh.test') ?? 0) >= 4);

      // 5. Fallback to Stage-1 answer when preferred returns empty
      preferredShouldBeEmpty = true;
      const fbMsg = await queryCN('geoip-cf-fallback.example');
      assert.deepEqual(
        fbMsg.answers.map((a) => a.rdata.A.addr),
        ['104.16.1.1'],
      );
      assert.equal(fbMsg.answers[0].ttl, 300);
    });

    it('runs Stage 2 META (AAAA -> NODATA; A -> static 57.144.44.34 + raced Meta CIDRs, strips polluted non-Meta IPs, caps to metaMaxIps) and Stage 2 GOOGLE (prepends & deduplicates proxy IPv4s)', async () => {
      cfg1Outbound = async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parseMessage(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'instagram.com' && q.rtype === dns.TYPES.AAAA) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a03:2880:f200:83:face:b00c:0:25de'])),
          );
        }

        if (q.name === 'instagram.com' && q.rtype === dns.TYPES.A) {
          if (host === 'ecs.doh.test') {
            // Includes duplicate of static 57.144.44.34 + polluted non-Meta IP 203.0.113.99 + valid Meta 157.240.1.1
            return dnsWireResponse(
              makeDnsAnswerWire(
                qMsg,
                makeARecords(q.name, ['157.240.1.1', '203.0.113.99', '57.144.44.34'], 120),
              ),
            );
          }
          if (host === 'quad9.doh.test') {
            await sleep(10); // Arrives within metaCollectWindowMs (45ms)
            return dnsWireResponse(
              makeDnsAnswerWire(
                qMsg,
                makeARecords(q.name, ['157.240.1.2', '157.240.1.3', '157.240.1.4'], 120),
              ),
            );
          }
          await sleep(150);
          return new MfResponse('slow', { status: 504 });
        }

        if (q.name === 'www.google.com' && q.rtype === dns.TYPES.A) {
          // 142.250.4.101 overlaps with sampleGoogleProxy ['142.250.4.100', '142.250.4.101']
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.101', '142.250.190.78'], 180)),
          );
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      // META AAAA -> NODATA (rcode 0, 0 answers)
      const metaAaaaRes = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.buildQuery('instagram.com', 'AAAA', 0x4001),
        cf: { country: 'CN' },
      });
      const metaAaaa = dns.parseMessage(new Uint8Array(await metaAaaaRes.arrayBuffer()));
      assert.equal(metaAaaa.rcode, 0);
      assert.equal(metaAaaa.answers.length, 0);

      // META A -> static 57.144.44.34 first + raced 157.240.1.x, polluted 203.0.113.99 stripped, capped to metaMaxIps=4
      const metaARes = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.buildQuery('instagram.com', 'A', 0x4002),
        cf: { country: 'CN' },
      });
      const metaA = dns.parseMessage(new Uint8Array(await metaARes.arrayBuffer()));
      assert.equal(metaA.rcode, 0);
      const metaAddrs = metaA.answers.map((a) => a.rdata.A.addr);
      assert.equal(metaAddrs.length, 4);
      assert.equal(metaAddrs[0], '57.144.44.34');
      assert.ok(metaAddrs.includes('157.240.1.1'));
      assert.ok(!metaAddrs.includes('203.0.113.99'));
      assert.deepEqual(metaAddrs, ['57.144.44.34', '157.240.1.1', '157.240.1.2', '157.240.1.3']);

      // GOOGLE A -> prepends ['142.250.4.100', '142.250.4.101'] ahead of upstream & deduplicates 142.250.4.101
      const googleARes = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.buildQuery('www.google.com', 'A', 0x4003),
        cf: { country: 'CN' },
      });
      const googleA = dns.parseMessage(new Uint8Array(await googleARes.arrayBuffer()));
      assert.equal(googleA.rcode, 0);
      assert.deepEqual(
        googleA.answers.map((a) => a.rdata.A.addr),
        ['142.250.4.100', '142.250.4.101', '142.250.190.78'],
      );
    });

    it('injects cloudflare-ech.com ECH into CF HTTPS(65) RR (or synthesizes if NODATA), clears AD and TC, strips RRSIG(HTTPS), and preserves CNAME', async () => {
      let cfEchFetchCount = 0;

      cfg1Outbound = async (req) => {
        const qMsg = dns.parseMessage(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          cfEchFetchCount++;
          return dnsWireResponse(rewriteWireId(realCaptures['cloudflare-ech.com:65'], qMsg.id));
        }

        if (q.name === 'cf-ech-target.example' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.55.66'], 300)),
          );
        }

        if (q.name === 'cf-ech-target.example' && q.rtype === dns.TYPES.HTTPS) {
          const httpsRec = {
            name: 'cf-ech-target.example.cdn.cloudflare.net',
            rtype: dns.TYPES.HTTPS,
            class: 1,
            ttl: 300,
            rdata: {
              Https: {
                priority: 1,
                target: '.',
                params: [],
              },
            },
          };
          dns.setSvcParam(httpsRec, dns.SVC_PARAMS.ALPN, ['h2']);

          return dnsWireResponse(
            makeDnsAnswerWire(
              qMsg,
              [
                {
                  name: 'cf-ech-target.example',
                  rtype: dns.TYPES.CNAME,
                  class: 1,
                  ttl: 300,
                  rdata: { Cname: { cname: 'cf-ech-target.example.cdn.cloudflare.net' } },
                },
                {
                  name: 'cf-ech-target.example',
                  rtype: dns.TYPES.RRSIG,
                  class: 1,
                  ttl: 300,
                  rdata: makeRrsigRdata(dns.TYPES.CNAME, 'example'),
                },
                httpsRec,
                {
                  name: 'cf-ech-target.example.cdn.cloudflare.net',
                  rtype: dns.TYPES.RRSIG,
                  class: 1,
                  ttl: 300,
                  rdata: makeRrsigRdata(dns.TYPES.HTTPS, 'cloudflare.net'),
                },
              ],
              {
                flags:
                  dns.FLAGS.QR |
                  dns.FLAGS.RD |
                  dns.FLAGS.RA |
                  dns.FLAGS.AD |
                  dns.FLAGS.TC,
              },
            ),
          );
        }

        if (q.name === 'x.com' && q.rtype === dns.TYPES.HTTPS) {
          // Real capture for x.com:65 is NODATA (0 answers, 1 SOA in authority)
          return dnsWireResponse(rewriteWireId(realCaptures['x.com:65'], qMsg.id));
        }

        return new MfResponse('unexpected', { status: 500 });
      };

      // Case 1: Existing CNAME + ServiceMode HTTPS + RRSIG(HTTPS) + AD=1 + TC=1
      const res1 = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.buildQuery('cf-ech-target.example', 'HTTPS', 0x5001),
        cf: { country: 'CN' },
      });
      assert.equal(res1.status, 200);
      const parsed1 = dns.parseMessage(new Uint8Array(await res1.arrayBuffer()));
      assert.equal(parsed1.flags & dns.FLAGS.AD, 0, 'AD flag must be cleared after ECH mutation');
      assert.equal(parsed1.flags & dns.FLAGS.TC, 0, 'TC flag must be cleared');
      assert.equal(cfEchFetchCount, 1);

      const cname1 = parsed1.answers.find((r) => r.rtype === dns.TYPES.CNAME);
      assert.ok(cname1, 'CNAME record must be preserved on CF HTTPS ECH injection');
      assert.equal(cname1.rdata.Cname.cname, 'cf-ech-target.example.cdn.cloudflare.net');

      const rrsigs1 = parsed1.answers.filter((r) => r.rtype === dns.TYPES.RRSIG);
      assert.equal(rrsigs1.length, 1, 'Only RRSIG covering HTTPS must be stripped; RRSIG(CNAME) stays');
      assert.equal(rrsigs1[0].rdata.Rrsig.type_covered, 'CNAME');

      const https1 = parsed1.answers.find((r) => r.rtype === dns.TYPES.HTTPS);
      assert.ok(https1);
      assert.equal(ech.getHttpsEch(https1), CF_ECH_BASE64);

      // Case 2: NODATA upstream HTTPS response (x.com:65) -> synthesizes fresh ServiceMode HTTPS RR using cached CF ECH
      const res2 = await mfCfg1.dispatchFetch('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: dns.buildQuery('x.com', 'HTTPS', 0x5002),
        cf: { country: 'CN' },
      });
      assert.equal(res2.status, 200);
      assert.equal(cfEchFetchCount, 1, 'Subsequent CF HTTPS query should hit fresh cfEchCache');
      const parsed2 = dns.parseMessage(new Uint8Array(await res2.arrayBuffer()));
      assert.equal(parsed2.flags & dns.FLAGS.AD, 0);
      assert.equal(parsed2.flags & dns.FLAGS.TC, 0);
      assert.equal(parsed2.answers.length, 1);
      assert.equal(parsed2.answers[0].name, 'x.com');
      assert.equal(parsed2.answers[0].rtype, dns.TYPES.HTTPS);
      assert.equal(parsed2.answers[0].rdata.Https.priority, 1);
      assert.equal(ech.getHttpsEch(parsed2.answers[0]), CF_ECH_BASE64);
    });
  });
});

// ============================================================================
// Part 2: Pure Dynamic Meta ECH Probing (fetchMetaEch + injectHttpsEch + autoFlow / singleUpstream)
// ============================================================================

describe('Part 2: Pure Dynamic Meta ECH Probing (fetchMetaEch + injectHttpsEch + autoFlow / singleUpstream)', () => {
  function makeUpstreamMetaHttpsFetch() {
    return async (_url, init) => {
      const qMsg = dns.parseMessage(new Uint8Array(init.body));
      const q = qMsg.questions[0];

      // Realistic Meta upstream HTTPS response: CNAME chain + HTTPS RR without ECH + AD=1
      const upstreamHttps = {
        name: 'star-mini.c10r.facebook.com',
        rtype: dns.TYPES.HTTPS,
        class: 1,
        ttl: 60,
        rdata: {
          Https: {
            priority: 1,
            target: '.',
            params: [],
          },
        },
      };
      dns.setSvcParam(upstreamHttps, dns.SVC_PARAMS.ALPN, ['h2']);

      const wire = makeDnsAnswerWire(
        qMsg,
        [
          {
            name: q.name,
            rtype: dns.TYPES.CNAME,
            class: 1,
            ttl: 60,
            rdata: { Cname: { cname: 'star-mini.c10r.facebook.com' } },
          },
          upstreamHttps,
        ],
        { flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA | dns.FLAGS.AD },
      );

      return new Response(wire, {
        status: 200,
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
      });
    };
  }

  function makeCnDohRequest(urlStr, qname, qtype = 'HTTPS', id = 0x6001) {
    const req = new Request(urlStr, {
      method: 'POST',
      headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
      body: dns.buildQuery(qname, qtype, id),
    });
    Object.defineProperty(req, 'cf', { value: { country: 'CN' } });
    return req;
  }

  it('dynamically probes Meta TLS 1.3 via env.__ECH_CONNECT__, validates ECHConfigList, strips CNAME chain into clean ServiceMode HTTPS RR (priority=1, alpn=h2,h3, ech=...), and works inside workerd too', async () => {
    nodeBundle.__resetEchCachesForTests();
    nodeBundle.__resetProbeCacheForTests();

    const origFetch = globalThis.fetch;
    const sockets = [];
    const connectArgs = [];

    try {
      globalThis.fetch = makeUpstreamMetaHttpsFetch();

      const connectFn = (addr, opts) => {
        connectArgs.push({ addr, opts });
        const mock = createMockProbeSocket();
        sockets.push(mock);
        return mock.socket;
      };

      const res = await nodeBundle.worker.fetch(
        makeCnDohRequest('https://superdoh.test/dns-query', 'www.facebook.com', 'HTTPS', 0x6101),
        { __ECH_CONNECT__: connectFn },
      );
      assert.equal(res.status, 200);
      const parsed = dns.parseMessage(new Uint8Array(await res.arrayBuffer()));

      // Verify socket handshake details
      assert.equal(connectArgs.length, 1);
      assert.equal(connectArgs[0].addr.hostname, '57.144.44.128');
      assert.equal(connectArgs[0].addr.port, 443);
      assert.equal(connectArgs[0].opts.secureTransport, 'off');
      assert.equal(connectArgs[0].opts.allowHalfOpen, false);
      assert.equal(sockets[0].clientHello.serverName, 'scontent.xx.fbcdn.net');
      assert.deepEqual(sockets[0].clientHello.alpn, ['h2']);
      assert.equal(sockets[0].closedCount, 1);

      // Verify CNAME stripped and clean ServiceMode HTTPS RR synthesized
      assert.equal(parsed.flags & dns.FLAGS.AD, 0);
      assert.equal(parsed.answers.length, 1, 'Meta CNAME chain must be stripped');
      const httpsRec = parsed.answers[0];
      assert.equal(httpsRec.name, 'www.facebook.com');
      assert.equal(httpsRec.rtype, dns.TYPES.HTTPS);
      assert.equal(httpsRec.ttl, 300);
      assert.equal(httpsRec.rdata.Https.priority, 1);
      assert.equal(httpsRec.rdata.Https.target, '.');

      const rawAlpn = dns.getSvcParam(httpsRec, dns.SVC_PARAMS.ALPN);
      const decodedAlpn = rawAlpn.map((b) => new TextDecoder().decode(Uint8Array.from(b)));
      assert.deepEqual(decodedAlpn, ['h2', 'h3']);

      const injectedEch = ech.getHttpsEch(httpsRec);
      assert.equal(injectedEch, metaFixture.base64);
      const validatedEch = ech.parseEchConfigList(injectedEch);
      assert.equal(validatedEch.configs.length, 10);

      // Also verify inside real workerd (no_nodejs_compat, no_nodejs_compat_v2) via harness worker!
      cfg1Outbound = async (req) => {
        const qMsg = dns.parseMessage(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, [
            {
              name: q.name,
              rtype: dns.TYPES.CNAME,
              class: 1,
              ttl: 60,
              rdata: { Cname: { cname: 'star-mini.c10r.facebook.com' } },
            },
          ]),
        );
      };
      const harness = await mfCfg1.getWorker('harness');
      const wdRes = await harness.fetch('https://harness.test/test-workerd-meta-ech', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          metaBase64: metaFixture.base64,
          certificates: certFixture,
        }),
      });
      const wdPayload = await wdRes.json();
      assert.equal(wdRes.status, 200);
      assert.equal(wdPayload.status, 200);
      assert.equal(wdPayload.connects, 1);
      assert.equal(wdPayload.body.Answer.length, 1);
      assert.equal(wdPayload.body.Answer[0].type, dns.TYPES.HTTPS);
      assert.ok(wdPayload.body.Answer[0].data.includes(`ech=${metaFixture.base64}`));
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('coalesces concurrent Meta HTTPS requests into 1 socket connection, serves subsequent queries from fresh cache, and fails over across probe targets', async () => {
    nodeBundle.__resetEchCachesForTests();
    nodeBundle.__resetProbeCacheForTests();

    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = makeUpstreamMetaHttpsFetch();

      let connectCount = 0;
      const coalescedEnv = {
        __ECH_CONNECT__: () => {
          connectCount++;
          return createMockProbeSocket({ delayMs: 25 }).socket;
        },
      };

      // Fire 5 concurrent requests across autoFlow (/dns-query) and singleUpstream (/google/dns-query)
      const concurrentResponses = await Promise.all([
        nodeBundle.worker.fetch(
          makeCnDohRequest('https://superdoh.test/dns-query', 'www.facebook.com', 'HTTPS', 1),
          coalescedEnv,
        ),
        nodeBundle.worker.fetch(
          makeCnDohRequest('https://superdoh.test/dns-query', 'instagram.com', 'HTTPS', 2),
          coalescedEnv,
        ),
        nodeBundle.worker.fetch(
          makeCnDohRequest('https://superdoh.test/google/dns-query', 'threads.net', 'HTTPS', 3),
          coalescedEnv,
        ),
        nodeBundle.worker.fetch(
          makeCnDohRequest('https://superdoh.test/google/dns-query', 'whatsapp.com', 'HTTPS', 4),
          coalescedEnv,
        ),
        nodeBundle.worker.fetch(
          makeCnDohRequest('https://superdoh.test/dns-query', 'messenger.com', 'HTTPS', 5),
          coalescedEnv,
        ),
      ]);

      assert.equal(connectCount, 1, 'All 5 concurrent Meta ECH probes must coalesce into 1 socket');
      for (const r of concurrentResponses) {
        assert.equal(r.status, 200);
        const msg = dns.parseMessage(new Uint8Array(await r.arrayBuffer()));
        assert.equal(msg.answers.length, 1);
        assert.equal(ech.getHttpsEch(msg.answers[0]), metaFixture.base64);
      }

      // Subsequent query uses fresh cache without invoking __ECH_CONNECT__
      const cachedRes = await nodeBundle.worker.fetch(
        makeCnDohRequest('https://superdoh.test/google/dns-query', 'www.facebook.com', 'HTTPS', 6),
        {
          __ECH_CONNECT__: () => {
            throw new Error('Must not open new socket while Meta ECH cache is fresh');
          },
        },
      );
      assert.equal(cachedRes.status, 200);
      const cachedMsg = dns.parseMessage(new Uint8Array(await cachedRes.arrayBuffer()));
      assert.equal(ech.getHttpsEch(cachedMsg.answers[0]), metaFixture.base64);
      assert.equal(connectCount, 1);

      // Reset cache and verify target failover (target 0 fails -> target 1 succeeds)
      nodeBundle.__resetEchCachesForTests();
      const triedTargets = [];
      const failoverCfg = await nodeBundle.fetchMetaEch({
        __ECH_CONNECT__: (addr) => {
          triedTargets.push(addr.hostname);
          if (addr.hostname === '57.144.44.128') {
            return createMockProbeSocket({ failOpen: true }).socket;
          }
          return createMockProbeSocket().socket;
        },
      });
      assert.deepEqual(triedTargets, ['57.144.44.128', '57.144.44.1']);
      assert.equal(failoverCfg.base64, metaFixture.base64);
      assert.deepEqual(failoverCfg.alpn, ['h2', 'h3']);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('degrades cleanly to the original upstream HTTPS response when all Meta probe targets fail and no stale cache exists', async () => {
    nodeBundle.__resetEchCachesForTests();
    nodeBundle.__resetProbeCacheForTests();

    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = makeUpstreamMetaHttpsFetch();

      let failedAttempts = 0;
      const failingEnv = {
        __ECH_CONNECT__: () => {
          failedAttempts++;
          return createMockProbeSocket({ failOpen: true }).socket;
        },
      };

      // Test both autoFlow (/dns-query) and singleUpstream (/google/dns-query)
      for (const endpoint of [
        'https://superdoh.test/dns-query',
        'https://superdoh.test/google/dns-query',
      ]) {
        failedAttempts = 0;
        const res = await nodeBundle.worker.fetch(
          makeCnDohRequest(endpoint, 'www.facebook.com', 'HTTPS', 0x7700),
          failingEnv,
        );
        assert.equal(res.status, 200);
        assert.equal(failedAttempts, 3, 'Should attempt all 3 META_ECH_PROBE_TARGETS');

        const parsed = dns.parseMessage(new Uint8Array(await res.arrayBuffer()));
        assert.equal(parsed.rcode, 0);
        assert.equal(parsed.answers.length, 2, 'Original CNAME + HTTPS RR must be preserved on fallback');
        assert.equal(parsed.answers[0].rtype, dns.TYPES.CNAME);
        assert.equal(parsed.answers[0].rdata.Cname.cname, 'star-mini.c10r.facebook.com');
        assert.equal(parsed.answers[1].rtype, dns.TYPES.HTTPS);
        assert.equal(ech.getHttpsEch(parsed.answers[1]), undefined);
      }
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('serves stale-while-error Meta ECH cache within 1h TTL when live TLS probing fails after fresh TTL expires', async () => {
    nodeBundle.__resetEchCachesForTests();
    const origNow = Date.now;
    let fakeNow = 1_700_000_000_000;
    try {
      Date.now = () => fakeNow;
      const fresh = await nodeBundle.fetchMetaEch({
        __ECH_CONNECT__: () => createMockProbeSocket().socket,
      });
      assert.equal(fresh.base64, metaFixture.base64);
      assert.equal(fresh.stale, undefined);

      // Advance past FRESH_TTL_MS (10m) but within STALE_TTL_MS (1h)
      fakeNow += 600_001;
      const stale = await nodeBundle.fetchMetaEch({
        __ECH_CONNECT__: () => createMockProbeSocket({ failOpen: true }).socket,
      });
      assert.equal(stale.base64, metaFixture.base64);
      assert.equal(stale.stale, true);

      // Advance past STALE_TTL_MS (1h) -> returns null when probe fails
      fakeNow += 3_600_001;
      const expired = await nodeBundle.fetchMetaEch({
        __ECH_CONNECT__: () => createMockProbeSocket({ failOpen: true }).socket,
      });
      assert.equal(expired, null);
    } finally {
      Date.now = origNow;
      nodeBundle.__resetEchCachesForTests();
    }
  });
});

// ============================================================================
// Part 3: Core Worker Unit Tests (cidr, cdn, camouflage, ech edge cases)
// ============================================================================

describe('Part 3: Core Worker Module Unit Edge Cases (cidr, cdn, camouflage, ech)', () => {
  it('compiles, merges, and searches IPv4 & IPv6 CIDRs in O(log N) via createCidrMatcher', () => {
    const matcher = nodeBundle.createCidrMatcher([
      '10.0.0.0/25',
      '10.0.0.128/25', // merges with 10.0.0.0/25 into [10.0.0.0, 10.0.0.255]
      '192.168.1.10/32',
      '2001:db8::/33',
      '2001:db8:8000::/33', // merges into 2001:db8::/32
    ]);

    assert.equal(matcher.compiled.v4.length, 4); // 2 merged pairs
    assert.equal(matcher.compiled.v6.length, 1); // 1 merged IPv6 interval

    assert.equal(matcher.has('10.0.0.0'), true);
    assert.equal(matcher.has('10.0.0.255'), true);
    assert.equal(matcher.has('10.0.1.0'), false);
    assert.equal(matcher.hasBytes([192, 168, 1, 10]), true);
    assert.equal(matcher.hasBytes([192, 168, 1, 11]), false);
    assert.equal(matcher.has('2001:db8:ffff::1'), true);
    assert.equal(matcher.has('2001:db9::1'), false);
    assert.equal(matcher.has('999.1.1.1'), false);
    assert.equal(matcher.has(''), false);
  });

  it('normalizes camouflage entrance paths, validates CUSTOM_* upstreams, and handles injectHttpsEch edge cases', () => {
    assert.equal(nodeBundle.normalizeEntrance('secret-gate'), '/secret-gate');
    assert.equal(nodeBundle.normalizeEntrance('/nested/gate///'), '/nested/gate');
    assert.equal(nodeBundle.normalizeEntrance('/'), '');
    assert.equal(nodeBundle.normalizeEntrance(''), '');

    assert.equal(
      nodeBundle.resolveCamouflage({ ENTRANCE: 'gate', PROXY: '' }).enabled,
      false,
    );
    assert.equal(
      nodeBundle.resolveCamouflage({ ENTRANCE: '', PROXY: 'https://example.com' }).enabled,
      false,
    );

    const merged = nodeBundle.mergeUpstreams({
      CUSTOM_VALID_1: 'https://valid.doh.test/dns-query',
      CUSTOM_INSECURE: 'http://insecure.doh.test/dns-query',
      CUSTOM_1BADNAME: 'https://badname.doh.test/dns-query',
    });
    assert.ok(merged.validProviders.has('valid_1'));
    assert.ok(!merged.validProviders.has('insecure'));
    assert.ok(!merged.validProviders.has('1badname'));

    // injectHttpsEch: rcode !== 0 returns rcode_not_noerror unchanged; AliasMode (priority=0) synthesizes ServiceMode
    const qWire = dns.buildQuery('alias-only.example', 'HTTPS', 0x9999);
    const qMsg = dns.parseMessage(qWire);
    const nxWire = makeDnsAnswerWire(qMsg, [], { rcode: 3 });
    const nxRes = nodeBundle.injectHttpsEch(nxWire, qMsg, qWire, 'CF', {
      base64: CF_ECH_BASE64,
      alpn: ['h2'],
    });
    assert.equal(nxRes.changed, false);
    assert.equal(nxRes.status, 'rcode_not_noerror');

    const aliasWire = makeDnsAnswerWire(qMsg, [
      {
        name: 'alias-only.example',
        rtype: dns.TYPES.HTTPS,
        class: 1,
        ttl: 60,
        rdata: { Https: { priority: 0, target: 'cdn.example.net', params: [] } },
      },
    ]);
    const aliasRes = nodeBundle.injectHttpsEch(aliasWire, qMsg, qWire, 'CF', {
      base64: CF_ECH_BASE64,
      alpn: ['h2', 'h3'],
    });
    assert.equal(aliasRes.changed, true);
    assert.equal(aliasRes.status, 'built');
    const builtMsg = dns.parseMessage(aliasRes.wire);
    assert.equal(builtMsg.answers.length, 1);
    assert.equal(builtMsg.answers[0].rdata.Https.priority, 1);
    assert.equal(ech.getHttpsEch(builtMsg.answers[0]), CF_ECH_BASE64);
  });
});
