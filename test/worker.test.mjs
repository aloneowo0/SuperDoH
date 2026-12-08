import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';
import * as tcp from '@superdoh/dns/tcp';

import { decode, makeFlight, readClientHello } from '../packages/ech-probe/test/support.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(REPO_ROOT, 'public');
const ENTRANCE = '/aloneowo';

const require = createRequire(path.join(REPO_ROOT, 'package.json'));
const { Miniflare, Response: MfResponse } = require('miniflare');

const realCaptures = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'packages/dns/test/fixtures/real-dns.json'), 'utf8'),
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

const ALT_CF_ECH_BASE64 = (() => {
  const raw = decode(CF_ECH_BASE64);
  const copy = new Uint8Array(raw);
  // Flip ECHConfig.config_id (byte 6 of single-entry ECHConfigList)
  copy[6] = copy[6] ^ 0x55;
  return ech.parseEchConfigList(copy).base64;
})();

const RAW_META_ECH = decode(metaFixture.base64);

const FBCDN_ONLY_ECH_BYTES = (() => {
  const entryLen = (RAW_META_ECH[4] << 8) | RAW_META_ECH[5];
  const total = 4 + entryLen;
  const out = new Uint8Array(2 + total);
  out[0] = (total >>> 8) & 0xff;
  out[1] = total & 0xff;
  out.set(RAW_META_ECH.subarray(2, 2 + total), 2);
  const parsed = ech.parseEchConfigList(out);
  assert.equal(parsed.configs.length, 1);
  assert.equal(parsed.configs[0].publicName, 'scontent.xx.fbcdn.net');
  return parsed.bytes;
})();

const ALT_META_ECH_BYTES = (() => {
  // Locate the ech-public.atmeta.com entry in RAW_META_ECH and flip its config_id byte.
  let offset = 2;
  const parsed = ech.parseEchConfigList(RAW_META_ECH);
  for (let i = 0; i < parsed.configs.length; i++) {
    const entryLen = (RAW_META_ECH[offset + 2] << 8) | RAW_META_ECH[offset + 3];
    const nextOffset = offset + 4 + entryLen;
    if (parsed.configs[i].known && parsed.configs[i].publicName === 'ech-public.atmeta.com') {
      const total = 4 + entryLen;
      const out = new Uint8Array(2 + total);
      out[0] = (total >>> 8) & 0xff;
      out[1] = total & 0xff;
      out.set(RAW_META_ECH.subarray(offset, nextOffset), 2);
      // ECHConfig.contents starts at offset+4; config_id is byte 2 of contents (after version+len+kem_id=2 bytes? Wait: draft/RFC9849 contents: key_config.config_id is first byte of HpkeKeyConfig)
      out[2 + 4] = out[2 + 4] ^ 0x33;
      const reparsed = ech.parseEchConfigList(out);
      assert.equal(reparsed.configs.length, 1);
      assert.equal(reparsed.configs[0].publicName, 'ech-public.atmeta.com');
      return reparsed.bytes;
    }
    offset = nextOffset;
  }
  throw new Error('ech-public.atmeta.com entry not found in meta.json');
})();

function makeSingleEntryEchConfigListBytes(publicName, configIdXor = 0) {
  const base = ech.parseEchConfigList(CF_ECH_BASE64).configs[0];
  assert.ok(base.known);
  const nameBytes = new TextEncoder().encode(publicName);
  const pubLen = base.publicKey.length;
  const suitesLen = base.cipherSuites.length * 4;
  const contentsLen = 1 + 2 + 2 + pubLen + 2 + suitesLen + 1 + 1 + nameBytes.length + 2;
  const out = new Uint8Array(2 + 4 + contentsLen);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, 4 + contentsLen);
  dv.setUint16(2, 0xfe0d);
  dv.setUint16(4, contentsLen);
  let pos = 6;
  out[pos++] = (base.configId ^ configIdXor) & 0xff;
  dv.setUint16(pos, base.kemId);
  pos += 2;
  dv.setUint16(pos, pubLen);
  pos += 2;
  out.set(base.publicKey, pos);
  pos += pubLen;
  dv.setUint16(pos, suitesLen);
  pos += 2;
  for (const s of base.cipherSuites) {
    dv.setUint16(pos, s.kdfId);
    dv.setUint16(pos + 2, s.aeadId);
    pos += 4;
  }
  out[pos++] = base.maximumNameLength;
  out[pos++] = nameBytes.length;
  out.set(nameBytes, pos);
  pos += nameBytes.length;
  dv.setUint16(pos, 0);
  const parsed = ech.parseEchConfigList(out);
  assert.equal(parsed.configs.length, 1);
  assert.equal(parsed.configs[0].publicName, publicName);
  return parsed.bytes;
}

const VRC_ECH_BYTES = makeSingleEntryEchConfigListBytes('vercel-ech.com');
const VRC_ECH_BASE64 = ech.parseEchConfigList(VRC_ECH_BYTES).base64;
const ALT_VRC_ECH_BYTES = makeSingleEntryEchConfigListBytes('vercel-ech.com', 0x44);
const ALT_VRC_ECH_BASE64 = ech.parseEchConfigList(ALT_VRC_ECH_BYTES).base64;
const SPOOFED_VRC_ECH_BYTES = makeSingleEntryEchConfigListBytes('evil-ech.example');
const MIXED_VRC_ECH_BYTES = (() => {
  const e1 = SPOOFED_VRC_ECH_BYTES.subarray(2);
  const e2 = VRC_ECH_BYTES.subarray(2);
  const out = new Uint8Array(2 + e1.length + e2.length);
  new DataView(out.buffer).setUint16(0, e1.length + e2.length);
  out.set(e1, 2);
  out.set(e2, 2 + e1.length);
  const parsed = ech.parseEchConfigList(out);
  assert.equal(parsed.configs.length, 2);
  assert.equal(parsed.configs[0].publicName, 'evil-ech.example');
  assert.equal(parsed.configs[1].publicName, 'vercel-ech.com');
  return parsed.bytes;
})();

const WORKERD_MODULE_RULES = [
  { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
  { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
];

const STATIC_ASSETS_CONFIG = {
  directory: PUBLIC_DIR,
  binding: 'ASSETS',
  routerConfig: {
    has_user_worker: true,
    invoke_user_worker_ahead_of_assets: false,
  },
  assetConfig: {
    html_handling: 'auto-trailing-slash',
    not_found_handling: '404-page',
  },
};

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

function makeSoaRecord(zone = 'example.com', ttl = 300, minimum = 300) {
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
        minimum,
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

function makeServiceHttpsRecord(name, opts = {}) {
  const rec = {
    name,
    rtype: dns.TYPES.HTTPS,
    class: 1,
    ttl: opts.ttl ?? 120,
    rdata: {
      Https: {
        priority: opts.priority ?? 1,
        target: opts.target ?? '.',
        params: [],
      },
    },
  };
  if (opts.mandatory) dns.svcb.setParam(rec, dns.SVC_PARAMS.MANDATORY, opts.mandatory);
  if (opts.alpn) dns.svcb.setParam(rec, dns.SVC_PARAMS.ALPN, opts.alpn);
  if (opts.noDefaultAlpn) dns.svcb.setParam(rec, dns.SVC_PARAMS.NO_DEFAULT_ALPN, null);
  if (opts.ipv4hint) dns.svcb.setParam(rec, dns.SVC_PARAMS.IPV4HINT, opts.ipv4hint);
  if (opts.ipv6hint) dns.svcb.setParam(rec, dns.SVC_PARAMS.IPV6HINT, opts.ipv6hint);
  if (opts.ech) ech.setHttpsEch(rec, opts.ech);
  return rec;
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

function rewriteWireId(base64Wire, id, ttlOverride = null) {
  const bytes = new Uint8Array(Buffer.from(base64Wire, 'base64'));
  if (ttlOverride !== null) {
    const msg = dns.parse(bytes);
    msg.id = id;
    for (const rr of msg.answers) {
      rr.ttl = ttlOverride;
    }
    return dns.encode(msg);
  }
  new DataView(bytes.buffer, bytes.byteOffset, 2).setUint16(0, id);
  return bytes;
}

function makeCfEchHttpsWire(queryMsg, echBase64, ttl = 600) {
  const rec = makeServiceHttpsRecord('cloudflare-ech.com', {
    ttl,
    alpn: ['h2'],
    ech: echBase64,
  });
  return makeDnsAnswerWire(queryMsg, [rec]);
}

let tmpDir = '';
let prodBundlePath = '';
let wrapperBundlePath = '';

let mfProd = null;
let prodOutbound = async () => new MfResponse('unexpected prod outbound', { status: 500 });

const activeMiniflares = new Set();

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

async function createTrackedMiniflare(opts) {
  const mf = new Miniflare(opts);
  activeMiniflares.add(mf);
  try {
    await mf.ready;
    return mf;
  } catch (err) {
    activeMiniflares.delete(mf);
    await mf.dispose().catch(() => {});
    throw err;
  }
}

async function disposeTrackedMiniflare(mf) {
  if (!mf) return;
  activeMiniflares.delete(mf);
  await mf.dispose();
}

async function postDohWire(mf, wire, opts = {}) {
  const pathname = opts.entrance ?? ENTRANCE;
  const headers = {
    'Content-Type': doh.DNS_MEDIA_TYPE,
    ...(opts.headers ?? {}),
  };
  return mf.dispatchFetch(`https://superdoh.test${pathname}`, {
    method: 'POST',
    headers,
    body: wire,
    ...(opts.cf ? { cf: opts.cf } : {}),
  });
}

async function getDohWire(mf, wire, opts = {}) {
  const pathname = opts.entrance ?? ENTRANCE;
  const b64 = doh.encodeDnsBase64Url(wire);
  return mf.dispatchFetch(`https://superdoh.test${pathname}?dns=${b64}`, {
    method: opts.method ?? 'GET',
    headers: opts.headers ?? {},
    ...(opts.cf ? { cf: opts.cf } : {}),
  });
}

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

    prodBundlePath = path.join(tmpDir, 'worker-prod.js');
    const wrapperEntryPath = path.join(tmpDir, 'worker-wrapper-entry.ts');
    wrapperBundlePath = path.join(tmpDir, 'worker-wrapper.js');

    const srcFsPath = (rel) => path.join(REPO_ROOT, 'src', rel).replaceAll('\\', '/');
    const supportFsPath = path
      .join(REPO_ROOT, 'packages/ech-probe/test/support.mjs')
      .replaceAll('\\', '/');

    fs.writeFileSync(
      wrapperEntryPath,
      `import { createWorkerHandler } from ${JSON.stringify(srcFsPath('index.ts'))};
import { DEFAULT_CONFIG } from ${JSON.stringify(srcFsPath('config.ts'))};
import { matchCompiledBytes } from ${JSON.stringify(srcFsPath('cidr.ts'))};
import { VRC_CIDRS } from ${JSON.stringify(srcFsPath('data/cidrs.ts'))};
import * as dns from '@superdoh/dns';
import { createTcpFramer, frameTcpMessage } from '@superdoh/dns/tcp';
import { decode, makeFlight, readClientHello } from ${JSON.stringify(supportFsPath)};

const rawMetaEch = decode(${JSON.stringify(metaFixture.base64)});
const fbcdnOnlyEch = ${JSON.stringify(Array.from(FBCDN_ONLY_ECH_BYTES))};
const altMetaEch = ${JSON.stringify(Array.from(ALT_META_ECH_BYTES))};
const vrcEchBytes = Uint8Array.from(${JSON.stringify(Array.from(VRC_ECH_BYTES))});
const altVrcEchBytes = Uint8Array.from(${JSON.stringify(Array.from(ALT_VRC_ECH_BYTES))});
const spoofedVrcEchBytes = Uint8Array.from(${JSON.stringify(Array.from(SPOOFED_VRC_ECH_BYTES))});
const mixedVrcEchBytes = Uint8Array.from(${JSON.stringify(Array.from(MIXED_VRC_ECH_BYTES))});
const metaCerts = ${JSON.stringify(certFixture)};

const realDateNow = Date.now.bind(Date);
let clockOffsetMs = 0;
Date.now = () => realDateNow() + clockOffsetMs;

const realConsoleLog = console.log.bind(console);
const capturedLogs: string[] = [];
console.log = (...args: unknown[]) => {
  const line = args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
  capturedLogs.push(line);
  if (capturedLogs.length > 200) capturedLogs.shift();
};

let workerInvocations = 0;
let echProbeCalls = 0;
let vrcProbeSeq = 0;
let echProbeTargets: Array<{ hostname: string; serverName: string; alpn: string[] }> = [];
let metaMode: 'normal' | 'fbcdn-only' | 'fail-first-then-normal' | 'fail-all' | 'alt' | 'slow-normal' = 'normal';
let metaProbeDelayMs = 0;
let vrcMode: 'normal' | 'spoofed-only' | 'fail-first-then-normal' | 'mixed' | 'fail-all' | 'alt' = 'normal';
let vrcProbeDelayMs = 0;
let dnsConnectCalls: Array<{ hostname: string; port: number; secureTransport: string }> = [];
let metaPipelineWriteCalls = 0;
let metaPipelineWrittenFrames: Array<{ id: number; name: string; rtype: number; ecs: string | null }> = [];
let metaPipelineSocketClosed = false;
const fetchAborts: Array<{ host: string; aborted: boolean }> = [];
const pendingWaitUntils: Promise<unknown>[] = [];

const realFetch = globalThis.fetch.bind(globalThis);
globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
  try {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const host = new URL(rawUrl).hostname;
    if (host === 'dns.google' || host === 'dns12.quad9.net') {
      const rec = { host, aborted: Boolean(init?.signal?.aborted) };
      fetchAborts.push(rec);
      init?.signal?.addEventListener('abort', () => {
        rec.aborted = true;
      }, { once: true });
    }
  } catch {
    // Ignore non-HTTP URLs.
  }
  return realFetch(input, init);
}) as typeof fetch;

function makeEchSocket(hostname: string, echBytes: Uint8Array, delayMs = 0, failOpen = false) {
  let ctrlRef: ReadableStreamDefaultController<Uint8Array>;
  let seen = false;
  const readable = new ReadableStream<Uint8Array>({
    start(c) { ctrlRef = c; },
  });
  const writable = new WritableStream<Uint8Array>({
    async write(chunk) {
      if (seen) return;
      seen = true;
      const ch = readClientHello(chunk);
      echProbeTargets.push({ hostname, serverName: ch.serverName, alpn: [...ch.alpn] });
      if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
      const flight = await makeFlight(ch, echBytes, { certificates: metaCerts });
      ctrlRef.enqueue(flight.wire);
      ctrlRef.close();
    },
  });
  const opened = failOpen ? Promise.reject(new Error('mock connect refused')) : Promise.resolve();
  void opened.catch(() => {});
  return {
    opened,
    closed: Promise.resolve(),
    readable,
    writable,
    close() { return Promise.resolve(); },
  };
}

function testEchConnect(target: { hostname: string; port: number }) {
  echProbeCalls++;
  const parsedIp = dns.ip.parseBytes(target.hostname);
  const isVrcTarget = parsedIp !== null && matchCompiledBytes(parsedIp, VRC_CIDRS);
  if (isVrcTarget) {
    vrcProbeSeq++;
    if (vrcMode === 'fail-all') {
      return makeEchSocket(target.hostname, vrcEchBytes, 0, true);
    }
    if (vrcMode === 'spoofed-only') {
      return makeEchSocket(target.hostname, spoofedVrcEchBytes, vrcProbeDelayMs, false);
    }
    if (vrcMode === 'fail-first-then-normal') {
      if (vrcProbeSeq === 1) {
        return makeEchSocket(target.hostname, spoofedVrcEchBytes, 0, false);
      }
      return makeEchSocket(target.hostname, mixedVrcEchBytes, vrcProbeDelayMs, false);
    }
    if (vrcMode === 'mixed') {
      return makeEchSocket(target.hostname, mixedVrcEchBytes, vrcProbeDelayMs, false);
    }
    if (vrcMode === 'alt') {
      return makeEchSocket(target.hostname, altVrcEchBytes, vrcProbeDelayMs, false);
    }
    return makeEchSocket(target.hostname, vrcEchBytes, vrcProbeDelayMs, false);
  }
  if (metaMode === 'fail-all') {
    return makeEchSocket(target.hostname, rawMetaEch, 0, true);
  }
  if (metaMode === 'fbcdn-only') {
    return makeEchSocket(target.hostname, Uint8Array.from(fbcdnOnlyEch), metaProbeDelayMs, false);
  }
  if (metaMode === 'fail-first-then-normal') {
    if (echProbeCalls === 1) {
      return makeEchSocket(target.hostname, Uint8Array.from(fbcdnOnlyEch), 0, false);
    }
    return makeEchSocket(target.hostname, rawMetaEch, metaProbeDelayMs, false);
  }
  if (metaMode === 'alt') {
    return makeEchSocket(target.hostname, Uint8Array.from(altMetaEch), metaProbeDelayMs, false);
  }
  if (metaMode === 'slow-normal') {
    return makeEchSocket(target.hostname, rawMetaEch, 60, false);
  }
  return makeEchSocket(target.hostname, rawMetaEch, metaProbeDelayMs, false);
}

function makeOfflineDnsConnect() {
  return (target: { hostname: string; port: number }, opts?: { secureTransport?: 'on' | 'off' }) => {
    dnsConnectCalls.push({
      hostname: target.hostname,
      port: target.port,
      secureTransport: opts?.secureTransport ?? 'off',
    });
    const opened = Promise.reject(new Error('offline mock dns socket'));
    void opened.catch(() => {});
    return {
      opened,
      closed: Promise.resolve(),
      readable: new ReadableStream<Uint8Array>({ start(c) { c.close(); } }),
      writable: new WritableStream<Uint8Array>({ write() {} }),
      close: () => Promise.resolve(),
    };
  };
}

function makeMetaPipelineMockConnect() {
  const v4BySubnet: Record<string, string> = {
    '218.102.0.0': '57.144.188.34',
    '168.126.63.0': '57.145.20.34',
    '210.130.1.0': '57.144.248.34',
    '208.67.222.0': '57.144.96.34',
  };
  const v6BySubnet: Record<string, string> = {
    '218.102.0.0': '2a03:2880:f35e:22:face:b00c:0:4420',
    '168.126.63.0': '2a03:2880:f37c:22:face:b00c:0:4420',
    '210.130.1.0': '2a03:2880:f38c:22:face:b00c:0:4420',
    '208.67.222.0': '2a03:2880:f38a:22:face:b00c:0:4420',
  };

  return (target: { hostname: string; port: number }, opts?: { secureTransport?: 'on' | 'off' }) => {
    dnsConnectCalls.push({
      hostname: target.hostname,
      port: target.port,
      secureTransport: opts?.secureTransport ?? 'off',
    });
    metaPipelineSocketClosed = false;
    let rCtrl: ReadableStreamDefaultController<Uint8Array>;
    const framer = createTcpFramer();
    return {
      opened: Promise.resolve(),
      closed: Promise.resolve(),
      readable: new ReadableStream<Uint8Array>({ start(c) { rCtrl = c; } }),
      writable: new WritableStream<Uint8Array>({
        write(chunk) {
          metaPipelineWriteCalls++;
          const frames = framer.push(chunk);
          const respFrames: Uint8Array[] = [];
          for (const unframed of frames) {
            const qMsg = dns.parse(unframed);
            const q = qMsg.questions[0]!;
            const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? null;
            metaPipelineWrittenFrames.push({
              id: qMsg.id,
              name: q.name,
              rtype: q.rtype,
              ecs: ecsAddr,
            });
            const isFna = q.name.endsWith('.fna.fbcdn.net');
            if (q.rtype === dns.TYPES.A) {
              const addr = isFna ? '219.76.57.17' : (v4BySubnet[ecsAddr ?? ''] ?? '57.144.44.1');
              const ipBytes = Uint8Array.from(addr.split('.').map(Number));
              respFrames.push(
                frameTcpMessage(
                  dns.reply.ips(qMsg, [ipBytes], { rtype: dns.TYPES.A, ttl: 300, rcode: 0 }),
                ),
              );
            } else {
              const addr = isFna ? '2400:8900::17' : (v6BySubnet[ecsAddr ?? ''] ?? '2a03:2880:f35e:22:face:b00c:0:4420');
              const ipBytes = dns.ip.parseBytes(addr)!;
              respFrames.push(
                frameTcpMessage(
                  dns.reply.ips(qMsg, [ipBytes], { rtype: dns.TYPES.AAAA, ttl: 300, rcode: 0 }),
                ),
              );
            }
          }

          if (respFrames.length === 0) return;
          const order =
            respFrames.length === 8
              ? [7, 2, 5, 0, 6, 1, 4, 3]
              : respFrames.map((_, idx) => respFrames.length - 1 - idx);
          const ordered = order.map((idx) => respFrames[idx]!);
          const total = ordered.reduce((acc, b) => acc + b.byteLength, 0);
          const combined = new Uint8Array(total);
          let off = 0;
          for (const b of ordered) {
            combined.set(b, off);
            off += b.byteLength;
          }

          // Split 1-byte TCP header, mid-frame, and coalesced multi-frame chunks, keeping stream open.
          const c1 = combined.subarray(0, 1);
          const c2 = combined.subarray(1, Math.min(25, combined.byteLength));
          const mid = Math.min(combined.byteLength, Math.max(25, Math.floor(combined.byteLength / 2)));
          const c3 = combined.subarray(Math.min(25, combined.byteLength), mid);
          const c4 = combined.subarray(mid);
          setTimeout(() => {
            try { rCtrl.enqueue(c1); } catch {}
            setTimeout(() => {
              try {
                if (c2.byteLength > 0) rCtrl.enqueue(c2);
                if (c3.byteLength > 0) rCtrl.enqueue(c3);
              } catch {}
              setTimeout(() => {
                try {
                  if (c4.byteLength > 0) rCtrl.enqueue(c4);
                } catch {}
              }, 5);
            }, 5);
          }, 5);
        },
      }),
      close: () => {
        metaPipelineSocketClosed = true;
        return Promise.resolve();
      },
    };
  };
}

function makeDotMockConnect() {
  return (target: { hostname: string; port: number }, opts?: { secureTransport?: 'on' | 'off' }) => {
    dnsConnectCalls.push({
      hostname: target.hostname,
      port: target.port,
      secureTransport: opts?.secureTransport ?? 'off',
    });
    if (target.hostname === 'primary.dot.test') {
      return {
        opened: Promise.resolve(),
        closed: Promise.resolve(),
        readable: new ReadableStream({ start(c) { c.close(); } }),
        writable: new WritableStream({ write() {} }),
        close: () => Promise.resolve(),
      };
    }
    let rCtrl: ReadableStreamDefaultController<Uint8Array>;
    const framer = createTcpFramer();
    return {
      opened: Promise.resolve(),
      closed: Promise.resolve(),
      readable: new ReadableStream({ start(c) { rCtrl = c; } }),
      writable: new WritableStream({
        write(chunk) {
          const frames = framer.push(chunk);
          for (const unframed of frames) {
            const qMsg = dns.parse(unframed);
            const ans = dns.reply.ips(qMsg, [Uint8Array.from([149, 112, 112, 11])], {
              rtype: dns.TYPES.A,
              ttl: 120,
              rcode: 0,
            });
            rCtrl.enqueue(frameTcpMessage(ans));
          }
        },
      }),
      close: () => Promise.resolve(),
    };
  };
}

const handlerCache = new Map<string, ExportedHandler<Record<string, unknown>>>();

function getHandlerForEnv(env: Record<string, unknown>) {
  const mode = typeof env.__TEST_CONFIG_MODE__ === 'string' ? env.__TEST_CONFIG_MODE__ : 'default';
  let h = handlerCache.get(mode);
  if (h) return h;

  let cfg = DEFAULT_CONFIG;
  if (mode === 'plaintext-fallback') {
    cfg = { ...DEFAULT_CONFIG, allowPlaintextFallback: true };
  } else if (mode === 'meta-preferred') {
    cfg = {
      ...DEFAULT_CONFIG,
      preferredDomains: {
        ...DEFAULT_CONFIG.preferredDomains,
        meta: 'meta.pref.example',
      },
    };
  } else if (mode === 'fast-timeout') {
    cfg = {
      ...DEFAULT_CONFIG,
      upstreams: {
        ...DEFAULT_CONFIG.upstreams,
        hardTimeoutMs: 120,
      },
    };
  } else if (mode === 'tcp' && typeof env.__TCP_PRIMARY__ === 'string' && typeof env.__TCP_FALLBACK__ === 'string') {
    return createWorkerHandler({
      ...DEFAULT_CONFIG,
      upstreams: {
        primary: { name: 'tcp-primary', url: env.__TCP_PRIMARY__ },
        fallback: { name: 'tcp-fallback', url: env.__TCP_FALLBACK__ },
        primaryGraceMs: 10,
        hardTimeoutMs: 500,
      },
    });
  } else if (mode === 'dot') {
    cfg = {
      ...DEFAULT_CONFIG,
      upstreams: {
        primary: { name: 'dot-primary', url: 'tls://primary.dot.test' },
        fallback: { name: 'dot-fallback', url: 'dot://fallback.dot.test:853' },
        primaryGraceMs: 10,
        hardTimeoutMs: 500,
      },
    };
  } else if (mode === 'meta-many-ecs') {
    cfg = {
      ...DEFAULT_CONFIG,
      metaEcsGroups: [
        { label: 'jp-iij', subnet: '210.130.1.0', v4: true, v6: true },
        { label: 'kr-kt', subnet: '168.126.63.0', v4: true, v6: true },
        { label: 'hk-hkt', subnet: '218.102.0.0', v4: true, v6: true },
        { label: 'us-sjc', subnet: '208.67.222.0', v4: true, v6: true },
        { label: 'us-nyc', subnet: '24.104.150.0', v4: true, v6: true },
        { label: 'de-fra', subnet: '80.150.6.0', v4: true, v6: true },
        { label: 'sg-sin', subnet: '202.166.0.0', v4: true, v6: true },
        { label: 'tw-cht', subnet: '168.95.1.0', v4: true, v6: true },
        { label: 'uk-lon', subnet: '194.168.4.0', v4: true, v6: true },
        { label: 'au-syd', subnet: '203.12.160.0', v4: true, v6: true },
      ],
    };
  } else if (mode === 'meta-hk-us-only') {
    cfg = {
      ...DEFAULT_CONFIG,
      metaEcsGroups: [
        { label: 'hk-hkt', subnet: '218.102.0.0', v4: true, v6: true },
        { label: 'us-sjc', subnet: '208.67.222.0', v4: true, v6: true },
      ],
    };
  }

  h = createWorkerHandler(cfg);
  handlerCache.set(mode, h);
  return h;
}

export default {
  async fetch(request: Request, env: Record<string, unknown>, ctx: ExecutionContext) {
    const url = new URL(request.url);

    if (url.pathname === '/__spy_stats__') {
      await Promise.allSettled(pendingWaitUntils.splice(0));
      return Response.json({
        workerInvocations,
        echProbeCalls,
        echProbeTargets,
        clockOffsetMs,
        dnsConnectCalls,
        metaPipelineWriteCalls,
        metaPipelineWrittenFrames,
        metaPipelineSocketClosed,
        fetchAborts,
      });
    }

    if (url.pathname === '/__spy_flush__') {
      await Promise.allSettled(pendingWaitUntils.splice(0));
      return Response.json({ ok: true });
    }

    if (url.pathname === '/__spy_logs__') {
      const copy = capturedLogs.splice(0);
      return Response.json({ logs: copy });
    }

    if (url.pathname === '/__spy_clock__') {
      const body = (await request.json()) as { offsetMs?: number; resetStats?: boolean };
      if (typeof body.offsetMs === 'number') {
        clockOffsetMs = body.offsetMs;
      }
      if (body.resetStats) {
        workerInvocations = 0;
        echProbeCalls = 0;
        vrcProbeSeq = 0;
        echProbeTargets = [];
        dnsConnectCalls = [];
        metaPipelineWriteCalls = 0;
        metaPipelineWrittenFrames = [];
        metaPipelineSocketClosed = false;
        fetchAborts.length = 0;
      }
      return Response.json({ clockOffsetMs });
    }

    if (url.pathname === '/__spy_meta_mode__') {
      const body = (await request.json()) as { mode?: typeof metaMode; delayMs?: number };
      if (body.mode) metaMode = body.mode;
      if (typeof body.delayMs === 'number') metaProbeDelayMs = body.delayMs;
      return Response.json({ metaMode, metaProbeDelayMs });
    }

    if (url.pathname === '/__spy_vrc_mode__') {
      const body = (await request.json()) as { mode?: typeof vrcMode; delayMs?: number };
      if (body.mode) {
        vrcMode = body.mode;
        vrcProbeSeq = 0;
      }
      if (typeof body.delayMs === 'number') vrcProbeDelayMs = body.delayMs;
      return Response.json({ vrcMode, vrcProbeDelayMs });
    }

    if (url.pathname === '/__spy_oversized_get_dns__') {
      const bigB64 = 'A'.repeat(87384);
      const req = new Request('https://superdoh.test/aloneowo?dns=' + bigB64, {
        method: 'GET',
        headers: { Accept: 'application/dns-message' },
      });
      return getHandlerForEnv(env).fetch!(req, env, ctx);
    }

    workerInvocations++;

    const wrappedCtx: ExecutionContext = {
      waitUntil(promise: Promise<unknown>) {
        pendingWaitUntils.push(promise);
        ctx.waitUntil(promise);
      },
      passThroughOnException() {
        ctx.passThroughOnException();
      },
      props: (ctx as unknown as { props?: unknown }).props ?? {},
    };

    const countryHeader = request.headers.get('X-Test-Country');
    const effectiveReq = countryHeader
      ? (() => {
          const clone = new Request(request);
          Object.defineProperty(clone, 'cf', { value: { country: countryHeader } });
          return clone;
        })()
      : request;

    const effectiveEnv = {
      ...env,
      ...(env.__TEST_USE_ECH_MOCK__ ? { __ECH_CONNECT__: testEchConnect } : {}),
      ...(env.__TEST_CONFIG_MODE__ === 'dot'
        ? { __DNS_CONNECT__: makeDotMockConnect() }
        : env.__TEST_CONFIG_MODE__ === 'meta-pipeline'
          ? { __DNS_CONNECT__: makeMetaPipelineMockConnect() }
          : env.__TEST_OFFLINE_DNS_SOCKET__
            ? { __DNS_CONNECT__: makeOfflineDnsConnect() }
            : {}),
    };

    const handler = getHandlerForEnv(effectiveEnv);
    const res = await handler.fetch!(effectiveReq, effectiveEnv, wrappedCtx);
    return res;
  },
};

export function __suppressConsoleWarning() {
  return realConsoleLog;
}
`,
      'utf8',
    );

    await Promise.all([
      esbuild.build({
        absWorkingDir: REPO_ROOT,
        entryPoints: [path.join(REPO_ROOT, 'src/index.ts')],
        outfile: prodBundlePath,
        bundle: true,
        format: 'esm',
        conditions: ['workerd'],
        external: ['*.wasm', 'cloudflare:sockets'],
        plugins: [wasmExternalPlugin],
      }),
      esbuild.build({
        absWorkingDir: REPO_ROOT,
        entryPoints: [wrapperEntryPath],
        outfile: wrapperBundlePath,
        bundle: true,
        format: 'esm',
        conditions: ['workerd'],
        nodePaths: [path.join(REPO_ROOT, 'node_modules')],
        external: ['*.wasm', 'cloudflare:sockets'],
        plugins: [wasmExternalPlugin],
      }),
    ]);

    mfProd = await createTrackedMiniflare({
      modules: true,
      scriptPath: prodBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      assets: STATIC_ASSETS_CONFIG,
      bindings: { ENTRANCE },
      outboundService: (req) => prodOutbound(req),
    });
  } catch (err) {
    await Promise.allSettled([...activeMiniflares].map((mf) => mf.dispose()));
    activeMiniflares.clear();
    cleanupTmpDir();
    throw err;
  }
});

after(async () => {
  await Promise.allSettled([...activeMiniflares].map((mf) => mf.dispose()));
  activeMiniflares.clear();
  cleanupTmpDir();
  assert.equal(
    tmpDir ? fs.existsSync(tmpDir) : false,
    false,
    'Temporary test bundle directory must be completely removed',
  );
});

async function withSpyMiniflare(opts, fn) {
  let outboundFn = opts.outbound ?? (async () => new MfResponse('unexpected outbound', { status: 500 }));
  const mainBindings = {
    ENTRANCE: opts.entrance ?? ENTRANCE,
    ...(opts.useEchMock !== false ? { __TEST_USE_ECH_MOCK__: true } : {}),
    ...(opts.configMode ? { __TEST_CONFIG_MODE__: opts.configMode } : {}),
    ...(opts.useOfflineDnsFallback !== false &&
    opts.configMode !== 'tcp' &&
    opts.configMode !== 'dot' &&
    opts.configMode !== 'meta-pipeline' &&
    !opts.useRealDnsSocket
      ? { __TEST_OFFLINE_DNS_SOCKET__: true }
      : {}),
    ...(opts.extraBindings ?? {}),
  };

  const workers = [
    {
      name: 'main',
      modules: true,
      scriptPath: wrapperBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      ...(opts.withAssets ? { assets: STATIC_ASSETS_CONFIG } : {}),
      bindings: mainBindings,
      outboundService: (req) => outboundFn(req),
    },
  ];

  if (opts.withPeer) {
    workers.push({
      name: 'peer',
      modules: true,
      scriptPath: wrapperBundlePath,
      modulesRoot: tmpDir,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: WORKERD_MODULE_RULES,
      bindings: mainBindings,
      outboundService: (req) => outboundFn(req),
    });
  }

  const mf = await createTrackedMiniflare({ workers });
  try {
    return await fn(mf, {
      setOutbound(fnNew) {
        outboundFn = fnNew;
      },
    });
  } finally {
    await disposeTrackedMiniflare(mf);
  }
}

async function withProdMiniflare(bindings, outboundFn, fn) {
  const mf = await createTrackedMiniflare({
    modules: true,
    scriptPath: prodBundlePath,
    modulesRoot: tmpDir,
    compatibilityDate: '2026-10-19',
    compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
    modulesRules: WORKERD_MODULE_RULES,
    assets: STATIC_ASSETS_CONFIG,
    bindings,
    outboundService: outboundFn,
  });
  try {
    return await fn(mf);
  } finally {
    await disposeTrackedMiniflare(mf);
  }
}

// ============================================================================
// Slice 1: Static Camouflage & Secret Binary RFC 8484 Entrance
// ============================================================================

describe('Slice 1: Static Camouflage & Secret Binary RFC 8484 Entrance (workerd + Static Assets)', () => {
  it('serves static assets (/, /robots.txt, /style.css, /favicon.svg, /favicon.ico) directly with 0 Worker invocations', async () => {
    const expectedFiles = [
      ['/', 'index.html', ['text/html']],
      ['/robots.txt', 'robots.txt', ['text/plain']],
      ['/style.css', 'style.css', ['text/css']],
      ['/favicon.svg', 'favicon.svg', ['image/svg+xml']],
      ['/favicon.ico', 'favicon.ico', ['image/x-icon', 'image/vnd.microsoft.icon']],
    ];

    // 1. Production bundle verification
    for (const [reqPath, diskName, ctPrefixes] of expectedFiles) {
      const res = await mfProd.dispatchFetch(`https://superdoh.test${reqPath}`);
      assert.equal(res.status, 200, `Expected 200 for ${reqPath}`);
      const actualCt = (res.headers.get('Content-Type') ?? '').toLowerCase();
      assert.ok(
        ctPrefixes.some((p) => actualCt.startsWith(p)),
        `Expected Content-Type in [${ctPrefixes.join(', ')}] for ${reqPath}, got ${actualCt}`,
      );
      const bodyBytes = new Uint8Array(await res.arrayBuffer());
      const diskBytes = new Uint8Array(fs.readFileSync(path.join(PUBLIC_DIR, diskName)));
      assert.deepEqual(bodyBytes, diskBytes, `Static asset bytes mismatch for ${reqPath}`);
    }

    // 2. Verify 0 Worker invocations for static assets using spy wrapper + Static Assets
    await withSpyMiniflare({ withAssets: true }, async (mf) => {
      const beforeStats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(beforeStats.workerInvocations, 0);

      for (const [reqPath] of expectedFiles) {
        const res = await mf.dispatchFetch(`https://superdoh.test${reqPath}`);
        assert.equal(res.status, 200);
        await res.arrayBuffer();
      }

      const afterStats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(
        afterStats.workerInvocations,
        0,
        'Static assets must be served directly by Assets router with 0 Worker invocations',
      );
    });
  });

  it('fails closed to 404.html when ENTRANCE is missing, empty, root, or malformed, and normalizes valid ENTRANCE variants', async () => {
    const expected404 = new Uint8Array(fs.readFileSync(path.join(PUBLIC_DIR, '404.html')));
    const qWire = dns.query('failclosed.example', 'A', { id: 0x1001 });
    let outboundCalls = 0;
    const rejectOutbound = async () => {
      outboundCalls++;
      return new MfResponse('unexpected outbound', { status: 500 });
    };

    for (const badEntrance of [undefined, '', '   ', '/', '../bad', 'a/../b', './x', 'a?x=1', 'a#b', 'a//b', 'bad path']) {
      const bindings = badEntrance === undefined ? {} : { ENTRANCE: badEntrance };
      await withProdMiniflare(bindings, rejectOutbound, async (mf) => {
        for (const probePath of ['/', '/dns-query', '/aloneowo', '/health', '/bad']) {
          if (probePath === '/') {
            // Static asset / still works; all non-asset routes hit Worker -> 404.html
            continue;
          }
          const res = await mf.dispatchFetch(`https://superdoh.test${probePath}`, {
            method: 'POST',
            headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
            body: qWire,
          });
          assert.equal(res.status, 404, `Expected 404 for ${probePath} with ENTRANCE=${String(badEntrance)}`);
          assert.deepEqual(new Uint8Array(await res.arrayBuffer()), expected404);
        }
      });
    }
    assert.equal(outboundCalls, 0);

    // Valid normalized variants ('s3cr3t' and '/s3cr3t/') mount at '/s3cr3t'
    for (const validEntrance of ['s3cr3t', '/s3cr3t/']) {
      await withProdMiniflare(
        { ENTRANCE: validEntrance },
        async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'])));
        },
        async (mf) => {
          const okRes = await postDohWire(mf, qWire, { entrance: '/s3cr3t' });
          assert.equal(okRes.status, 200);
          const ans = dns.parse(new Uint8Array(await okRes.arrayBuffer()));
          assert.equal(ans.answers[0].rdata.A.addr, '93.184.216.34');

          const trailingRes = await postDohWire(mf, qWire, { entrance: '/s3cr3t/' });
          assert.equal(trailingRes.status, 404);
          assert.deepEqual(new Uint8Array(await trailingRes.arrayBuffer()), expected404);
        },
      );
    }
  });

  it('removes /health, /<ENTRANCE>/health, ?name= DNS-JSON, and OPTIONS CORS; invalid probes return 404.html byte-for-byte identical to /random-missing', async () => {
    let outboundCalls = 0;
    prodOutbound = async (req) => {
      outboundCalls++;
      const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
      return dnsWireResponse(
        makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'], 240)),
      );
    };

    const missingRes = await mfProd.dispatchFetch('https://superdoh.test/random-missing-path-xyz');
    assert.equal(missingRes.status, 404);
    assert.match(missingRes.headers.get('Content-Type') ?? '', /^text\/html/i);
    const missingBytes = new Uint8Array(await missingRes.arrayBuffer());
    const disk404Bytes = new Uint8Array(fs.readFileSync(path.join(PUBLIC_DIR, '404.html')));
    assert.deepEqual(missingBytes, disk404Bytes);

    const validWire = dns.query('probe-valid.example', 'A', { id: 0x2001 });
    const validB64 = doh.encodeDnsBase64Url(validWire);

    const qr1Wire = new Uint8Array(validWire);
    qr1Wire[2] |= 0x80;

    const qd0Wire = dns.encode(
      dns.rr.createMessage({ id: 0x2002, flags: dns.FLAGS.RD, questions: [] }),
    );

    const invalidProbes = [
      ['/health', { method: 'GET' }],
      [`${ENTRANCE}/health`, { method: 'GET' }],
      ['/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: validWire }],
      [`${ENTRANCE}`, { method: 'GET' }],
      [`${ENTRANCE}?name=example.com&type=A`, { method: 'GET', headers: { Accept: 'application/dns-json' } }],
      [`${ENTRANCE}?dns=${validB64}&extra=1`, { method: 'GET' }],
      [`${ENTRANCE}?dns=${validB64}=`, { method: 'GET' }],
      [`${ENTRANCE}?dns=!!!invalid!!!`, { method: 'GET' }],
      [`${ENTRANCE}`, { method: 'OPTIONS' }],
      [`${ENTRANCE}`, { method: 'PUT', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: validWire }],
      [`${ENTRANCE}?extra=1`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': 'application/dns-json' }, body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, Accept: 'text/html' }, body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, Accept: 'application/dns-json' }, body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, Accept: 'application/dns-message;q=0' }, body: validWire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: new Uint8Array([0, 1, 2, 3, 4]) }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: new Uint8Array(12).fill(0xff) }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: qr1Wire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: qd0Wire }],
      [`${ENTRANCE}`, { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: new Uint8Array(65536) }],
    ];

    const hitsBefore = outboundCalls;
    for (const [urlPath, init] of invalidProbes) {
      const res = await mfProd.dispatchFetch(`https://superdoh.test${urlPath}`, init);
      assert.equal(res.status, 404, `Expected 404 for ${init.method} ${urlPath}`);
      assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
      assert.equal(res.headers.get('X-DoH-Request-ID'), null);
      assert.equal(res.headers.get('X-Upstream-Time'), null);
      const bodyBytes = new Uint8Array(await res.arrayBuffer());
      assert.deepEqual(
        bodyBytes,
        missingBytes,
        `Probe ${init.method} ${urlPath} must return 404.html byte-for-byte identical to /random-missing`,
      );
    }
    assert.equal(outboundCalls, hitsBefore);

    // Oversized GET ?dns= (>65535 decoded bytes) inside isolate -> 404.html
    await withSpyMiniflare({ withAssets: true }, async (mf) => {
      const oversizedGetRes = await mf.dispatchFetch('https://superdoh.test/__spy_oversized_get_dns__');
      assert.equal(oversizedGetRes.status, 404);
      assert.deepEqual(new Uint8Array(await oversizedGetRes.arrayBuffer()), missingBytes);
    });

    // Valid POST, GET ?dns=, and HEAD ?dns= binary RFC 8484 DoH on ENTRANCE
    const qWire = dns.query('valid-binary.example', 'A', { id: 0x2099, edns: true });
    const postRes = await postDohWire(mfProd, qWire);
    assert.equal(postRes.status, 200);
    assert.equal(postRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(postRes.headers.get('Access-Control-Allow-Origin'), null);
    assert.equal(postRes.headers.get('X-DoH-Request-ID'), null);
    assert.equal(postRes.headers.get('X-Upstream-Time'), null);
    const postParsed = dns.parse(new Uint8Array(await postRes.arrayBuffer()));
    assert.equal(postParsed.answers[0].rdata.A.addr, '93.184.216.34');

    const getRes = await getDohWire(mfProd, qWire);
    assert.equal(getRes.status, 200);
    const getBytes = new Uint8Array(await getRes.arrayBuffer());
    assert.equal(dns.parse(getBytes).answers[0].rdata.A.addr, '93.184.216.34');

    const headRes = await getDohWire(mfProd, qWire, { method: 'HEAD' });
    assert.equal(headRes.status, 200);
    assert.equal(headRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(headRes.headers.get('Content-Length'), String(getBytes.byteLength));
    assert.equal(headRes.headers.get('Cache-Control'), 'private, max-age=240');
    assert.equal((await headRes.arrayBuffer()).byteLength, 0);
  });
});

// ============================================================================
// Slice 2: Local Reserved NXDOMAIN, Protocol Errors, Primary/Fallback Race,
//          TCP/DoT, EDNS/ECS, Wire Hygiene & Single-Line JSON Logging
// ============================================================================

describe('Slice 2: Local NXDOMAIN, Protocol Errors, Primary/Fallback Race, Transports & Hygiene', () => {
  it('returns local NXDOMAIN (0ms, 0 upstream) for system-reserved, private, and reverse PTR domains, and passes public PTR upstream', async () => {
    let outboundCalls = 0;
    prodOutbound = async (req) => {
      outboundCalls++;
      const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
      return dnsWireResponse(
        makeDnsAnswerWire(qMsg, [
          {
            name: qMsg.questions[0].name,
            rtype: dns.TYPES.PTR,
            class: 1,
            ttl: 300,
            rdata: { Ptr: { ptrdname: 'one.one.one.one' } },
          },
        ]),
      );
    };

    const reservedDomains = [
      ['use-application-dns.net', 'A'],
      ['sub.use-application-dns.net', 'AAAA'],
      ['_dns.resolver.arpa', 'SVCB'],
      ['sub.resolver.arpa', 'A'],
      ['localhost', 'A'],
      ['foo.local', 'A'],
      ['bar.lan', 'A'],
      ['printer.home.arpa', 'A'],
      ['wpad', 'A'],
      ['1.0.168.192.in-addr.arpa', 'PTR'],
      ['1.16.172.in-addr.arpa', 'PTR'],
      ['1.31.172.in-addr.arpa', 'PTR'],
      ['1.0.0.10.in-addr.arpa', 'PTR'],
      ['1.0.0.127.in-addr.arpa', 'PTR'],
      ['1.1.254.169.in-addr.arpa', 'PTR'],
      ['1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa', 'PTR'],
      ['1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa', 'PTR'],
      ['1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa', 'PTR'],
    ];

    for (const [domain, qtype] of reservedDomains) {
      const qWire = dns.query(domain, qtype, { id: 0x3001, edns: true });
      const res = await postDohWire(mfProd, qWire, { cf: { country: 'CN' } });
      assert.equal(res.status, 200, `Expected 200 NXDOMAIN for ${domain}`);
      assert.equal(res.headers.get('Cache-Control'), 'private, max-age=300');
      const parsed = dns.parse(new Uint8Array(await res.arrayBuffer()));
      assert.equal(parsed.rcode, 3, `Expected NXDOMAIN(3) for ${domain}`);
      assert.equal(parsed.answers.length, 0);
    }
    assert.equal(outboundCalls, 0, 'Reserved/private domains must make 0 upstream calls');

    // Public PTR 1.1.1.1.in-addr.arpa MUST go upstream
    const pubPtrRes = await postDohWire(mfProd, dns.query('1.1.1.1.in-addr.arpa', 'PTR', { id: 0x3002 }));
    assert.equal(pubPtrRes.status, 200);
    const pubPtrMsg = dns.parse(new Uint8Array(await pubPtrRes.arrayBuffer()));
    assert.equal(pubPtrMsg.rcode, 0);
    assert.equal(pubPtrMsg.answers[0].rdata.Ptr.ptrdname, 'one.one.one.one');
    assert.ok(outboundCalls >= 1);
  });

  it('returns protocol errors BADVERS(16), NOTIMP(4), FORMERR(1), and REFUSED(5) in HTTP 200 OK with 0 upstream calls', async () => {
    let outboundCalls = 0;
    prodOutbound = async () => {
      outboundCalls++;
      return new MfResponse('unexpected', { status: 500 });
    };

    // 1. BADVERS (16) on EDNS v1
    const bvMsg = dns.rr.createMessage({
      id: 0x3101,
      flags: dns.FLAGS.RD,
      questions: [{ name: 'badvers.example', rtype: dns.TYPES.A, class: 1 }],
    });
    dns.edns.set(bvMsg, { udpPayloadSize: 1232, version: 1 });
    const bvRes = await postDohWire(mfProd, dns.encode(bvMsg));
    assert.equal(bvRes.status, 200);
    assert.equal(bvRes.headers.get('Cache-Control'), 'private, no-store');
    const bvWire = new Uint8Array(await bvRes.arrayBuffer());
    assert.equal(bvWire.byteLength % 468, 0);
    const bvParsed = dns.parse(bvWire);
    assert.equal(dns.inspect(bvWire).rcode, 16);
    assert.equal(dns.edns.getRcode(bvParsed), 16);
    assert.equal(dns.edns.get(bvParsed).version, 0);

    // 2. NOTIMP (4) on OPCODE=1
    const op1Wire = dns.query('notimp.example', 'A', {
      id: 0x3102,
      flags: (1 << 11) | dns.FLAGS.RD,
    });
    const opRes = await postDohWire(mfProd, op1Wire);
    assert.equal(opRes.status, 200);
    assert.equal(opRes.headers.get('Cache-Control'), 'private, no-store');
    assert.equal(dns.parse(new Uint8Array(await opRes.arrayBuffer())).rcode, 4);

    // 3. FORMERR (1) on multi-question (QDCOUNT = 2) and non-zero ECS scopePrefix
    const multiQWire = dns.encode(
      dns.rr.createMessage({
        id: 0x3103,
        flags: dns.FLAGS.RD,
        questions: [
          { name: 'a.example', rtype: dns.TYPES.A, class: 1 },
          { name: 'b.example', rtype: dns.TYPES.A, class: 1 },
        ],
      }),
    );
    const multiRes = await postDohWire(mfProd, multiQWire);
    assert.equal(multiRes.status, 200);
    assert.equal(multiRes.headers.get('Cache-Control'), 'private, no-store');
    assert.equal(dns.parse(new Uint8Array(await multiRes.arrayBuffer())).rcode, 1);

    const badScopeMsg = dns.rr.createMessage({
      id: 0x3104,
      flags: dns.FLAGS.RD,
      questions: [{ name: 'badscope.example', rtype: dns.TYPES.A, class: 1 }],
    });
    dns.edns.set(badScopeMsg, { udpPayloadSize: 1232 });
    dns.edns.ecs.set(badScopeMsg, { address: '203.0.114.0', sourcePrefix: 24, scopePrefix: 24 });
    const badScopeRes = await postDohWire(mfProd, dns.encode(badScopeMsg));
    assert.equal(badScopeRes.status, 200);
    assert.equal(dns.parse(new Uint8Array(await badScopeRes.arrayBuffer())).rcode, 1);

    // 4. REFUSED (5) on QCLASS = 3 (CH)
    const chWire = dns.query('version.bind', 'TXT', { id: 0x3105, class: 3 });
    const chRes = await postDohWire(mfProd, chWire);
    assert.equal(chRes.status, 200);
    assert.equal(chRes.headers.get('Cache-Control'), 'private, no-store');
    assert.equal(dns.parse(new Uint8Array(await chRes.arrayBuffer())).rcode, 5);

    assert.equal(outboundCalls, 0);
  });

  it('enforces primary/fallback 10ms grace window, losing-path abort, and 0ms failover on HTTP 503 / TC=1 / bogon IP / SERVFAIL', async () => {
    await withSpyMiniflare({}, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const url = new URL(req.url);
        const isPrimary = url.hostname === 'dns.google';
        const isFallback = url.hostname === 'dns12.quad9.net';
        assert.ok(isPrimary || isFallback, `Unexpected upstream host: ${url.hostname}`);

        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const qname = qMsg.questions[0].name;
        const role = isPrimary ? 'primary' : 'fallback';

        // Case 1: fallback immediate, primary arrives within 10ms grace (2ms) -> primary wins & fallback aborted
        if (qname === 'grace-primary-wins.example') {
          if (isFallback) {
            await sleep(25);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.2'])));
          }
          await sleep(2);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.1'])));
        }

        // Case 2: fallback immediate, primary stalls (>10ms) -> fallback wins & primary aborted
        if (qname === 'grace-fallback-wins.example') {
          if (isFallback) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.22'])));
          }
          await sleep(150);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.11'])));
        }

        // Case 3: primary HTTP 503 -> 0ms failover to fallback
        if (qname === 'primary-503.example') {
          if (isPrimary) return new MfResponse('unavailable', { status: 503 });
          await sleep(5);
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.33'])));
        }

        // Case 4: primary TC=1 truncated -> failover to fallback
        if (qname === 'primary-tc1.example') {
          if (isPrimary) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.44']), {
                flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.TC,
              }),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.45'])));
        }

        // Case 5: primary returns RFC 6890 bogon -> rejected, fallback wins
        if (qname === 'primary-bogon.example') {
          if (isPrimary) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['127.0.0.1'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.55'])));
        }

        // Case 6: both return bogon -> SERVFAIL + EDE 17 Filtered (when OPT sent)
        if (qname === 'both-bogon.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['10.0.0.1'])));
        }

        // Case 7: both return TC=1 -> SERVFAIL + EDE 22 No reachable upstream (when OPT sent)
        if (qname === 'both-tc1.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.1']), {
              flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.TC,
            }),
          );
        }

        return new MfResponse(`unexpected ${role} ${qname}`, { status: 500 });
      });

      const g1 = await postDohWire(mf, dns.query('grace-primary-wins.example', 'A', { id: 0x3201 }));
      assert.deepEqual(
        dns.parse(new Uint8Array(await g1.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['198.51.100.1'],
      );
      const stats1 = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(
        stats1.fetchAborts.some((e) => e.host === 'dns12.quad9.net' && e.aborted),
        true,
        'Fallback AbortSignal must abort immediately when primary wins',
      );

      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ resetStats: true }),
      });

      const g2 = await postDohWire(mf, dns.query('grace-fallback-wins.example', 'A', { id: 0x3202 }));
      assert.deepEqual(
        dns.parse(new Uint8Array(await g2.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['198.51.100.22'],
      );
      const stats2 = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(
        stats2.fetchAborts.some((e) => e.host === 'dns.google' && e.aborted),
        true,
        'Primary AbortSignal must abort immediately when 10ms grace expires and fallback wins',
      );

      const g3 = await postDohWire(mf, dns.query('primary-503.example', 'A', { id: 0x3203 }));
      assert.deepEqual(
        dns.parse(new Uint8Array(await g3.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['198.51.100.33'],
      );

      const g4 = await postDohWire(mf, dns.query('primary-tc1.example', 'A', { id: 0x3204 }));
      assert.deepEqual(
        dns.parse(new Uint8Array(await g4.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['198.51.100.45'],
      );

      const g5 = await postDohWire(mf, dns.query('primary-bogon.example', 'A', { id: 0x3205 }));
      assert.deepEqual(
        dns.parse(new Uint8Array(await g5.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['198.51.100.55'],
      );

      const g6 = await postDohWire(mf, dns.query('both-bogon.example', 'A', { id: 0x3206, edns: true }));
      const g6Msg = dns.parse(new Uint8Array(await g6.arrayBuffer()));
      assert.equal(g6Msg.rcode, 2);
      assert.deepEqual(dns.edns.ede.get(g6Msg), { code: 17, text: 'Filtered' });

      const g7 = await postDohWire(mf, dns.query('both-tc1.example', 'A', { id: 0x3207, edns: true }));
      const g7Msg = dns.parse(new Uint8Array(await g7.arrayBuffer()));
      assert.equal(g7Msg.rcode, 2);
      assert.deepEqual(dns.edns.ede.get(g7Msg), { code: 22, text: 'No reachable upstream' });
    });
  });

  it('supports real cloudflare:sockets tcp:// upstreams (aborting losing socket) and tls:// / dot:// DoT upstreams', async () => {
    let fastReceivedEcs = null;
    let slowSocketClosed = false;
    let resolveSlowClosed;
    const slowClosedPromise = new Promise((r) => {
      resolveSlowClosed = r;
    });

    const serverFast = net.createServer((sock) => {
      const framer = tcp.createTcpFramer();
      sock.on('data', (chunk) => {
        for (const qWire of framer.push(new Uint8Array(chunk))) {
          const qMsg = dns.parse(qWire);
          fastReceivedEcs = dns.edns.ecs.get(qMsg);
          const ansWire = makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['9.9.9.11'], 180));
          const framed = tcp.frameTcpMessage(ansWire);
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
      const portFast = serverFast.address().port;
      const portSlow = serverSlow.address().port;

      await withSpyMiniflare(
        {
          configMode: 'tcp',
          extraBindings: {
            __TCP_PRIMARY__: `tcp://127.0.0.1:${portSlow}`,
            __TCP_FALLBACK__: `tcp://127.0.0.1:${portFast}`,
          },
        },
        async (mf) => {
          const res = await postDohWire(mf, dns.query('tcp-live.example', 'A', { id: 0x3301 }), {
            headers: { 'CF-Connecting-IP': '203.0.114.88' },
          });
          assert.equal(res.status, 200);
          const parsed = dns.parse(new Uint8Array(await res.arrayBuffer()));
          assert.deepEqual(parsed.answers.map((a) => a.rdata.A.addr), ['9.9.9.11']);
          assert.deepEqual(fastReceivedEcs, {
            address: '203.0.114.0',
            sourcePrefix: 24,
            scopePrefix: 0,
          });
          await Promise.race([slowClosedPromise, sleep(400)]);
          assert.equal(slowSocketClosed, true, 'Slow TCP primary socket must be closed when fallback wins');
        },
      );
    } finally {
      serverFast.close();
      serverSlow.close();
    }

    // Mocked tls:// + dot:// DoT inside workerd
    await withSpyMiniflare({ configMode: 'dot' }, async (mf) => {
      const res = await postDohWire(mf, dns.query('dot-live.example', 'A', { id: 0x3302 }));
      assert.equal(res.status, 200);
      const parsed = dns.parse(new Uint8Array(await res.arrayBuffer()));
      assert.deepEqual(parsed.answers.map((a) => a.rdata.A.addr), ['149.112.112.11']);

      const stats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.deepEqual(stats.dnsConnectCalls, [
        { hostname: 'primary.dot.test', port: 853, secureTransport: 'on' },
        { hostname: 'fallback.dot.test', port: 853, secureTransport: 'on' },
      ]);
    });
  });

  it('preserves client DO=0 & DO=1, injects /24 & /56 ECS, respects /0 opt-out, strips unsolicited ECS, applies 468B padding & Cache-Control, and emits single-line JSON logs', async () => {
    await withSpyMiniflare({ withAssets: true }, async (mf, ctrl) => {
      const seenUpstreamQueries = [];

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        seenUpstreamQueries.push(qMsg);
        const qname = qMsg.questions[0].name;

        if (qname === 'neg-soa.example') {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [], { rcode: 3, authority: [makeSoaRecord('example', 300, 140)] }),
          );
        }
        if (qname === 'zero-ttl.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qname, ['198.51.100.4'], 0)));
        }

        const respMsg = dns.rr.createMessage({
          id: qMsg.id,
          flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.RD,
          questions: qMsg.questions.map((q) => ({ ...q })),
          answers: [
            ...makeARecords(qname, ['93.184.216.34'], 180),
            {
              name: qname,
              rtype: dns.TYPES.RRSIG,
              class: 1,
              ttl: 180,
              rdata: makeRrsigRdata(dns.TYPES.A, 'example'),
            },
          ],
        });
        dns.edns.set(respMsg, { udpPayloadSize: 4096, dnssecOk: true });
        // Always echo ECS from upstream (or synthesize one) to verify unsolicited ECS stripping
        const upEcs = dns.edns.ecs.get(qMsg) ?? { address: '203.0.114.0', sourcePrefix: 24 };
        dns.edns.ecs.set(respMsg, {
          address: upEcs.address,
          sourcePrefix: upEcs.sourcePrefix,
          scopePrefix: upEcs.sourcePrefix,
        });
        dns.edns.cookie.set(respMsg, {
          client: [1, 2, 3, 4, 5, 6, 7, 8],
          server: [9, 10, 11, 12, 13, 14, 15, 16],
        });
        return dnsWireResponse(dns.encode(respMsg));
      });

      // 1. Client DO=0 + OPT + COOKIE/KEEPALIVE/PADDING + public IPv4 -> upstream DO=0, ECS /24, hop-by-hop stripped,
      //    egress strips unsolicited ECS, COOKIE, RRSIG, and applies 468B EDNS padding
      const do0Msg = dns.rr.createMessage({
        id: 0x3401,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'do0-v4.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(do0Msg, { udpPayloadSize: 4096, dnssecOk: false });
      dns.edns.cookie.set(do0Msg, { client: [1, 2, 3, 4, 5, 6, 7, 8] });
      dns.edns.keepalive.set(do0Msg, { timeout: 100 });
      dns.edns.padding.set(do0Msg, 16);

      const resDo0 = await postDohWire(mf, dns.encode(do0Msg), {
        headers: { 'CF-Connecting-IP': '203.0.114.55' },
        cf: { country: 'US' },
      });
      assert.equal(resDo0.status, 200);
      assert.equal(resDo0.headers.get('Cache-Control'), 'private, max-age=180');
      assert.equal(resDo0.headers.get('X-Padding'), null);
      assert.equal(resDo0.headers.get('X-Upstream-Time'), null);
      assert.equal(resDo0.headers.get('X-DoH-Request-ID'), null);
      assert.equal(resDo0.headers.get('Access-Control-Allow-Origin'), null);

      const upDo0 = seenUpstreamQueries.find((m) => m.questions[0].name === 'do0-v4.example');
      assert.equal(dns.edns.get(upDo0).flags & 0x8000, 0, 'DO=0 must be preserved upstream');
      assert.equal(dns.edns.cookie.get(upDo0), null);
      assert.equal(dns.edns.keepalive.get(upDo0), null);
      assert.equal(dns.edns.padding.get(upDo0), null);
      assert.deepEqual(dns.edns.ecs.get(upDo0), {
        address: '203.0.114.0',
        sourcePrefix: 24,
        scopePrefix: 0,
      });

      const wireDo0 = new Uint8Array(await resDo0.arrayBuffer());
      assert.equal(wireDo0.byteLength % 468, 0);
      const parsedDo0 = dns.parse(wireDo0);
      assert.equal(dns.edns.ecs.get(parsedDo0), null, 'Unsolicited echoed ECS must be stripped');
      assert.equal(dns.edns.cookie.get(parsedDo0), null);
      assert.notEqual(dns.edns.padding.get(parsedDo0), null);
      assert.equal(parsedDo0.answers.some((r) => r.rtype === dns.TYPES.RRSIG), false, 'DO=0 strips RRSIG');

      // 2. Client DO=1 + public IPv6 -> upstream DO=1 preserved, ECS /56, egress preserves RRSIG
      const do1Msg = dns.rr.createMessage({
        id: 0x3402,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'do1-v6.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(do1Msg, { udpPayloadSize: 4096, dnssecOk: true });

      const resDo1 = await postDohWire(mf, dns.encode(do1Msg), {
        headers: { 'CF-Connecting-IP': '2400:cb00:1234:5678::1' },
      });
      const upDo1 = seenUpstreamQueries.find((m) => m.questions[0].name === 'do1-v6.example');
      assert.notEqual(dns.edns.get(upDo1).flags & 0x8000, 0, 'DO=1 must be preserved upstream');
      const ecsDo1 = dns.edns.ecs.get(upDo1);
      assert.equal(ecsDo1.sourcePrefix, 56);
      assert.match(ecsDo1.address, /^2400:cb00:1234:5600:/);
      const parsedDo1 = dns.parse(new Uint8Array(await resDo1.arrayBuffer()));
      assert.equal(parsedDo1.answers.some((r) => r.rtype === dns.TYPES.RRSIG), true, 'DO=1 preserves RRSIG');

      // 3. Client /0 ECS opt-out -> upstream gets /0 (never leaks CF-Connecting-IP), egress preserves /0 ECS
      const optOutMsg = dns.rr.createMessage({
        id: 0x3403,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'ecs-optout.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(optOutMsg, { udpPayloadSize: 4096, dnssecOk: false });
      dns.edns.ecs.set(optOutMsg, { address: '0.0.0.0', sourcePrefix: 0, scopePrefix: 0 });

      const resOptOut = await postDohWire(mf, dns.encode(optOutMsg), {
        headers: { 'CF-Connecting-IP': '203.0.114.55' },
      });
      const upOptOut = seenUpstreamQueries.find((m) => m.questions[0].name === 'ecs-optout.example');
      assert.deepEqual(dns.edns.ecs.get(upOptOut), {
        address: '0.0.0.0',
        sourcePrefix: 0,
        scopePrefix: 0,
      });
      const parsedOptOut = dns.parse(new Uint8Array(await resOptOut.arrayBuffer()));
      assert.deepEqual(dns.edns.ecs.get(parsedOptOut), {
        address: '0.0.0.0',
        sourcePrefix: 0,
        scopePrefix: 0,
      });

      // 4. Client without OPT -> no OPT added on wire, HTTP X-Padding aligns to 468B
      const noOptWire = dns.query('no-opt.example', 'A', { id: 0x3404 });
      const resNoOpt = await postDohWire(mf, noOptWire);
      const wireNoOpt = new Uint8Array(await resNoOpt.arrayBuffer());
      assert.equal(dns.edns.get(dns.parse(wireNoOpt)), null);
      const xPad = resNoOpt.headers.get('X-Padding');
      assert.ok(xPad !== null && /^X+$/.test(xPad));
      assert.ok(xPad.length >= 1 && xPad.length <= 468);
      assert.equal((wireNoOpt.byteLength + xPad.length) % 468, 0);

      // 5. Cache-Control: negative SOA & ttl=0
      const negRes = await postDohWire(mf, dns.query('neg-soa.example', 'A', { id: 0x3405 }));
      assert.equal(negRes.headers.get('Cache-Control'), 'private, max-age=140');
      const zeroRes = await postDohWire(mf, dns.query('zero-ttl.example', 'A', { id: 0x3406 }));
      assert.equal(zeroRes.headers.get('Cache-Control'), 'private, no-store');

      // 6. Verify single-line structured JSON internal logs
      const logsPayload = await (await mf.dispatchFetch('https://superdoh.test/__spy_logs__')).json();
      assert.ok(logsPayload.logs.length >= 6);
      for (const line of logsPayload.logs) {
        assert.equal(line.includes('\n'), false);
        assert.equal(line.includes('aloneowo'), false, 'Internal log must never leak ENTRANCE');
        const entry = JSON.parse(line);
        assert.equal(typeof entry.region, 'string');
        assert.ok(['local', 'passthrough', 'special', 'ech', 'optimize', 'error'].includes(entry.stage));
        assert.ok(['cf', 'meta', 'google', 'cft', 'vrc', 'fastly', 'none', 'reserved'].includes(entry.group));
        assert.ok(['primary', 'fallback', 'none'].includes(entry.upstream));
        assert.equal(typeof entry.rcode, 'number');
        assert.equal(typeof entry.ms, 'number');
      }
    });
  });
});

// ============================================================================
// Slice 3: Two-Level Cache, CN Special Domains & Strict CF/Meta ECH Enrichment
// ============================================================================

describe('Slice 3: Non-CN Passthrough, CN Special Domains, Classification, CF/Meta ECH & L2 SWR', () => {
  it('passes non-CN requests through with upstream TTLs, routes CN special domains without Stage-1, and classifies unlisted domains via Stage-1 + A fallback', async () => {
    await withSpyMiniflare({ withAssets: true }, async (mf, ctrl) => {
      const stage1Seen = [];
      let cfHttpsFallbackAHits = 0;

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          assert.equal(dns.edns.ecs.get(qMsg), null, 'CF ECH query must omit ECS');
          assert.equal(dns.edns.get(qMsg).flags & 0x8000, 0, 'CF ECH query must have DO=0');
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }

        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          assert.equal(dns.edns.ecs.get(qMsg), null, 'www.meta.com probe resolution must omit ECS');
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'])));
        }

        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700:10::ac42:9e73'], 300)));
        }
        if (q.name === 'time.is') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.26.13.54'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700:20::681a:d36'], 300)));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::33'], 300)));
        }
        if (q.name === 'worker.cloudfront.182682.xyz') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['13.32.10.10'], 300)));
        }
        if (q.name === 'worker.vercel.182682.xyz') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.99'], 300)));
        }
        if (q.name === 'google.spacetime.cc.cd') {
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a00:1450:4010:c0a::b5'], 300)),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.100'], 300)));
        }

        stage1Seen.push(`${q.name}:${q.rtype}`);

        // Special domains should NOT hit Stage 1 for CN A/AAAA/HTTPS, only for non-CN
        if (q.name === 'x.com') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.244.42.1'], 777)));
        }
        if (q.name === 'instagram.com' || q.name === 'z-p42-instagram.c10r.instagram.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.1'], 888)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a03:2880::1'], 888)));
        }
        if (
          q.name === 'gemini.google.com' ||
          q.name === 'www.google.com' ||
          q.name === 'google.com' ||
          q.name === 'www.google.com.hk' ||
          q.name === 'scholar.google.com'
        ) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.72.14'], 555)));
        }
        if (q.name === 'dl.google.com') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.151.161'], 222)));
        }

        // Unlisted CF domain: AAAA is empty NOERROR, HTTPS lacks hints -> A fallback classifies as CF!
        if (q.name === 'nohint-cf.example') {
          if (q.rtype === dns.TYPES.A) {
            if (new URL(req.url).hostname === 'dns.google') {
              cfHttpsFallbackAHits++;
            }
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.0.2'], 120)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord('cdn.nohint-cf.example', { alpn: ['h3', 'h2'], ttl: 120 });
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                { name: q.name, rtype: dns.TYPES.CNAME, class: 1, ttl: 120, rdata: { Cname: { cname: 'cdn.nohint-cf.example' } } },
                rec,
              ]),
            );
          }
        }

        // Concurrent A + HTTPS sharing classification on unlisted CF domain
        if (q.name === 'shared-cf.example') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.5.5'], 120)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, { alpn: ['h2'], ttl: 120 });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        // Unlisted non-CDN domain
        if (q.name === 'plain-site.example') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['93.184.216.34'], 432)));
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      // 1. Non-CN passthrough preserves upstream records & original TTLs
      const usX = await postDohWire(mf, dns.query('x.com', 'A', { id: 0x4001 }), { cf: { country: 'US' } });
      const usXMsg = dns.parse(new Uint8Array(await usX.arrayBuffer()));
      assert.equal(usXMsg.answers[0].rdata.A.addr, '104.244.42.1');
      assert.equal(usXMsg.answers[0].ttl, 777);

      const usIg = await postDohWire(mf, dns.query('instagram.com', 'AAAA', { id: 0x4002 }), { cf: { country: 'US' } });
      const usIgMsg = dns.parse(new Uint8Array(await usIg.arrayBuffer()));
      assert.equal(usIgMsg.answers[0].rdata.Aaaa.addr, '2a03:2880::1');
      assert.equal(usIgMsg.answers[0].ttl, 888);

      // 2. Non-Google CN special domains: 0 Stage-1 queries; Google domains run Stage-1 first and adapt via CN_CIDRS
      stage1Seen.length = 0;
      for (const [domain, expectedIp] of [
        ['x.com', '104.20.28.74'],
        ['sub.twitter.com', '104.18.33.47'],
        ['pbs.twimg.com', '104.18.33.47'],
        ['t.co', '104.18.33.47'],
        ['www.pixiv.net', '104.20.28.74'],
      ]) {
        const res = await postDohWire(mf, dns.query(domain, 'A', { id: 0x4010 }), { cf: { country: 'CN' } });
        const parsed = dns.parse(new Uint8Array(await res.arrayBuffer()));
        assert.deepEqual(parsed.answers.map((a) => a.rdata.A.addr), [expectedIp]);
      }
      const cnXHttps = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4016 }), {
        cf: { country: 'CN' },
      });
      const cnXHttpsWire = new Uint8Array(await cnXHttps.arrayBuffer());
      const cnXHttpsSummary = ech.inspectHttps(cnXHttpsWire);
      assert.deepEqual(cnXHttpsSummary.alpn, ['h3', 'h2']);
      assert.deepEqual(cnXHttpsSummary.ipv4Hints.map((b) => Array.from(b).join('.')), ['104.20.28.74']);

      const cnTwimgHttps = await postDohWire(mf, dns.query('pbs.twimg.com', 'HTTPS', { id: 0x4017 }), {
        cf: { country: 'CN' },
      });
      const cnTwimgHttpsWire = new Uint8Array(await cnTwimgHttps.arrayBuffer());
      const cnTwimgHttpsSummary = ech.inspectHttps(cnTwimgHttpsWire);
      assert.deepEqual(cnTwimgHttpsSummary.alpn, ['h2']);
      assert.deepEqual(cnTwimgHttpsSummary.ipv4Hints.map((b) => Array.from(b).join('.')), ['104.18.33.47']);
      const cnIgA = await postDohWire(mf, dns.query('instagram.com', 'A', { id: 0x4011 }), { cf: { country: 'CN' } });
      assert.deepEqual(
        dns.parse(new Uint8Array(await cnIgA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['57.144.44.1'],
      );
      const cnIgAaaa = await postDohWire(mf, dns.query('instagram.com', 'AAAA', { id: 0x4014 }), {
        cf: { country: 'CN' },
      });
      const cnIgAaaaMsg = dns.parse(new Uint8Array(await cnIgAaaa.arrayBuffer()));
      assert.equal(cnIgAaaaMsg.rcode, 0);
      assert.equal(cnIgAaaaMsg.answers.length, 0, 'instagram.com (META_DOMAINS v4Only: true) AAAA must return empty NOERROR');
      const cnXAaaa = await postDohWire(mf, dns.query('x.com', 'AAAA', { id: 0x4015 }), { cf: { country: 'CN' } });
      const cnXAaaaMsg = dns.parse(new Uint8Array(await cnXAaaa.arrayBuffer()));
      assert.equal(cnXAaaaMsg.rcode, 0);
      assert.equal(cnXAaaaMsg.answers.length, 0, 'x.com (v4Only: true) AAAA must return empty NOERROR');
      // Only Role 1 z-p42-instagram.c10r.instagram.com meta multi-region ECS A queries ran; 0 Stage-1 queries for non-Google special domains
      assert.equal(
        stage1Seen.filter((s) => !s.startsWith('z-p42-instagram.c10r.instagram.com:')).length,
        0,
      );

      for (const [domain, expectedIps] of [
        ['gemini.google.com', ['8.137.102.117', '47.102.115.14']],
        ['www.google.com', ['8.137.102.117', '47.102.115.14']],
        ['google.com', ['8.137.102.117', '47.102.115.14']],
        ['www.google.com.hk', ['142.250.4.100']],
        ['scholar.google.com', ['142.250.4.100']],
      ]) {
        const res = await postDohWire(mf, dns.query(domain, 'A', { id: 0x4012 }), { cf: { country: 'CN' } });
        const parsed = dns.parse(new Uint8Array(await res.arrayBuffer()));
        assert.deepEqual(parsed.answers.map((a) => a.rdata.A.addr), expectedIps);
      }
      const cnDlGoogle = await postDohWire(mf, dns.query('dl.google.com', 'A', { id: 0x4013 }), {
        cf: { country: 'CN' },
      });
      const cnDlGoogleMsg = dns.parse(new Uint8Array(await cnDlGoogle.arrayBuffer()));
      assert.deepEqual(cnDlGoogleMsg.answers.map((a) => a.rdata.A.addr), ['180.163.151.161']);
      assert.equal(cnDlGoogleMsg.answers[0].ttl, 222);

      // 3. Empty AAAA on nohint-cf.example MUST NOT poison classification with 'none';
      //    subsequent HTTPS without hints falls back to A once and injects CF ECH + flattens CNAME
      const emptyAaaa = await postDohWire(mf, dns.query('nohint-cf.example', 'AAAA', { id: 0x4020 }), {
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await emptyAaaa.arrayBuffer())).answers.length, 0);

      const noHintHttps = await postDohWire(mf, dns.query('nohint-cf.example', 'HTTPS', { id: 0x4021 }), {
        cf: { country: 'CN' },
      });
      const noHintHttpsMsg = dns.parse(new Uint8Array(await noHintHttps.arrayBuffer()));
      assert.equal(cfHttpsFallbackAHits, 1);
      assert.deepEqual(ech.extractHttpsEch(noHintHttpsMsg), [CF_ECH_BASE64]);
      assert.equal(noHintHttpsMsg.answers.some((r) => r.rtype === dns.TYPES.CNAME), false);
      assert.equal(noHintHttpsMsg.answers[0].name, 'nohint-cf.example');

      // Even after A/HTTPS classified nohint-cf.example as 'cf', empty Stage-1 AAAA passes through untouched (no fabricated IPv6)
      const noHintAaaaAfterCf = await postDohWire(mf, dns.query('nohint-cf.example', 'AAAA', { id: 0x4022 }), {
        cf: { country: 'CN' },
      });
      const noHintAaaaAfterCfMsg = dns.parse(new Uint8Array(await noHintAaaaAfterCf.arrayBuffer()));
      assert.equal(noHintAaaaAfterCfMsg.rcode, 0);
      assert.equal(noHintAaaaAfterCfMsg.answers.length, 0);

      // 4. Concurrent A + HTTPS on shared-cf.example shares classification (0 fallback A queries!)
      stage1Seen.length = 0;
      const [shA, shHttps] = await Promise.all([
        postDohWire(mf, dns.query('shared-cf.example', 'A', { id: 0x4030 }), { cf: { country: 'CN' } }),
        postDohWire(mf, dns.query('shared-cf.example', 'HTTPS', { id: 0x4031 }), { cf: { country: 'CN' } }),
      ]);
      assert.deepEqual(
        dns.parse(new Uint8Array(await shA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['104.18.33.47'],
      );
      const shHttpsWire = new Uint8Array(await shHttps.arrayBuffer());
      assert.deepEqual(ech.extractHttpsEch(shHttpsWire), [CF_ECH_BASE64]);
      assert.deepEqual(
        ech.inspectHttps(shHttpsWire).alpn,
        ['h2'],
        'Authoritative CF ServiceMode ALPN (h2) must be preserved when non-empty',
      );
      assert.equal(
        stage1Seen.filter((s) => s === 'shared-cf.example:1').length <= 2,
        true,
        'Concurrent A + HTTPS must share A classification without redundant fallback A queries',
      );

      // 5. Unlisted non-CDN domain passes through untouched with original TTL
      const plainRes = await postDohWire(mf, dns.query('plain-site.example', 'A', { id: 0x4040 }), {
        cf: { country: 'CN' },
      });
      const plainMsg = dns.parse(new Uint8Array(await plainRes.arrayBuffer()));
      assert.equal(plainMsg.answers[0].rdata.A.addr, '93.184.216.34');
      assert.equal(plainMsg.answers[0].ttl, 432);
    });
  });

  it('enforces strict Meta ECH filtering (ech-public.atmeta.com only), CF/Meta TTL clamp + 12h stale + SWR refresh, cold-start A+HTTPS sync, and SERVFAIL anti-downgrade vs allowPlaintextFallback', async () => {
    // 1. ECH unavailable -> HTTPS(65) returns HTTP 200 + SERVFAIL(2) by default, and plaintext NOERROR when allowPlaintextFallback=true
    await withSpyMiniflare({}, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'cloudflare-ech.com') return new MfResponse('down', { status: 503 });
        if (q.name === 'www.meta.com') return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'])));
        return new MfResponse('unexpected', { status: 500 });
      });

      const sfCfRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4101, edns: true }), {
        cf: { country: 'CN' },
      });
      assert.equal(sfCfRes.status, 200);
      const sfCfMsg = dns.parse(new Uint8Array(await sfCfRes.arrayBuffer()));
      assert.equal(sfCfMsg.rcode, 2);
      assert.deepEqual(dns.edns.ede.get(sfCfMsg), { code: 22, text: 'ECH config unavailable' });

      // Meta with fbcdn-only ECH -> strictly rejected -> SERVFAIL(2)!
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fbcdn-only' }),
      });
      const sfMetaRes = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0x4102, edns: true }), {
        cf: { country: 'CN' },
      });
      assert.equal(sfMetaRes.status, 200);
      assert.equal(dns.parse(new Uint8Array(await sfMetaRes.arrayBuffer())).rcode, 2);
    });

    await withSpyMiniflare({ configMode: 'plaintext-fallback' }, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'cloudflare-ech.com') return new MfResponse('down', { status: 503 });
        if (q.name === 'icook.tw' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 300)));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::47'], 300)));
        }
        return new MfResponse('unexpected', { status: 500 });
      });

      const ptRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4103 }), {
        cf: { country: 'CN' },
      });
      assert.equal(ptRes.status, 200);
      const ptMsg = dns.parse(new Uint8Array(await ptRes.arrayBuffer()));
      assert.equal(ptMsg.rcode, 0, 'allowPlaintextFallback: true allows HTTPS without ECH');
    });

    // 2. Meta IP failover on fbcdn-only -> ech-public.atmeta.com + alpn=['h2'], cross-isolate L2 caches.default,
    //    cold-start A+AAAA+HTTPS single-flight sync, and clock-shifted SWR background refresh (CF 5m clamp & 12h stale; Meta 1h fresh & 12h stale)
    await withSpyMiniflare({ withPeer: true }, async (mf, ctrl) => {
      let cfEchFetches = 0;
      let currentCfEch = CF_ECH_BASE64;
      let currentCfTtl = 60; // Clamped up to 300s (5m)
      let cfDelayMs = 80;
      let cfDown = false;

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          cfEchFetches++;
          if (cfDelayMs > 0) await sleep(cfDelayMs);
          if (cfDown) return new MfResponse('cf ech down', { status: 503 });
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, currentCfEch, currentCfTtl));
        }
        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700:10::ac42:9e73'], 300)));
        }
        if (q.name === 'time.is') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.26.13.54'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700:20::681a:d36'], 300)));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::47'], 300)));
        }
        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35', '157.240.1.36'], 300)),
          );
        }
        if (q.name === 'z-p42-instagram.c10r.instagram.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.1'], 300)));
          }
        }
        return new MfResponse(`unexpected ${q.name}`, { status: 500 });
      });

      // Cold-start CF A + HTTPS single-flight synchronization (x.com is v4Only: true)
      let aTime = 0;
      let httpsTime = 0;
      const [coldA, coldHttps] = await Promise.all([
        postDohWire(mf, dns.query('x.com', 'A', { id: 0x4110 }), { cf: { country: 'CN' } }).then((r) => {
          aTime = performance.now();
          return r;
        }),
        postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4111 }), { cf: { country: 'CN' } }).then((r) => {
          httpsTime = performance.now();
          return r;
        }),
      ]);
      assert.equal(coldA.status, 200);
      assert.equal(coldHttps.status, 200);
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await coldHttps.arrayBuffer())), [CF_ECH_BASE64]);
      assert.ok(cfEchFetches >= 1 && cfEchFetches <= 2, 'Cold CF ECH should run once across single-flight');
      assert.ok(
        Math.abs(aTime - httpsTime) < 45,
        `Cold-start CF A and HTTPS must synchronize (deltaA=${Math.abs(aTime - httpsTime).toFixed(1)}ms)`,
      );

      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');

      // Cross-isolate peer L2 hit (0 extra CF ECH fetches)
      const peer = await mf.getWorker('peer');
      const cfFetchesBeforePeer = cfEchFetches;
      const peerCfRes = await peer.fetch(`https://superdoh.test${ENTRANCE}`, {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, 'X-Test-Country': 'CN' },
        body: dns.query('x.com', 'HTTPS', { id: 0x4112 }),
      });
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await peerCfRes.arrayBuffer())), [CF_ECH_BASE64]);
      assert.equal(cfEchFetches, cfFetchesBeforePeer, 'Peer isolate must hit L2 caches.default');

      // Cold-start v4Only Meta A + HTTPS single-flight sync (AAAA returns empty NOERROR immediately) & TLS probe failover:
      // 1st IP returns fbcdn-only (rejected), 2nd IP returns RAW_META_ECH -> strictly filtered to ech-public.atmeta.com + alpn=['h2']
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fail-first-then-normal', delayMs: 60 }),
      });
      let metaATime = 0;
      let metaHttpsTime = 0;
      const [metaColdA, metaColdAaaa, metaHttpsRes] = await Promise.all([
        postDohWire(mf, dns.query('instagram.com', 'A', { id: 0x4122 }), { cf: { country: 'CN' } }).then((r) => {
          metaATime = performance.now();
          return r;
        }),
        postDohWire(mf, dns.query('instagram.com', 'AAAA', { id: 0x4123 }), { cf: { country: 'CN' } }),
        postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0x4120 }), { cf: { country: 'CN' } }).then((r) => {
          metaHttpsTime = performance.now();
          return r;
        }),
      ]);
      assert.equal(metaColdA.status, 200);
      assert.equal(metaColdAaaa.status, 200);
      assert.equal(dns.parse(new Uint8Array(await metaColdAaaa.arrayBuffer())).answers.length, 0);
      assert.ok(
        Math.abs(metaATime - metaHttpsTime) < 45,
        `Cold-start Meta A and HTTPS must synchronize (deltaA=${Math.abs(metaATime - metaHttpsTime).toFixed(1)}ms)`,
      );
      const metaHttpsWire = new Uint8Array(await metaHttpsRes.arrayBuffer());
      const metaSummary = ech.inspectHttps(metaHttpsWire);
      assert.deepEqual(metaSummary.alpn, ['h2']);
      assert.equal(metaSummary.echConfigs.length, 1);
      assert.deepEqual(metaSummary.ipv6Hints, []);
      const parsedMeta = ech.parseEchConfigList(metaSummary.echConfigs[0]);
      assert.equal(parsedMeta.configs.length, 1);
      assert.equal(parsedMeta.configs[0].publicName, 'ech-public.atmeta.com');
      const statsAfterMeta = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(statsAfterMeta.echProbeCalls, 2);

      // Peer isolate hits L2 caches.default for Meta ECH (0 peer probe calls)
      const peerMetaRes = await peer.fetch(`https://superdoh.test${ENTRANCE}`, {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, 'X-Test-Country': 'CN' },
        body: dns.query('instagram.com', 'HTTPS', { id: 0x4121 }),
      });
      assert.deepEqual(
        ech.extractHttpsEch(new Uint8Array(await peerMetaRes.arrayBuffer())),
        [parsedMeta.base64],
      );
      const peerStats = await (await peer.fetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(peerStats.echProbeCalls, 0);

      // Clock shift on main:
      // CF ECH had ttl=60 -> clamped to 300s (300_000ms). At +250_000ms it is STILL fresh (0 fetches)!
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 250_000 }),
      });
      const cfFetchesAt250s = cfEchFetches;
      await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4130 }), { cf: { country: 'CN' } });
      assert.equal(cfEchFetches, cfFetchesAt250s, 'CF ECH TTL=60 must be clamped up to 300s (fresh at 250s)');

      // At +350_000ms (> 300s, < 12h), CF ECH is STALE: returns stale immediately while ctx.waitUntil refreshes in background!
      currentCfEch = ALT_CF_ECH_BASE64;
      cfDelayMs = 60;
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 350_000 }),
      });
      const swrStart = performance.now();
      const swrCfRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4131 }), {
        cf: { country: 'CN' },
      });
      const swrElapsed = performance.now() - swrStart;
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await swrCfRes.arrayBuffer())), [CF_ECH_BASE64]);
      assert.ok(swrElapsed < 45, `SWR must return stale immediately without blocking (${swrElapsed.toFixed(1)}ms)`);

      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      assert.ok(cfEchFetches > cfFetchesAt250s, 'ctx.waitUntil SWR must refresh CF ECH in background');

      const refreshedCfRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4132 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        ech.extractHttpsEch(new Uint8Array(await refreshedCfRes.arrayBuffer())),
        [ALT_CF_ECH_BASE64],
      );

      // Meta ECH SWR: at +3_700_000ms (> 1h fresh, < 12h stale), serves stale immediately + waitUntil refreshes to ALT_META_ECH_BYTES!
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'alt', delayMs: 60 }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 3_700_000 }),
      });
      const metaSwrRes = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0x4140 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        ech.extractHttpsEch(new Uint8Array(await metaSwrRes.arrayBuffer())),
        [parsedMeta.base64],
      );
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const metaRefreshedRes = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0x4141 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        ech.extractHttpsEch(new Uint8Array(await metaRefreshedRes.arrayBuffer())),
        [ech.parseEchConfigList(ALT_META_ECH_BYTES).base64],
      );

      // Past 12h stale window (+50_000_000ms) with upstream down -> returns SERVFAIL(2)
      cfDown = true;
      cfDelayMs = 0;
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 50_000_000 }),
      });
      const expiredCfRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4150 }), {
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await expiredCfRes.arrayBuffer())).rcode, 2);
    });
  });

  it('supports dynamic Vercel ECH probing (vercel-ech.com + VRC_CIDRS filter + strict publicName + h2 ALPN), *.vercel.app special routing, unlisted Vercel domains, and SERVFAIL vs allowPlaintextFallback', async () => {
    // 1. ECH unavailable (fail-all and spoofed-only) -> HTTPS(65) returns SERVFAIL(2) by default
    await withSpyMiniflare({}, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'])));
        }
        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fail-all' }),
      });
      const sfFailRes = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0x4201, edns: true }), {
        cf: { country: 'CN' },
      });
      assert.equal(sfFailRes.status, 200);
      const sfFailMsg = dns.parse(new Uint8Array(await sfFailRes.arrayBuffer()));
      assert.equal(sfFailMsg.rcode, 2);
      assert.deepEqual(dns.edns.ede.get(sfFailMsg), { code: 22, text: 'ECH config unavailable' });

      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'spoofed-only' }),
      });
      const sfSpoofRes = await postDohWire(mf, dns.query('vercel.com', 'HTTPS', { id: 0x4202, edns: true }), {
        cf: { country: 'CN' },
      });
      assert.equal(sfSpoofRes.status, 200);
      assert.equal(dns.parse(new Uint8Array(await sfSpoofRes.arrayBuffer())).rcode, 2);
    });

    // 2. allowPlaintextFallback: true degrades gracefully without ECH (both special *.vercel.app and unlisted Vercel domain)
    await withSpyMiniflare({ configMode: 'plaintext-fallback' }, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'])));
        }
        if (q.name === 'worker.vercel.182682.xyz' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.99'], 300)));
        }
        if (q.name === 'worker.vercel.182682.xyz' && q.rtype === dns.TYPES.AAAA) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }
        if (q.name === 'custom-vrc-pt.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = makeServiceHttpsRecord(q.name, {
            ttl: 120,
            alpn: ['h2'],
            ipv4hint: ['76.76.21.21'],
          });
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }
        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'spoofed-only' }),
      });

      const ptSpecialRes = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0x4203 }), {
        cf: { country: 'CN' },
      });
      assert.equal(ptSpecialRes.status, 200);
      const ptSpecialMsg = dns.parse(new Uint8Array(await ptSpecialRes.arrayBuffer()));
      assert.equal(ptSpecialMsg.rcode, 0, 'allowPlaintextFallback: true allows special Vercel HTTPS without ECH');
      assert.deepEqual(ech.extractHttpsEch(ptSpecialMsg), []);

      const ptCustomRes = await postDohWire(mf, dns.query('custom-vrc-pt.example', 'HTTPS', { id: 0x4204 }), {
        cf: { country: 'CN' },
      });
      assert.equal(ptCustomRes.status, 200);
      const ptCustomMsg = dns.parse(new Uint8Array(await ptCustomRes.arrayBuffer()));
      assert.equal(ptCustomMsg.rcode, 0, 'allowPlaintextFallback: true returns optimized plaintext record');
      assert.deepEqual(ech.extractHttpsEch(ptCustomMsg), []);
      assert.deepEqual(dns.svcb.getParam(ptCustomMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['76.76.21.99']);
    });

    // 3. Full Vercel ECH lifecycle: VRC_CIDRS probe target filtering, publicName failover & strict filtering,
    //    0 Stage-1 *.vercel.app (A, empty AAAA, HTTPS with h2 + ipv4hint + ECH), unlisted custom-vrc.example
    //    (Stage-1 h3,h2 + ipv6hint forced down to h2 + ipv4hint + ECH), cold-start A+HTTPS sync, L2 peer hit & 1h SWR.
    await withSpyMiniflare({ withPeer: true }, async (mf, ctrl) => {
      const stage1Seen = [];

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          assert.equal(dns.edns.ecs.get(qMsg), null, 'vercel-ech.com probe resolution must omit ECS');
          // 198.51.100.1 & 93.184.216.34 are NOT in VRC_CIDRS and must be skipped before probing
          return dnsWireResponse(
            makeDnsAnswerWire(
              qMsg,
              makeARecords(q.name, ['198.51.100.1', '93.184.216.34', '76.76.21.21', '76.76.21.22'], 300),
            ),
          );
        }
        if (q.name === 'worker.vercel.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.99'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }

        stage1Seen.push(`${q.name}:${q.rtype}`);

        if (q.name === 'app.vercel.app') {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.123'], 777)));
        }

        if (q.name === 'custom-vrc.example') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'], 300)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 120,
              mandatory: [dns.SVC_PARAMS.ALPN, dns.SVC_PARAMS.IPV4HINT, dns.SVC_PARAMS.IPV6HINT],
              alpn: ['h3', 'h2'],
              ipv4hint: ['76.76.21.21'],
              ipv6hint: ['2001:db8::1'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      // Non-CN passthrough still queries Stage-1 for app.vercel.app
      const usVrc = await postDohWire(mf, dns.query('app.vercel.app', 'A', { id: 0x4210 }), {
        cf: { country: 'US' },
      });
      const usVrcMsg = dns.parse(new Uint8Array(await usVrc.arrayBuffer()));
      assert.equal(usVrcMsg.answers[0].rdata.A.addr, '76.76.21.123');
      assert.equal(usVrcMsg.answers[0].ttl, 777);

      // CN special domain: 0 Stage-1 queries, cold-start A + HTTPS sync, fail-first-then-normal with mixed ECHConfigList
      stage1Seen.length = 0;
      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fail-first-then-normal', delayMs: 60 }),
      });

      let vrcATime = 0;
      let vrcHttpsTime = 0;
      const [coldVrcA, coldVrcHttps] = await Promise.all([
        postDohWire(mf, dns.query('app.vercel.app', 'A', { id: 0x4211 }), {
          cf: { country: 'CN' },
        }).then((r) => {
          vrcATime = performance.now();
          return r;
        }),
        postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0x4212 }), {
          cf: { country: 'CN' },
        }).then((r) => {
          vrcHttpsTime = performance.now();
          return r;
        }),
      ]);
      assert.equal(stage1Seen.length, 0, '*.vercel.app CN queries must skip Stage-1');
      assert.equal(coldVrcA.status, 200);
      assert.equal(coldVrcHttps.status, 200);
      assert.ok(
        Math.abs(vrcATime - vrcHttpsTime) < 45,
        `Cold-start Vercel A and HTTPS must synchronize (delta=${Math.abs(vrcATime - vrcHttpsTime).toFixed(1)}ms)`,
      );

      assert.deepEqual(
        dns.parse(new Uint8Array(await coldVrcA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['76.76.21.99'],
      );
      const coldVrcHttpsWire = new Uint8Array(await coldVrcHttps.arrayBuffer());
      const coldVrcHttpsMsg = dns.parse(coldVrcHttpsWire);
      const coldVrcSummary = ech.inspectHttps(coldVrcHttpsWire);
      assert.deepEqual(coldVrcSummary.alpn, ['h2']);
      assert.deepEqual(coldVrcSummary.echConfigs, [VRC_ECH_BASE64]);
      assert.deepEqual(dns.svcb.getParam(coldVrcHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['76.76.21.99']);
      assert.equal(dns.svcb.getParam(coldVrcHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);

      // Verify VRC_CIDRS filtering, serverName='vercel-ech.com', alpn=['h2'], and failover from 76.76.21.21 -> 76.76.21.22
      const vrcStats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.deepEqual(vrcStats.echProbeTargets, [
        { hostname: '76.76.21.21', serverName: 'vercel-ech.com', alpn: ['h2'] },
        { hostname: '76.76.21.22', serverName: 'vercel-ech.com', alpn: ['h2'] },
      ]);

      // *.vercel.app / vercel.com / *.vercel-dns.com AAAA -> empty NOERROR with 0 upstream queries
      for (const specialVrcDomain of ['app.vercel.app', 'vercel.com', 'ns1.vercel-dns.com']) {
        const aaaaRes = await postDohWire(mf, dns.query(specialVrcDomain, 'AAAA', { id: 0x4213 }), {
          cf: { country: 'CN' },
        });
        const aaaaMsg = dns.parse(new Uint8Array(await aaaaRes.arrayBuffer()));
        assert.equal(aaaaMsg.rcode, 0);
        assert.equal(aaaaMsg.answers.length, 0);
      }
      assert.equal(stage1Seen.length, 0);

      // Unlisted custom Vercel domain: Stage-1 classifies via VRC_CIDRS, forces alpn=['h2'], strips ipv6hint, injects VRC ECH
      const customHttpsRes = await postDohWire(mf, dns.query('custom-vrc.example', 'HTTPS', { id: 0x4214 }), {
        cf: { country: 'CN' },
      });
      const customHttpsWire = new Uint8Array(await customHttpsRes.arrayBuffer());
      const customHttpsMsg = dns.parse(customHttpsWire);
      const customHttpsSummary = ech.inspectHttps(customHttpsWire);
      assert.deepEqual(customHttpsSummary.alpn, ['h2']);
      assert.deepEqual(customHttpsSummary.echConfigs, [VRC_ECH_BASE64]);
      assert.deepEqual(dns.svcb.getParam(customHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['76.76.21.99']);
      assert.equal(dns.svcb.getParam(customHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);
      assert.deepEqual(dns.svcb.getParam(customHttpsMsg.answers[0], dns.SVC_PARAMS.MANDATORY), [
        dns.SVC_PARAMS.ALPN,
        dns.SVC_PARAMS.IPV4HINT,
      ]);

      // Peer isolate hits L2 caches.default for vrc:vercel-ech.com (0 peer probe calls)
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const peer = await mf.getWorker('peer');
      const peerVrcRes = await peer.fetch(`https://superdoh.test${ENTRANCE}`, {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE, 'X-Test-Country': 'CN' },
        body: dns.query('vercel.com', 'HTTPS', { id: 0x4215 }),
      });
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await peerVrcRes.arrayBuffer())), [VRC_ECH_BASE64]);
      const peerVrcStats = await (await peer.fetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(peerVrcStats.echProbeCalls, 0);

      // Clock shift SWR: at +3_700_000ms (> 1h fresh, < 12h stale), serves stale VRC_ECH_BASE64 immediately + waitUntil refreshes to ALT_VRC_ECH_BASE64
      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'alt', delayMs: 60 }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 3_700_000 }),
      });
      const vrcSwrRes = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0x4216 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await vrcSwrRes.arrayBuffer())), [VRC_ECH_BASE64]);
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const vrcRefreshedRes = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0x4217 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        ech.extractHttpsEch(new Uint8Array(await vrcRefreshedRes.arrayBuffer())),
        [ALT_VRC_ECH_BASE64],
      );
    });
  });
});

// ============================================================================
// Slice 4: Unified {v4, v6} IP Optimization & 3-Record Synchronous Replacement
// ============================================================================

describe('Slice 4: Unified {v4, v6} IP Optimizers & Synchronous 3-Record Replacement', () => {
  it('optimizes cf/cft/vrc preferred domains (dual-stack vs v4Only, /0 opt-out, CompiledCidrs filter, 3m-30m TTL, Stage-1 fallback, L2 AddressSet roundtrip)', async () => {
    await withSpyMiniflare({ withPeer: true }, async (mf, ctrl) => {
      const seenPreferredQueries = [];
      let failCftPreferred = false;

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com') {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          assert.equal(dns.edns.ecs.get(qMsg), null, 'vercel-ech.com probe resolution must omit ECS');
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'], 300)));
        }

        if (q.name === 'icook.tw') {
          seenPreferredQueries.push({ name: q.name, rtype: q.rtype, ecs: dns.edns.ecs.get(qMsg) });
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74', '198.51.100.99'], 60)),
            );
          }
        }

        if (q.name === 'cloudflare.182682.xyz') {
          seenPreferredQueries.push({ name: q.name, rtype: q.rtype, ecs: dns.edns.ecs.get(qMsg) });
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47', '198.51.100.99'], 60)),
            );
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::47', '2001:db8::99'], 60)),
            );
          }
        }

        if (q.name === 'worker.cloudfront.182682.xyz') {
          seenPreferredQueries.push({ name: q.name, rtype: q.rtype, ecs: dns.edns.ecs.get(qMsg) });
          if (failCftPreferred) return new MfResponse('cft down', { status: 503 });
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['13.32.10.10', '198.51.100.1'], 240)),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }

        if (q.name === 'worker.vercel.182682.xyz') {
          seenPreferredQueries.push({ name: q.name, rtype: q.rtype, ecs: dns.edns.ecs.get(qMsg) });
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.99'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }

        // Stage 1 for dual-stack CIDR-classified domains
        if (q.name === 'dualstack-cf.example') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.1.1'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::1'], 300)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord('origin.dualstack-cf.example', {
              ttl: 120,
              mandatory: [
                dns.SVC_PARAMS.ALPN,
                dns.SVC_PARAMS.NO_DEFAULT_ALPN,
                dns.SVC_PARAMS.IPV4HINT,
                dns.SVC_PARAMS.IPV6HINT,
              ],
              alpn: ['h3', 'h2'],
              noDefaultAlpn: true,
              ipv4hint: ['104.16.1.1'],
              ipv6hint: ['2606:4700::1'],
            });
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                {
                  name: q.name,
                  rtype: dns.TYPES.CNAME,
                  class: 1,
                  ttl: 120,
                  rdata: { Cname: { cname: 'origin.dualstack-cf.example' } },
                },
                {
                  name: q.name,
                  rtype: dns.TYPES.RRSIG,
                  class: 1,
                  ttl: 120,
                  rdata: makeRrsigRdata(dns.TYPES.CNAME, q.name),
                },
                rec,
                {
                  name: 'origin.dualstack-cf.example',
                  rtype: dns.TYPES.RRSIG,
                  class: 1,
                  ttl: 120,
                  rdata: makeRrsigRdata(dns.TYPES.HTTPS, q.name),
                },
              ], { flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.AD }),
            );
          }
        }

        if (q.name === 'cft-site.example' || q.name === 'cft-fallback.example') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['13.32.1.1'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            // Upstream returns AAAA, but preferred V6 is empty -> must be overridden to empty NOERROR!
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2600:9000::1'], 300)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 120,
              mandatory: [dns.SVC_PARAMS.IPV4HINT, dns.SVC_PARAMS.IPV6HINT],
              alpn: ['h2'],
              ipv4hint: ['13.32.1.1'],
              ipv6hint: ['2600:9000::1'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        if (q.name === 'cft-alias-only.example' && q.rtype === dns.TYPES.HTTPS) {
          const aliasRec = makeServiceHttpsRecord('alias.cft-alias-only.example', {
            priority: 0,
            target: 'target.cft-alias-only.example',
          });
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: q.name,
                rtype: dns.TYPES.CNAME,
                class: 1,
                ttl: 120,
                rdata: { Cname: { cname: 'alias.cft-alias-only.example' } },
              },
              aliasRec,
            ]),
          );
        }
        if (q.name === 'cft-alias-only.example' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['13.32.1.2'], 300)));
        }

        if (q.name === 'nodeseek-v4.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = makeServiceHttpsRecord(q.name, {
            ttl: 300,
            alpn: ['h2'],
            ipv4hint: ['104.26.10.72'],
          });
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }

        if (q.name === 'vrc-site.example') {
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 300,
              alpn: ['h3', 'h2'],
              ipv4hint: ['76.76.21.21'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'], 300)));
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      // 1. x.com (v4Only: true, preferredDomain: 'icook.tw'):
      //    AAAA fast-path returns empty NOERROR with 0 preferred lookups;
      //    A queries ONLY TYPES.A on icook.tw with domestic /24 ECS, filters out 198.51.100.99, and clamps TTL 60 -> 180s
      const xAaaa = await postDohWire(mf, dns.query('x.com', 'AAAA', { id: 0x5001 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const xAaaaMsg = dns.parse(new Uint8Array(await xAaaa.arrayBuffer()));
      assert.equal(xAaaaMsg.rcode, 0);
      assert.equal(xAaaaMsg.answers.length, 0);
      assert.equal(seenPreferredQueries.length, 0, 'x.com v4Only AAAA fast-path must make 0 IP optimization lookups');

      const xA = await postDohWire(mf, dns.query('x.com', 'A', { id: 0x5002 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const xAMsg = dns.parse(new Uint8Array(await xA.arrayBuffer()));
      assert.deepEqual(xAMsg.answers.map((a) => a.rdata.A.addr), ['104.20.28.74']);
      assert.equal(xAMsg.answers[0].ttl, 180, 'Preferred TTL 60 must be clamped up to 180s (3m)');
      assert.equal(seenPreferredQueries.some((q) => q.name === 'icook.tw' && q.rtype === dns.TYPES.A), true);
      assert.equal(seenPreferredQueries.some((q) => q.name === 'icook.tw' && q.rtype === dns.TYPES.AAAA), false);
      assert.deepEqual(seenPreferredQueries[0].ecs, { address: '203.0.114.0', sourcePrefix: 24, scopePrefix: 0 });

      // 2. Dual-stack CF CIDR-classified domain (public CN IPv4 client): 3-record synchronous replacement across A, AAAA, HTTPS(65)
      const dsA = await postDohWire(mf, dns.query('dualstack-cf.example', 'A', { id: 0x5010 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await dsA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['104.18.33.47'],
      );

      const dsAaaa = await postDohWire(mf, dns.query('dualstack-cf.example', 'AAAA', { id: 0x5011 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await dsAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
        ['2606:4700::47'],
      );

      const dsHttps = await postDohWire(mf, dns.query('dualstack-cf.example', 'HTTPS', { id: 0x5012 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const dsHttpsWire = new Uint8Array(await dsHttps.arrayBuffer());
      const dsHttpsMsg = dns.parse(dsHttpsWire);
      assert.equal(dsHttpsMsg.flags & dns.FLAGS.AD, 0);
      assert.equal(dsHttpsMsg.answers.length, 1);
      assert.equal(dsHttpsMsg.answers[0].name, 'dualstack-cf.example');
      assert.equal(dsHttpsMsg.answers[0].rdata.Https.target, '.');
      assert.deepEqual(ech.inspectHttps(dsHttpsWire).alpn, ['h3', 'h2']);
      assert.equal(dns.svcb.getParam(dsHttpsMsg.answers[0], dns.SVC_PARAMS.NO_DEFAULT_ALPN), undefined);
      assert.deepEqual(dns.svcb.getParam(dsHttpsMsg.answers[0], dns.SVC_PARAMS.MANDATORY), [
        dns.SVC_PARAMS.ALPN,
        dns.SVC_PARAMS.IPV4HINT,
        dns.SVC_PARAMS.IPV6HINT,
      ]);
      assert.deepEqual(dns.svcb.getParam(dsHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['104.18.33.47']);
      assert.deepEqual(dns.svcb.getParam(dsHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), ['2606:4700::47']);
      assert.deepEqual(ech.extractHttpsEch(dsHttpsMsg), [CF_ECH_BASE64]);

      // Verify AddressSet survives L2 caches.default JSON roundtrip in peer isolate
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const peer = await mf.getWorker('peer');
      const prefCountBeforePeer = seenPreferredQueries.length;
      const peerDsAaaa = await peer.fetch(`https://superdoh.test${ENTRANCE}`, {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          'CF-Connecting-IP': '203.0.114.88',
          'X-Test-Country': 'CN',
        },
        body: dns.query('dualstack-cf.example', 'AAAA', { id: 0x5013 }),
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await peerDsAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
        ['2606:4700::47'],
      );
      assert.equal(seenPreferredQueries.length, prefCountBeforePeer, 'Peer isolate must reuse L2 AddressSet');

      // 3. CFT with empty V6: A classifies cft-site.example as 'cft' and optimizes to 13.32.10.10;
      //    then AAAA overrides upstream AAAA to empty NOERROR, and HTTPS removes ipv6hint & prunes mandatory key 6
      const cftA = await postDohWire(mf, dns.query('cft-site.example', 'A', { id: 0x5019 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await cftA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['13.32.10.10'],
      );

      const cftAaaa = await postDohWire(mf, dns.query('cft-site.example', 'AAAA', { id: 0x5020 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await cftAaaa.arrayBuffer())).answers.length, 0);

      const cftHttps = await postDohWire(mf, dns.query('cft-site.example', 'HTTPS', { id: 0x5021 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const cftHttpsMsg = dns.parse(new Uint8Array(await cftHttps.arrayBuffer()));
      assert.deepEqual(dns.svcb.getParam(cftHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['13.32.10.10']);
      assert.equal(dns.svcb.getParam(cftHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);
      assert.deepEqual(dns.svcb.getParam(cftHttpsMsg.answers[0], dns.SVC_PARAMS.MANDATORY), [dns.SVC_PARAMS.IPV4HINT]);

      // 4. Non-ECH CFT AliasMode-only HTTPS -> stripped to clean empty NOERROR (ANCOUNT = 0)
      const cftAliasRes = await postDohWire(mf, dns.query('cft-alias-only.example', 'HTTPS', { id: 0x5022 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const cftAliasMsg = dns.parse(new Uint8Array(await cftAliasRes.arrayBuffer()));
      assert.equal(cftAliasMsg.rcode, 0);
      assert.equal(cftAliasMsg.answers.length, 0);

      // 5. VRC + client /0 ECS opt-out attaches explicit 0.0.0.0/0 on preferred domain query
      const vrcOptOut = dns.rr.createMessage({
        id: 0x5030,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'vrc-site.example', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(vrcOptOut, { udpPayloadSize: 4096 });
      dns.edns.ecs.set(vrcOptOut, { address: '0.0.0.0', sourcePrefix: 0, scopePrefix: 0 });
      const vrcRes = await postDohWire(mf, dns.encode(vrcOptOut), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await vrcRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['76.76.21.99'],
      );
      const lastVrcPref = seenPreferredQueries.findLast((q) => q.name === 'worker.vercel.182682.xyz');
      assert.deepEqual(lastVrcPref.ecs, { address: '0.0.0.0', sourcePrefix: 0, scopePrefix: 0 });
      const vrcHttpsRes = await postDohWire(mf, dns.query('vrc-site.example', 'HTTPS', { id: 0x5031 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const vrcHttpsWire = new Uint8Array(await vrcHttpsRes.arrayBuffer());
      const vrcHttpsMsg = dns.parse(vrcHttpsWire);
      assert.deepEqual(ech.inspectHttps(vrcHttpsWire).alpn, ['h2']);
      assert.deepEqual(ech.extractHttpsEch(vrcHttpsMsg), [VRC_ECH_BASE64]);
      assert.deepEqual(dns.svcb.getParam(vrcHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['76.76.21.99']);

      // 6. CFT Stage-1 fallback when preferred fails (using distinct ECS client IP for cache miss)
      failCftPreferred = true;
      const cftFallbackRes = await postDohWire(mf, dns.query('cft-fallback.example', 'A', { id: 0x5040 }), {
        headers: { 'CF-Connecting-IP': '203.0.115.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await cftFallbackRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['13.32.1.1'],
      );

      // 7. IPv4-only CF domain with H3 disabled (authoritative HTTPS has alpn=['h2'], ipv4hint only, no ipv6hint):
      //    preserves alpn=['h2'], optimizes ipv4hint via cloudflare.182682.xyz, injects CF ECH, and does NOT inject ipv6hint
      const nsHttps = await postDohWire(mf, dns.query('nodeseek-v4.example', 'HTTPS', { id: 0x5041 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      const nsHttpsWire = new Uint8Array(await nsHttps.arrayBuffer());
      const nsHttpsMsg = dns.parse(nsHttpsWire);
      assert.deepEqual(ech.inspectHttps(nsHttpsWire).alpn, ['h2']);
      assert.deepEqual(dns.svcb.getParam(nsHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), ['104.18.33.47']);
      assert.equal(dns.svcb.getParam(nsHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);
      assert.deepEqual(ech.extractHttpsEch(nsHttpsMsg), [CF_ECH_BASE64]);
    });
  });

  it('optimizes Meta via JP-IIJ + KR-KT + HK-HKT + US-SJC v4Only role-carrier ECS (pure region-order deduplication without 57.144.0.0/14 reordering, >6 custom batching & optional preferredDomains.meta), Google proxy rules, and passthrough for non-A/AAAA/HTTPS qtypes', async () => {
    // 1. Default Meta multi-region ECS + Google proxy rules + TXT/MX passthrough
    await withSpyMiniflare({}, async (mf, ctrl) => {
      const metaEcsCalls = [];
      let metaInFlight = 0;
      let maxMetaInFlight = 0;
      let googleHostLookups = 0;

      ctrl.setOutbound(async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'])));
        }

        if (q.name === 'z-p42-instagram.c10r.instagram.com' && q.rtype === dns.TYPES.A) {
          assert.equal(host, 'dns.google', 'Meta multi-region ECS must query primary upstream only');
          metaInFlight++;
          maxMetaInFlight = Math.max(maxMetaInFlight, metaInFlight);
          try {
            const ecs = dns.edns.ecs.get(qMsg);
            metaEcsCalls.push(`${ecs?.address}:${q.rtype}`);
            if (ecs?.address === '210.130.1.0') {
              await sleep(8);
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.248.34', '198.51.100.250'], 60)),
              );
            }
            if (ecs?.address === '168.126.63.0') {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.145.20.34'], 60)),
              );
            }
            if (ecs?.address === '218.102.0.0') {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.188.34'], 60)),
              );
            }
            if (ecs?.address === '208.67.222.0') {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.96.34', '198.51.100.250'], 60)),
              );
            }
          } finally {
            metaInFlight--;
          }
        }

        if (q.name === 'star-mini.c10r.facebook.com' && q.rtype === dns.TYPES.A) {
          const ecs = dns.edns.ecs.get(qMsg)?.address;
          if (ecs === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.244.1'], 60)));
          }
          if (ecs === '168.126.63.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.145.12.1', '163.70.128.35'], 60)));
          }
          if (ecs === '218.102.0.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.0.35', '57.144.64.1'], 60)));
          }
          if (ecs === '208.67.222.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['31.13.87.36', '157.240.0.35'], 60)));
          }
        }

        if (q.name === 'meta-h3.example') {
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 300,
              alpn: ['h3', 'h2'],
              ipv4hint: ['57.144.44.1'],
              ipv6hint: ['2a03:2880:f38c:22:face:b00c:0:4420'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a03:2880:f38c:22:face:b00c:0:4420'], 300)),
            );
          }
        }

        if (q.name === 'instagram.com' && q.rtype === dns.TYPES.MX) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: 'instagram.com',
                rtype: dns.TYPES.MX,
                class: 1,
                ttl: 999,
                rdata: { Mx: { preference: 10, exchange: 'mail.instagram.com' } },
              },
            ]),
          );
        }

        if (q.name === 'x.com' && q.rtype === dns.TYPES.TXT) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: 'x.com',
                rtype: dns.TYPES.TXT,
                class: 1,
                ttl: 654,
                rdata: { Txt: ['v=spf1 -all'] },
              },
            ]),
          );
        }

        if (q.name === 'google.spacetime.cc.cd') {
          googleHostLookups++;
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a00:1450:4010:c0a::b5'], 300)),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.100'], 300)));
        }

        // Domestic CN_CIDRS Google nodes
        if (q.name === 'dl.google.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.151.161'], 210)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
        }
        if (q.name === 'www.gstatic.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.150.34'], 210)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
        }
        if (q.name === 'fonts.gstatic.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['202.101.48.98'], 240)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['240e:983:1a04:7::1002'], 240)),
            );
          }
        }
        // Domestic CN_CIDRS YouTube edge passthrough check
        if (q.name === 'cn-edge.youtube.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.151.161'], 222)));
        }

        // YouTube GGC domains (googlevideo.com, c.youtube.com): must query AAAA WITHOUT ECS
        if (
          q.name === 'rr4---sn-oguelnze.googlevideo.com' ||
          q.name === 'rr3---sn-oguesndl.c.youtube.com'
        ) {
          assert.equal(q.rtype, dns.TYPES.AAAA, `${q.name} must only query upstream AAAA`);
          assert.equal(dns.edns.ecs.get(qMsg), null, `${q.name} must query upstream WITHOUT ECS`);
          if (q.name === 'rr4---sn-oguelnze.googlevideo.com') {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                {
                  name: q.name,
                  rtype: dns.TYPES.CNAME,
                  class: 1,
                  ttl: 180,
                  rdata: { Cname: { cname: 'rr4.sn-oguelnze.googlevideo.com' } },
                },
                ...makeAaaaRecords('rr4.sn-oguelnze.googlevideo.com', ['2404:6800:4004:29::9'], 180),
              ]),
            );
          }
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4004:29::9'], 180)),
          );
        }

        // Overseas YOUTUBE_HYBRID_DOMAINS (A -> ['8.137.102.117', '47.102.115.14'], AAAA -> spacetime v6, HTTPS -> h3/h2 ipv6hint)
        if (
          [
            'www.youtube.com',
            'youtube.com.hk',
            'youtube.com.tw',
            'youtube-nocookie.com',
            'youtubei.googleapis.com',
            'i.ytimg.com',
            'ytimg.l.google.com',
            'yt3.ggpht.com',
            'youtu.be',
            'yt.be',
            'g.co',
            'goo.gl',
            'gcr.io',
            'web.dev',
            'translate.goog',
            'usercontent.goog',
            'pki.goog',
          ].includes(q.name)
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.80.14'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4008:c13::8a'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            if (q.name === 'www.youtube.com') {
              const rec = makeServiceHttpsRecord(q.name, {
                alpn: ['h3', 'h2'],
                ipv4hint: ['142.250.80.14'],
              });
              return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
            }
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
        }

        // Overseas GOOGLE_RELAY_DOMAINS (SNI-blocked / AI geo-locked)
        if (
          [
            'gemini.google.com',
            'www.google.com',
            'google.com',
            'google.com.hk',
          ].includes(q.name)
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.80.14'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4008:c13::8a'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS && q.name === 'www.google.com') {
            const rec = makeServiceHttpsRecord('www.google.com', {
              alpn: ['h3', 'h2'],
              ipv4hint: ['142.250.80.14'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        // Overseas GOOGLE_DIRECT_DOMAINS (SNI-unblocked GFE)
        if (
          [
            'www.google.com.hk',
            'scholar.google.com',
            'encrypted-tbn0.gstatic.com',
            'ajax.googleapis.com',
            'youtube.googleapis.com',
            'i9.ytimg.com',
            's.ytimg.com',
            'yt4.ggpht.com',
          ].includes(q.name)
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['172.253.117.199'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            if (q.name === 'scholar.google.com') {
              return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
            }
            if (q.name === 'www.google.com.hk') {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2607:f8b0:400e:c0a::c7'], 300)),
              );
            }
          }
        }

        if (q.name === 'nxdomain.google.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
        }

        if (q.name === 'g.cn' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['203.208.40.66'], 300)));
        }

        if (q.name === 'go.dev' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['216.239.32.21'], 300)));
        }

        return new MfResponse(`unexpected ${host} ${q.name}:${q.rtype}`, { status: 500 });
      });

      // Meta A & AAAA: JP-IIJ -> KR-KT -> HK-HKT -> US-SJC v4Only proximity order, filtered to META_CIDRS, deduplicated, TTL 1200 (20m)
      const igA = await postDohWire(mf, dns.query('instagram.com', 'A', { id: 0x5101 }), {
        cf: { country: 'CN' },
      });
      const igAMsg = dns.parse(new Uint8Array(await igA.arrayBuffer()));
      assert.deepEqual(igAMsg.answers.map((a) => a.rdata.A.addr), [
        '57.144.248.34',
        '57.145.20.34',
        '57.144.188.34',
        '57.144.96.34',
      ]);
      assert.equal(igAMsg.answers[0].ttl, 1200);
      assert.ok(maxMetaInFlight >= 1 && maxMetaInFlight <= 6, `Meta ECS concurrency ${maxMetaInFlight} must be <= 6`);
      assert.deepEqual(metaEcsCalls, [
        `210.130.1.0:${dns.TYPES.A}`,
        `168.126.63.0:${dns.TYPES.A}`,
        `218.102.0.0:${dns.TYPES.A}`,
        `208.67.222.0:${dns.TYPES.A}`,
      ]);

      const igAaaa = await postDohWire(mf, dns.query('instagram.com', 'AAAA', { id: 0x5100 }), {
        cf: { country: 'CN' },
      });
      const igAaaaMsg = dns.parse(new Uint8Array(await igAaaa.arrayBuffer()));
      assert.equal(igAaaaMsg.rcode, 0);
      assert.equal(igAaaaMsg.answers.length, 0, 'Meta v4Only AAAA must return empty NOERROR');

      // Meta HTTPS(65) injects Meta ECH + ipv4hint (no ipv6hint) from JP-first proximity-ordered Meta IPs
      const igHttps = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0x5102 }), {
        cf: { country: 'CN' },
      });
      const igHttpsMsg = dns.parse(new Uint8Array(await igHttps.arrayBuffer()));
      assert.deepEqual(dns.svcb.getParam(igHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), [
        '57.144.248.34',
        '57.145.20.34',
        '57.144.188.34',
        '57.144.96.34',
      ]);
      assert.equal(dns.svcb.getParam(igHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);
      assert.equal(ech.extractHttpsEch(igHttpsMsg).length, 1);

      // Meta pure region-order deduplication: NO 57.144.0.0/14 reordering — JP->KR->HK->US order preserved
      const fbA = await postDohWire(mf, dns.query('www.facebook.com', 'A', { id: 0x5110 }), {
        cf: { country: 'CN' },
      });
      const fbAMsg = dns.parse(new Uint8Array(await fbA.arrayBuffer()));
      assert.deepEqual(fbAMsg.answers.map((a) => a.rdata.A.addr), [
        '57.144.244.1',
        '57.145.12.1',
        '163.70.128.35',
        '157.240.0.35',
        '57.144.64.1',
        '31.13.87.36',
      ]);

      const fbAaaa = await postDohWire(mf, dns.query('www.facebook.com', 'AAAA', { id: 0x5111 }), {
        cf: { country: 'CN' },
      });
      const fbAaaaMsg = dns.parse(new Uint8Array(await fbAaaa.arrayBuffer()));
      assert.equal(fbAaaaMsg.rcode, 0);
      assert.equal(fbAaaaMsg.answers.length, 0);

      const fbHttps = await postDohWire(mf, dns.query('www.facebook.com', 'HTTPS', { id: 0x5112 }), {
        cf: { country: 'CN' },
      });
      const fbHttpsMsg = dns.parse(new Uint8Array(await fbHttps.arrayBuffer()));
      assert.deepEqual(dns.svcb.getParam(fbHttpsMsg.answers[0], dns.SVC_PARAMS.IPV4HINT), [
        '57.144.244.1',
        '57.145.12.1',
        '163.70.128.35',
        '157.240.0.35',
        '57.144.64.1',
        '31.13.87.36',
      ]);
      assert.equal(dns.svcb.getParam(fbHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);

      // Meta Stage-1 CIDR-classified domain whose upstream HTTPS had alpn=['h3', 'h2'] enforces v4Only + alpn=['h2'] + Role 2 IPs
      const metaH3Https = await postDohWire(mf, dns.query('meta-h3.example', 'HTTPS', { id: 0x5105 }), {
        cf: { country: 'CN' },
      });
      const metaH3Wire = new Uint8Array(await metaH3Https.arrayBuffer());
      const metaH3Summary = ech.inspectHttps(metaH3Wire);
      assert.deepEqual(metaH3Summary.alpn, ['h2']);
      assert.equal(ech.extractHttpsEch(metaH3Wire).length, 1);
      assert.deepEqual(metaH3Summary.ipv6Hints, []);
      assert.deepEqual(
        metaH3Summary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['57.144.244.1', '57.145.12.1', '163.70.128.35', '157.240.0.35', '57.144.64.1', '31.13.87.36'],
      );

      // Unlisted Stage-1 META_CIDRS AAAA also enforces v4Only (empty NOERROR)
      const metaH3Aaaa = await postDohWire(mf, dns.query('meta-h3.example', 'AAAA', { id: 0x5106 }), {
        cf: { country: 'CN' },
      });
      const metaH3AaaaMsg = dns.parse(new Uint8Array(await metaH3Aaaa.arrayBuffer()));
      assert.equal(metaH3AaaaMsg.rcode, 0);
      assert.equal(metaH3AaaaMsg.answers.length, 0);

      // Google domestic CN_CIDRS passthrough (query www.gstatic.com AAAA FIRST on cold cache before A!)
      const gstaticAaaa = await postDohWire(mf, dns.query('www.gstatic.com', 'AAAA', { id: 0x5103 }), {
        cf: { country: 'CN' },
      });
      const gstaticAaaaMsg = dns.parse(new Uint8Array(await gstaticAaaa.arrayBuffer()));
      assert.equal(gstaticAaaaMsg.rcode, 0);
      assert.equal(
        gstaticAaaaMsg.answers.length,
        0,
        'www.gstatic.com cold AAAA must fall back to A, detect CN_CIDRS, and stay empty NOERROR',
      );

      const gstaticA = await postDohWire(mf, dns.query('www.gstatic.com', 'A', { id: 0x5104 }), {
        cf: { country: 'CN' },
      });
      const gstaticAMsg = dns.parse(new Uint8Array(await gstaticA.arrayBuffer()));
      assert.deepEqual(gstaticAMsg.answers.map((a) => a.rdata.A.addr), ['180.163.150.34']);
      assert.equal(gstaticAMsg.answers[0].ttl, 210);

      const dlA = await postDohWire(mf, dns.query('dl.google.com', 'A', { id: 0x5105 }), {
        cf: { country: 'CN' },
      });
      const dlAMsg = dns.parse(new Uint8Array(await dlA.arrayBuffer()));
      assert.deepEqual(dlAMsg.answers.map((a) => a.rdata.A.addr), ['180.163.151.161']);
      assert.equal(dlAMsg.answers[0].ttl, 210);

      const dlAaaa = await postDohWire(mf, dns.query('dl.google.com', 'AAAA', { id: 0x5106 }), {
        cf: { country: 'CN' },
      });
      const dlAaaaMsg = dns.parse(new Uint8Array(await dlAaaa.arrayBuffer()));
      assert.equal(dlAaaaMsg.rcode, 0);
      assert.equal(dlAaaaMsg.answers.length, 0);

      const fontsA = await postDohWire(mf, dns.query('fonts.gstatic.com', 'A', { id: 0x5107 }), {
        cf: { country: 'CN' },
      });
      const fontsAMsg = dns.parse(new Uint8Array(await fontsA.arrayBuffer()));
      assert.deepEqual(fontsAMsg.answers.map((a) => a.rdata.A.addr), ['202.101.48.98']);
      assert.equal(fontsAMsg.answers[0].ttl, 240);

      const fontsAaaa = await postDohWire(mf, dns.query('fonts.gstatic.com', 'AAAA', { id: 0x5108 }), {
        cf: { country: 'CN' },
      });
      const fontsAaaaMsg = dns.parse(new Uint8Array(await fontsAaaa.arrayBuffer()));
      assert.deepEqual(fontsAaaaMsg.answers.map((a) => a.rdata.Aaaa.addr), ['240e:983:1a04:7::1002']);
      assert.equal(fontsAaaaMsg.answers[0].ttl, 240);

      // YouTube Hybrid (Overseas GFE -> A = ['8.137.102.117', '47.102.115.14'], AAAA = spacetime v6, HTTPS = h3/h2 + ipv6hint only)
      const cnYtEdgeA = await postDohWire(mf, dns.query('cn-edge.youtube.com', 'A', { id: 0x5109 }), {
        cf: { country: 'CN' },
      });
      const cnYtEdgeAMsg = dns.parse(new Uint8Array(await cnYtEdgeA.arrayBuffer()));
      assert.deepEqual(cnYtEdgeAMsg.answers.map((a) => a.rdata.A.addr), ['180.163.151.161']);
      assert.equal(cnYtEdgeAMsg.answers[0].ttl, 222);

      for (const hybridDomain of [
        'www.youtube.com',
        'youtube.com.hk',
        'youtube.com.tw',
        'youtube-nocookie.com',
        'youtubei.googleapis.com',
        'i.ytimg.com',
        'ytimg.l.google.com',
        'yt3.ggpht.com',
        'youtu.be',
        'yt.be',
        'g.co',
        'goo.gl',
        'gcr.io',
        'web.dev',
        'translate.goog',
        'usercontent.goog',
        'pki.goog',
      ]) {
        const hybA = await postDohWire(mf, dns.query(hybridDomain, 'A', { id: 0x5130 }), {
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await hybA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['8.137.102.117', '47.102.115.14'],
          `${hybridDomain} A must resolve to IPv4 relay pool ['8.137.102.117', '47.102.115.14']`,
        );

        const hybAaaa = await postDohWire(mf, dns.query(hybridDomain, 'AAAA', { id: 0x5131 }), {
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await hybAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
          ['2a00:1450:4010:c0a::b5'],
          `${hybridDomain} AAAA must resolve to google.spacetime.cc.cd IPv6`,
        );

        const hybHttps = await postDohWire(mf, dns.query(hybridDomain, 'HTTPS', { id: 0x5132 }), {
          cf: { country: 'CN' },
        });
        const hybHttpsWire = new Uint8Array(await hybHttps.arrayBuffer());
        const hybSummary = ech.inspectHttps(hybHttpsWire);
        assert.equal(hybSummary.serviceModeCount, 1, `${hybridDomain} HTTPS must synthesize 1 ServiceMode record`);
        assert.deepEqual(hybSummary.alpn, ['h3', 'h2']);
        assert.deepEqual(
          hybSummary.ipv6Hints.map((b) => Array.from(b)),
          [Array.from(dns.ip.parseBytes('2a00:1450:4010:c0a::b5'))],
        );
        assert.deepEqual(hybSummary.ipv4Hints, [], `${hybridDomain} HTTPS must omit ipv4hint`);
        assert.deepEqual(hybSummary.echConfigs, [], `${hybridDomain} HTTPS must omit echConfigs`);
        const hybHttpsMsg = dns.parse(hybHttpsWire);
        assert.deepEqual(
          dns.svcb.getParam(hybHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT),
          ['2a00:1450:4010:c0a::b5'],
        );
      }

      // YouTube GGC (googlevideo.com, c.youtube.com -> empty A, no-ECS flattened AAAA, h3/h2 ipv6hint HTTPS)
      for (const ggcDomain of [
        'rr4---sn-oguelnze.googlevideo.com',
        'rr3---sn-oguesndl.c.youtube.com',
      ]) {
        const ggcA = await postDohWire(mf, dns.query(ggcDomain, 'A', { id: 0x5133 }), {
          cf: { country: 'CN' },
        });
        const ggcAMsg = dns.parse(new Uint8Array(await ggcA.arrayBuffer()));
        assert.equal(ggcAMsg.rcode, 0);
        assert.equal(ggcAMsg.answers.length, 0, `${ggcDomain} A must return flat empty NOERROR`);

        const ggcAaaa = await postDohWire(mf, dns.query(ggcDomain, 'AAAA', { id: 0x5134 }), {
          cf: { country: 'CN' },
        });
        const ggcAaaaMsg = dns.parse(new Uint8Array(await ggcAaaa.arrayBuffer()));
        assert.equal(ggcAaaaMsg.rcode, 0);
        assert.deepEqual(
          ggcAaaaMsg.answers.map((a) => ({ name: a.name, rtype: a.rtype, addr: a.rdata.Aaaa.addr })),
          [{ name: ggcDomain, rtype: dns.TYPES.AAAA, addr: '2404:6800:4004:29::9' }],
          `${ggcDomain} AAAA must flatten CNAMEs and return no-ECS IPv6`,
        );

        const ggcHttps = await postDohWire(mf, dns.query(ggcDomain, 'HTTPS', { id: 0x5135 }), {
          cf: { country: 'CN' },
        });
        const ggcHttpsWire = new Uint8Array(await ggcHttps.arrayBuffer());
        const ggcSummary = ech.inspectHttps(ggcHttpsWire);
        assert.equal(ggcSummary.serviceModeCount, 1);
        assert.deepEqual(ggcSummary.alpn, ['h3', 'h2']);
        assert.deepEqual(
          ggcSummary.ipv6Hints.map((b) => Array.from(b)),
          [Array.from(dns.ip.parseBytes('2404:6800:4004:29::9'))],
        );
        assert.deepEqual(ggcSummary.ipv4Hints, []);
        assert.deepEqual(ggcSummary.echConfigs, []);
        const ggcHttpsMsg = dns.parse(ggcHttpsWire);
        assert.equal(ggcHttpsMsg.answers[0].name, ggcDomain);
        assert.deepEqual(
          dns.svcb.getParam(ggcHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT),
          ['2404:6800:4004:29::9'],
        );
      }

      // Google Tier 1 (Overseas SNI-blocked & AI geo-locked -> ['8.137.102.117', '47.102.115.14'], v4Only=true -> empty NOERROR on AAAA!)
      for (const relayDomain of [
        'gemini.google.com',
        'www.google.com',
        'google.com',
        'google.com.hk',
      ]) {
        const relA = await postDohWire(mf, dns.query(relayDomain, 'A', { id: 0x5110 }), {
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await relA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['8.137.102.117', '47.102.115.14'],
          `${relayDomain} A must resolve to jump-host pool ['8.137.102.117', '47.102.115.14']`,
        );

        const relAaaa = await postDohWire(mf, dns.query(relayDomain, 'AAAA', { id: 0x5115 }), {
          cf: { country: 'CN' },
        });
        const relAaaaMsg = dns.parse(new Uint8Array(await relAaaa.arrayBuffer()));
        assert.equal(relAaaaMsg.rcode, 0);
        assert.equal(
          relAaaaMsg.answers.length,
          0,
          `${relayDomain} AAAA must return empty NOERROR (v4Only=true) to prevent Happy Eyeballs IPv6 RST`,
        );
      }

      // Google Tier 2 (Overseas SNI-unblocked GFE -> google.spacetime.cc.cd dual-stack A + AAAA cached 10m)
      const googA1 = await postDohWire(mf, dns.query('www.google.com.hk', 'A', { id: 0x5111 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await googA1.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['142.250.4.100'],
      );
      const googLookups1 = googleHostLookups;

      for (const directDomain of [
        'scholar.google.com',
        'encrypted-tbn0.gstatic.com',
        'ajax.googleapis.com',
        'youtube.googleapis.com',
        'i9.ytimg.com',
        's.ytimg.com',
        'yt4.ggpht.com',
      ]) {
        const googA2 = await postDohWire(mf, dns.query(directDomain, 'A', { id: 0x5112 }), {
          headers: { 'CF-Connecting-IP': '203.0.114.88' },
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await googA2.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['142.250.4.100'],
          `${directDomain} A must resolve via google.spacetime.cc.cd`,
        );
      }
      assert.equal(googleHostLookups, googLookups1, 'Google proxy hostname cache must reuse 10m entry');

      for (const dualStackDomain of ['www.google.com.hk', 'scholar.google.com']) {
        const googAaaa = await postDohWire(mf, dns.query(dualStackDomain, 'AAAA', { id: 0x5113 }), {
          headers: { 'CF-Connecting-IP': '203.0.114.88' },
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await googAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
          ['2a00:1450:4010:c0a::b5'],
          `${dualStackDomain} AAAA must resolve via google.spacetime.cc.cd`,
        );
      }

      const googHttps = await postDohWire(mf, dns.query('www.google.com', 'HTTPS', { id: 0x5114 }), {
        cf: { country: 'CN' },
      });
      const googHttpsMsg = dns.parse(new Uint8Array(await googHttps.arrayBuffer()));
      assert.equal(googHttpsMsg.rcode, 0);
      assert.equal(googHttpsMsg.answers.length, 0);

      // Overseas NXDOMAIN preservation
      const nxGoogle = await postDohWire(mf, dns.query('nxdomain.google.com', 'A', { id: 0x5118 }), {
        cf: { country: 'CN' },
      });
      const nxGoogleMsg = dns.parse(new Uint8Array(await nxGoogle.arrayBuffer()));
      assert.equal(nxGoogleMsg.rcode, 3);
      assert.equal(nxGoogleMsg.answers.length, 0);

      // Google Tier 3 (non-GFE & .cn domains pass through untouched to avoid TLS cert mismatch)
      const gcnRes = await postDohWire(mf, dns.query('g.cn', 'A', { id: 0x5116 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await gcnRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['203.208.40.66'],
      );
      const goDevRes = await postDohWire(mf, dns.query('go.dev', 'A', { id: 0x5117 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await goDevRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['216.239.32.21'],
      );

      // Non-A/AAAA/HTTPS qtypes (MX, TXT) pass through with original TTLs even for CN special domains
      const igMx = await postDohWire(mf, dns.query('instagram.com', 'MX', { id: 0x5120 }), {
        cf: { country: 'CN' },
      });
      const igMxMsg = dns.parse(new Uint8Array(await igMx.arrayBuffer()));
      assert.equal(igMxMsg.answers[0].ttl, 999);
      assert.equal(igMxMsg.answers[0].rdata.Mx.exchange, 'mail.instagram.com');

      const xTxt = await postDohWire(mf, dns.query('x.com', 'TXT', { id: 0x5121 }), {
        cf: { country: 'CN' },
      });
      const xTxtMsg = dns.parse(new Uint8Array(await xTxt.arrayBuffer()));
      assert.equal(xTxtMsg.answers[0].ttl, 654);
      assert.deepEqual(xTxtMsg.answers[0].rdata.Txt, ['v=spf1 -all']);
    });

    // 2. Optional config.preferredDomains.meta slot routes Meta IP optimization via preferred domain
    await withSpyMiniflare({ configMode: 'meta-preferred' }, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'meta.pref.example') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.88'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a03:2880:f327::88'], 300)),
            );
          }
        }
        return new MfResponse(`unexpected ${q.name}`, { status: 500 });
      });

      const resA = await postDohWire(mf, dns.query('instagram.com', 'A', { id: 0x5130 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await resA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['57.144.44.88'],
      );

      const resAaaa = await postDohWire(mf, dns.query('instagram.com', 'AAAA', { id: 0x5131 }), {
        cf: { country: 'CN' },
      });
      const resAaaaMsg = dns.parse(new Uint8Array(await resAaaa.arrayBuffer()));
      assert.equal(resAaaaMsg.rcode, 0);
      assert.equal(resAaaaMsg.answers.length, 0);
    });

    // 3. Custom metaEcsGroups > META_MAX_CONCURRENT (10 v4Only regions = 10 tasks) chunks into batches of <= 6
    await withSpyMiniflare({ configMode: 'meta-many-ecs' }, async (mf, ctrl) => {
      const seenTasks = [];
      const completedAtBatch2Start = [];
      let completedCount = 0;
      let inFlight = 0;
      let maxInFlight = 0;
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'])));
        }
        if (q.name === 'z-p42-instagram.c10r.instagram.com' && q.rtype === dns.TYPES.A) {
          inFlight++;
          maxInFlight = Math.max(maxInFlight, inFlight);
          try {
            const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? '';
            if (
              ecsAddr === '202.166.0.0' ||
              ecsAddr === '168.95.1.0' ||
              ecsAddr === '194.168.4.0' ||
              ecsAddr === '203.12.160.0'
            ) {
              completedAtBatch2Start.push(completedCount);
            }
            await sleep(10);
            seenTasks.push(`${ecsAddr}:${q.rtype}`);
            const lastOctet = Number(ecsAddr.split('.')[0]) || 1;
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, [`57.144.44.${lastOctet}`], 300)),
            );
          } finally {
            completedCount++;
            inFlight--;
          }
        }
        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      const resA = await postDohWire(mf, dns.query('instagram.com', 'A', { id: 0x5140 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await resA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        [
          '57.144.44.210',
          '57.144.44.168',
          '57.144.44.218',
          '57.144.44.208',
          '57.144.44.24',
          '57.144.44.80',
          '57.144.44.202',
          '57.144.44.168',
          '57.144.44.194',
          '57.144.44.203',
        ].filter((ip, idx, arr) => arr.indexOf(ip) === idx),
      );
      assert.equal(seenTasks.length, 10);
      assert.ok(
        maxInFlight >= 1 && maxInFlight <= 6,
        `10 Meta ECS tasks concurrency ${maxInFlight} must be <= 6`,
      );
      assert.deepEqual(
        completedAtBatch2Start,
        [6, 6, 6, 6],
        'Batch 2 (tasks 7-10) must not start until all 6 tasks of Batch 1 finish',
      );
    });
  });

  it('preserves full dual-stack and default h3/h2 ALPN for public CN IPv4 CF-Connecting-IP clients without IPv4-based downgrades', async () => {
    await withSpyMiniflare({}, async (mf, ctrl) => {
      const igEcsQueries = [];
      const cfPrefQueries = [];

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'])));
        }
        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          cfPrefQueries.push({ rtype: q.rtype, ecs: dns.edns.ecs.get(qMsg)?.address ?? null });
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::47'], 300)),
          );
        }

        if (q.name === 'linux.do') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.5.5'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::5'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 120,
              alpn: ['h3', 'h2'],
              ipv4hint: ['104.16.5.5'],
              ipv6hint: ['2606:4700::5'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        if (q.name === 'www.youtube.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.80.14'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4008:c13::8a'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              alpn: ['h3', 'h2'],
              ipv4hint: ['142.250.80.14'],
              ipv6hint: ['2404:6800:4008:c13::8a'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        if (q.name === 'rr4---sn-oguelnze.googlevideo.com') {
          assert.equal(q.rtype, dns.TYPES.AAAA, 'GGC must only query upstream AAAA');
          assert.equal(dns.edns.ecs.get(qMsg), null, 'GGC must query without ECS');
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: q.name,
                rtype: dns.TYPES.CNAME,
                class: 1,
                ttl: 180,
                rdata: { Cname: { cname: 'rr4.sn-oguelnze.googlevideo.com' } },
              },
              ...makeAaaaRecords('rr4.sn-oguelnze.googlevideo.com', ['2404:6800:4004:29::9'], 180),
            ]),
          );
        }

        if (q.name === 'google.spacetime.cc.cd') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.100'], 300)));
          }
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a00:1450:4010:c0a::b5'], 300)),
          );
        }

        if (q.name === 'z-p42-instagram.c10r.instagram.com' && q.rtype === dns.TYPES.A) {
          const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? null;
          igEcsQueries.push(`${ecsAddr}:${q.rtype}`);
          if (ecsAddr === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.248.34'], 300)));
          }
          if (ecsAddr === '168.126.63.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.145.20.34'], 300)));
          }
          if (ecsAddr === '218.102.0.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.188.34'], 300)));
          }
          if (ecsAddr === '208.67.222.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.96.34'], 300)));
          }
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      const cnIpv4Headers = { 'CF-Connecting-IP': '123.153.84.60' };

      // 1. x.com: HTTPS preserves default alpn=['h3', 'h2'], while static v4Only: true still keeps AAAA empty & no ipv6hint
      const xHttps = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x6001 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const xSummary = ech.inspectHttps(new Uint8Array(await xHttps.arrayBuffer()));
      assert.deepEqual(xSummary.alpn, ['h3', 'h2']);
      assert.deepEqual(xSummary.echConfigs, [CF_ECH_BASE64]);
      assert.deepEqual(xSummary.ipv4Hints.map((b) => Array.from(b).join('.')), ['104.20.28.74']);
      assert.deepEqual(xSummary.ipv6Hints, []);

      const xAaaa = await postDohWire(mf, dns.query('x.com', 'AAAA', { id: 0x6002 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const xAaaaMsg = dns.parse(new Uint8Array(await xAaaa.arrayBuffer()));
      assert.equal(xAaaaMsg.rcode, 0);
      assert.equal(xAaaaMsg.answers.length, 0);

      // 2. pbs.twimg.com: A resolves via cloudflare.182682.xyz and HTTPS keeps rule-level alpn=['h2']
      const twimgA = await postDohWire(mf, dns.query('pbs.twimg.com', 'A', { id: 0x6003 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await twimgA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['104.18.33.47'],
      );
      assert.ok(cfPrefQueries.some((q) => q.rtype === dns.TYPES.A && q.ecs === '123.153.84.0'));

      const twimgHttps = await postDohWire(mf, dns.query('pbs.twimg.com', 'HTTPS', { id: 0x6004 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const twimgSummary = ech.inspectHttps(new Uint8Array(await twimgHttps.arrayBuffer()));
      assert.deepEqual(twimgSummary.alpn, ['h2']);
      assert.deepEqual(twimgSummary.echConfigs, [CF_ECH_BASE64]);
      assert.deepEqual(twimgSummary.ipv4Hints.map((b) => Array.from(b).join('.')), ['104.18.33.47']);
      assert.deepEqual(twimgSummary.ipv6Hints, []);

      // 3. linux.do: AAAA returns 2606:4700::47 and HTTPS returns alpn=['h3', 'h2'] with both ipv4hint and ipv6hint
      const linuxAaaa = await postDohWire(mf, dns.query('linux.do', 'AAAA', { id: 0x6005 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await linuxAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
        ['2606:4700::47'],
      );

      const linuxHttps = await postDohWire(mf, dns.query('linux.do', 'HTTPS', { id: 0x6006 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const linuxSummary = ech.inspectHttps(new Uint8Array(await linuxHttps.arrayBuffer()));
      assert.deepEqual(linuxSummary.alpn, ['h3', 'h2']);
      assert.deepEqual(linuxSummary.echConfigs, [CF_ECH_BASE64]);
      assert.deepEqual(linuxSummary.ipv4Hints.map((b) => Array.from(b).join('.')), ['104.18.33.47']);
      assert.deepEqual(
        linuxSummary.ipv6Hints.map((b) => Array.from(b)),
        [Array.from(dns.ip.parseBytes('2606:4700::47'))],
      );

      // 4. www.youtube.com: A=['8.137.102.117', '47.102.115.14'], AAAA=google.spacetime.cc.cd IPv6, HTTPS=alpn=['h3', 'h2'] + ipv6hint (no ipv4hint)
      const ytA = await postDohWire(mf, dns.query('www.youtube.com', 'A', { id: 0x6007 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await ytA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['8.137.102.117', '47.102.115.14'],
      );

      const ytAaaa = await postDohWire(mf, dns.query('www.youtube.com', 'AAAA', { id: 0x6008 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await ytAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
        ['2a00:1450:4010:c0a::b5'],
      );

      const ytHttps = await postDohWire(mf, dns.query('www.youtube.com', 'HTTPS', { id: 0x6009 }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const ytSummary = ech.inspectHttps(new Uint8Array(await ytHttps.arrayBuffer()));
      assert.deepEqual(ytSummary.alpn, ['h3', 'h2']);
      assert.deepEqual(ytSummary.ipv4Hints, []);
      assert.deepEqual(
        ytSummary.ipv6Hints.map((b) => Array.from(b)),
        [Array.from(dns.ip.parseBytes('2a00:1450:4010:c0a::b5'))],
      );

      // 5. rr4---sn-oguelnze.googlevideo.com: A=empty NOERROR, AAAA=flattened GGC IPv6, HTTPS=alpn=['h3', 'h2'] + ipv6hint
      const ggcA = await postDohWire(
        mf,
        dns.query('rr4---sn-oguelnze.googlevideo.com', 'A', { id: 0x600a }),
        { headers: cnIpv4Headers, cf: { country: 'CN' } },
      );
      const ggcAMsg = dns.parse(new Uint8Array(await ggcA.arrayBuffer()));
      assert.equal(ggcAMsg.rcode, 0);
      assert.equal(ggcAMsg.answers.length, 0);

      const ggcAaaa = await postDohWire(
        mf,
        dns.query('rr4---sn-oguelnze.googlevideo.com', 'AAAA', { id: 0x600b }),
        { headers: cnIpv4Headers, cf: { country: 'CN' } },
      );
      const ggcAaaaMsg = dns.parse(new Uint8Array(await ggcAaaa.arrayBuffer()));
      assert.deepEqual(
        ggcAaaaMsg.answers.map((a) => ({ name: a.name, addr: a.rdata.Aaaa.addr })),
        [{ name: 'rr4---sn-oguelnze.googlevideo.com', addr: '2404:6800:4004:29::9' }],
      );

      const ggcHttps = await postDohWire(
        mf,
        dns.query('rr4---sn-oguelnze.googlevideo.com', 'HTTPS', { id: 0x600c }),
        { headers: cnIpv4Headers, cf: { country: 'CN' } },
      );
      const ggcSummary = ech.inspectHttps(new Uint8Array(await ggcHttps.arrayBuffer()));
      assert.deepEqual(ggcSummary.alpn, ['h3', 'h2']);
      assert.deepEqual(ggcSummary.ipv4Hints, []);
      assert.deepEqual(
        ggcSummary.ipv6Hints.map((b) => Array.from(b)),
        [Array.from(dns.ip.parseBytes('2404:6800:4004:29::9'))],
      );

      // 6. www.instagram.com: Role 1 carrier A (jp-iij + kr-kt + hk-hkt + us-sjc v4Only) + empty AAAA + HTTPS alpn=['h2']
      const igA = await postDohWire(mf, dns.query('www.instagram.com', 'A', { id: 0x600d }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await igA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['57.144.248.34', '57.145.20.34', '57.144.188.34', '57.144.96.34'],
      );

      const igAaaa = await postDohWire(mf, dns.query('www.instagram.com', 'AAAA', { id: 0x600e }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const igAaaaMsg = dns.parse(new Uint8Array(await igAaaa.arrayBuffer()));
      assert.equal(igAaaaMsg.rcode, 0);
      assert.equal(igAaaaMsg.answers.length, 0);
      assert.deepEqual(igEcsQueries, [
        `210.130.1.0:${dns.TYPES.A}`,
        `168.126.63.0:${dns.TYPES.A}`,
        `218.102.0.0:${dns.TYPES.A}`,
        `208.67.222.0:${dns.TYPES.A}`,
      ]);

      const igHttps = await postDohWire(mf, dns.query('www.instagram.com', 'HTTPS', { id: 0x600f }), {
        headers: cnIpv4Headers,
        cf: { country: 'CN' },
      });
      const igSummary = ech.inspectHttps(new Uint8Array(await igHttps.arrayBuffer()));
      assert.deepEqual(igSummary.alpn, ['h2']);
      assert.equal(igSummary.echConfigs.length, 1);
      assert.deepEqual(
        igSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['57.144.248.34', '57.145.20.34', '57.144.188.34', '57.144.96.34'],
      );
      assert.deepEqual(igSummary.ipv6Hints, []);
    });
  });

  it('routes Meta domains via 4 healthy role carriers + FNA with JP/KR-first v4Only ECS and defensive fallbacks', async () => {
    await withSpyMiniflare({}, async (mf, ctrl) => {
      const upstreamQueries = [];
      let failRole2Carrier = false;

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];
        const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? null;
        upstreamQueries.push(`${q.name}:${q.rtype}:${ecsAddr}`);

        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'], 300)));
        }

        // Role 1 carrier: z-p42-instagram.c10r.instagram.com -> .34 VIP pool (all 4 ECS regions)
        if (q.name === 'z-p42-instagram.c10r.instagram.com' && q.rtype === dns.TYPES.A) {
          if (ecsAddr === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.248.34'], 300)));
          }
          if (ecsAddr === '168.126.63.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.145.20.34'], 300)));
          }
          if (ecsAddr === '218.102.0.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.188.34'], 300)));
          }
          if (ecsAddr === '208.67.222.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.96.34'], 300)));
          }
        }

        // Role 2 carrier: star-mini.c10r.facebook.com -> .1 VIP pool (all 4 ECS regions)
        if (q.name === 'star-mini.c10r.facebook.com' && q.rtype === dns.TYPES.A) {
          if (failRole2Carrier) {
            return new MfResponse('carrier down', { status: 503 });
          }
          if (ecsAddr === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.244.1'], 300)));
          }
          if (ecsAddr === '168.126.63.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.145.12.1'], 300)));
          }
          if (ecsAddr === '218.102.0.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.188.1'], 300)));
          }
          if (ecsAddr === '208.67.222.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.96.1'], 300)));
          }
        }

        // Role 3 carrier: video.xx.fbcdn.net -> .129 VIP pool (JP/KR ECS ONLY!)
        if (q.name === 'video.xx.fbcdn.net' && q.rtype === dns.TYPES.A) {
          assert.ok(
            ecsAddr === '210.130.1.0' || ecsAddr === '168.126.63.0',
            `Role 3 video.xx.fbcdn.net must NOT query blackholed ECS ${ecsAddr}`,
          );
          if (ecsAddr === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.248.129'], 300)));
          }
          if (ecsAddr === '168.126.63.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.145.20.129'], 300)));
          }
        }

        // Role 4 WhatsApp: web.whatsapp.com (verbatim) & mmx-ds.cdn.whatsapp.net (canonicalized)
        if (q.name === 'web.whatsapp.com' && q.rtype === dns.TYPES.A) {
          if (ecsAddr === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.248.60'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.60'], 300)));
        }
        if (q.name === 'mmx-ds.cdn.whatsapp.net' && q.rtype === dns.TYPES.A) {
          if (ecsAddr === '210.130.1.0') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.248.31'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.31'], 300)));
        }

        // FNA ISP Edge Caches: exact hostname, outside META_CIDRS, bogons still rejected
        if (q.name === 'scontent.fhkg4-1.fna.fbcdn.net' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['219.76.57.17'], 300)));
        }
        if (q.name === 'bogon.fna.fbcdn.net' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(
              qMsg,
              makeARecords(q.name, ecsAddr === '210.130.1.0' ? ['10.0.0.1'] : ['127.0.0.1'], 300),
            ),
          );
        }

        // Unlisted Stage-1 META_CIDRS domain (blackholed Stage-1 IP must NEVER leak if Role 2 fails)
        if (q.name === 'unlisted-meta-blackhole.example' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.192'], 300)));
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}:${ecsAddr}`, { status: 500 });
      });

      const cnHeaders = { 'CF-Connecting-IP': '123.153.84.60' };
      let nextQueryId = 0x7001;

      // 1. Role 1 (IG Web + Threads + all cdninstagram.com) -> z-p42-instagram.c10r.instagram.com across 4 ECS subnets (JP, KR, HK, US)
      const role1ExpectedV4 = ['57.144.248.34', '57.145.20.34', '57.144.188.34', '57.144.96.34'];
      for (const host of [
        'www.instagram.com',
        'instagram.com',
        'm.instagram.com',
        'instagr.am',
        'ig.me',
        'www.threads.com',
        'threads.net',
        'scontent-hkg4-1.cdninstagram.com',
        'static.cdninstagram.com',
        'graph-nrt1-1.cdninstagram.com',
      ]) {
        const aRes = await postDohWire(mf, dns.query(host, 'A', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await aRes.arrayBuffer())).answers.map((a) => ({
            name: a.name,
            addr: a.rdata.A.addr,
          })),
          role1ExpectedV4.map((addr) => ({ name: host, addr })),
        );

        const aaaaRes = await postDohWire(mf, dns.query(host, 'AAAA', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        const aaaaMsg = dns.parse(new Uint8Array(await aaaaRes.arrayBuffer()));
        assert.equal(aaaaMsg.rcode, 0);
        assert.equal(aaaaMsg.answers.length, 0);

        const httpsRes = await postDohWire(mf, dns.query(host, 'HTTPS', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        const httpsWire = new Uint8Array(await httpsRes.arrayBuffer());
        assert.equal(dns.parse(httpsWire).answers[0].name, host);
        const summary = ech.inspectHttps(httpsWire);
        assert.deepEqual(summary.alpn, ['h2']);
        assert.equal(summary.echConfigs.length, 1);
        assert.deepEqual(
          summary.ipv4Hints.map((b) => Array.from(b).join('.')),
          role1ExpectedV4,
        );
        assert.deepEqual(summary.ipv6Hints, []);
      }

      const role1Upstream = upstreamQueries.filter((q) =>
        q.startsWith('z-p42-instagram.c10r.instagram.com:'),
      );
      assert.deepEqual(role1Upstream, [
        `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:210.130.1.0`,
        `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:168.126.63.0`,
        `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:218.102.0.0`,
        `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:208.67.222.0`,
      ]);

      // 2. Role 2 (FB, IG API/auth/chat, static*.fbcdn.net, fbsbx, metacareers, workplace) -> star-mini.c10r.facebook.com across 4 ECS subnets
      const role2ExpectedV4 = ['57.144.244.1', '57.145.12.1', '57.144.188.1', '57.144.96.1'];
      for (const host of [
        'www.facebook.com',
        'i.instagram.com',
        'b.i.instagram.com',
        'graph.instagram.com',
        'accountscenter.instagram.com',
        'edge-chat.instagram.com',
        'static.xx.fbcdn.net',
        'static-lax3-1.xx.fbcdn.net',
        'z-m-static.xx.fbcdn.net',
        'fbcdn.net',
        'lookaside.fbsbx.com',
        'www.metacareers.com',
        'my.workplace.com',
      ]) {
        const aRes = await postDohWire(mf, dns.query(host, 'A', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await aRes.arrayBuffer())).answers.map((a) => ({
            name: a.name,
            addr: a.rdata.A.addr,
          })),
          role2ExpectedV4.map((addr) => ({ name: host, addr })),
        );

        const aaaaRes = await postDohWire(mf, dns.query(host, 'AAAA', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        assert.equal(dns.parse(new Uint8Array(await aaaaRes.arrayBuffer())).answers.length, 0);
      }

      const role2HttpsRes = await postDohWire(
        mf,
        dns.query('i.instagram.com', 'HTTPS', { id: nextQueryId++ }),
        { headers: cnHeaders, cf: { country: 'CN' } },
      );
      const role2HttpsSummary = ech.inspectHttps(new Uint8Array(await role2HttpsRes.arrayBuffer()));
      assert.deepEqual(role2HttpsSummary.alpn, ['h2']);
      assert.equal(role2HttpsSummary.echConfigs.length, 1);
      assert.deepEqual(
        role2HttpsSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        role2ExpectedV4,
      );
      assert.deepEqual(role2HttpsSummary.ipv6Hints, []);

      const role2Upstream = upstreamQueries.filter((q) =>
        q.startsWith('star-mini.c10r.facebook.com:'),
      );
      assert.deepEqual(role2Upstream, [
        `star-mini.c10r.facebook.com:${dns.TYPES.A}:210.130.1.0`,
        `star-mini.c10r.facebook.com:${dns.TYPES.A}:168.126.63.0`,
        `star-mini.c10r.facebook.com:${dns.TYPES.A}:218.102.0.0`,
        `star-mini.c10r.facebook.com:${dns.TYPES.A}:208.67.222.0`,
      ]);
      for (const igApiHost of [
        'i.instagram.com',
        'graph.instagram.com',
        'accountscenter.instagram.com',
        'edge-chat.instagram.com',
      ]) {
        assert.equal(
          upstreamQueries.some((q) => q.startsWith(`${igApiHost}:`)),
          false,
          `${igApiHost} must route via star-mini.c10r.facebook.com rather than verbatim or Role 1`,
        );
      }

      // 3. Role 3 (FB user media under non-FNA *.fbcdn.net) -> video.xx.fbcdn.net with ONLY JP & KR ECS!
      const role3ExpectedV4 = ['57.144.248.129', '57.145.20.129'];
      for (const host of [
        'scontent.xx.fbcdn.net',
        'scontent-det1-1.xx.fbcdn.net',
        'video-hkg4-1.xx.fbcdn.net',
        'external.xx.fbcdn.net',
        'z-m-scontent-lax3-1.xx.fbcdn.net',
        'z-p42-scontent-nrt1-1.xx.fbcdn.net',
        'scontent.xy.fbcdn.net',
        'scontent.xz.fbcdn.net',
      ]) {
        const aRes = await postDohWire(mf, dns.query(host, 'A', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await aRes.arrayBuffer())).answers.map((a) => ({
            name: a.name,
            addr: a.rdata.A.addr,
          })),
          role3ExpectedV4.map((addr) => ({ name: host, addr })),
        );

        const httpsRes = await postDohWire(mf, dns.query(host, 'HTTPS', { id: nextQueryId++ }), {
          headers: cnHeaders,
          cf: { country: 'CN' },
        });
        const httpsWire = new Uint8Array(await httpsRes.arrayBuffer());
        assert.equal(dns.parse(httpsWire).answers[0].name, host);
        const summary = ech.inspectHttps(httpsWire);
        assert.deepEqual(summary.alpn, ['h2']);
        assert.equal(summary.echConfigs.length, 1);
        assert.deepEqual(
          summary.ipv4Hints.map((b) => Array.from(b).join('.')),
          role3ExpectedV4,
        );
        assert.deepEqual(summary.ipv6Hints, []);
      }

      const role3Upstream = upstreamQueries.filter((q) => q.startsWith('video.xx.fbcdn.net:'));
      assert.deepEqual(role3Upstream, [
        `video.xx.fbcdn.net:${dns.TYPES.A}:210.130.1.0`,
        `video.xx.fbcdn.net:${dns.TYPES.A}:168.126.63.0`,
      ]);

      // 4. Role 4 WhatsApp (web.whatsapp.com verbatim, media-hkg4-1.cdn.whatsapp.net -> mmx-ds.cdn.whatsapp.net)
      const waWebA = await postDohWire(mf, dns.query('web.whatsapp.com', 'A', { id: nextQueryId++ }), {
        headers: cnHeaders,
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await waWebA.arrayBuffer())).answers.map((a) => ({
          name: a.name,
          addr: a.rdata.A.addr,
        })),
        [
          { name: 'web.whatsapp.com', addr: '57.144.248.60' },
          { name: 'web.whatsapp.com', addr: '57.144.44.60' },
        ],
      );
      assert.equal(
        upstreamQueries.filter((q) => q.startsWith('web.whatsapp.com:')).length,
        4,
      );

      const waMediaA = await postDohWire(
        mf,
        dns.query('media-hkg4-1.cdn.whatsapp.net', 'A', { id: nextQueryId++ }),
        { headers: cnHeaders, cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await waMediaA.arrayBuffer())).answers.map((a) => ({
          name: a.name,
          addr: a.rdata.A.addr,
        })),
        [
          { name: 'media-hkg4-1.cdn.whatsapp.net', addr: '57.144.248.31' },
          { name: 'media-hkg4-1.cdn.whatsapp.net', addr: '57.144.44.31' },
        ],
      );
      assert.equal(
        upstreamQueries.filter((q) => q.startsWith('mmx-ds.cdn.whatsapp.net:')).length,
        4,
      );
      assert.equal(
        upstreamQueries.some((q) => q.startsWith('media-hkg4-1.cdn.whatsapp.net:')),
        false,
      );

      // 5. FNA ISP-hosted edge caches (outside META_CIDRS) keep exact hostname and succeed with v4Only while blocking bogons
      const fnaA = await postDohWire(
        mf,
        dns.query('scontent.fhkg4-1.fna.fbcdn.net', 'A', { id: nextQueryId++ }),
        { headers: cnHeaders, cf: { country: 'CN' } },
      );
      const fnaAMsg = dns.parse(new Uint8Array(await fnaA.arrayBuffer()));
      assert.equal(fnaAMsg.rcode, 0);
      assert.deepEqual(
        fnaAMsg.answers.map((a) => ({ name: a.name, addr: a.rdata.A.addr })),
        [{ name: 'scontent.fhkg4-1.fna.fbcdn.net', addr: '219.76.57.17' }],
      );

      const fnaAaaa = await postDohWire(
        mf,
        dns.query('scontent.fhkg4-1.fna.fbcdn.net', 'AAAA', { id: nextQueryId++ }),
        { headers: cnHeaders, cf: { country: 'CN' } },
      );
      const fnaAaaaMsg = dns.parse(new Uint8Array(await fnaAaaa.arrayBuffer()));
      assert.equal(fnaAaaaMsg.rcode, 0);
      assert.equal(fnaAaaaMsg.answers.length, 0);

      const fnaHttps = await postDohWire(
        mf,
        dns.query('scontent.fhkg4-1.fna.fbcdn.net', 'HTTPS', { id: nextQueryId++ }),
        { headers: cnHeaders, cf: { country: 'CN' } },
      );
      const fnaHttpsWire = new Uint8Array(await fnaHttps.arrayBuffer());
      const fnaHttpsMsg = dns.parse(fnaHttpsWire);
      assert.equal(fnaHttpsMsg.rcode, 0);
      assert.equal(fnaHttpsMsg.answers[0].name, 'scontent.fhkg4-1.fna.fbcdn.net');
      const fnaSummary = ech.inspectHttps(fnaHttpsWire);
      assert.deepEqual(fnaSummary.alpn, ['h2']);
      assert.equal(fnaSummary.echConfigs.length, 1);
      assert.deepEqual(
        fnaSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['219.76.57.17'],
      );
      assert.deepEqual(fnaSummary.ipv6Hints, []);
      assert.equal(
        upstreamQueries.filter((q) => q.startsWith('scontent.fhkg4-1.fna.fbcdn.net:')).length,
        4,
      );

      const bogonFnaA = await postDohWire(
        mf,
        dns.query('bogon.fna.fbcdn.net', 'A', { id: nextQueryId++ }),
        { headers: cnHeaders, cf: { country: 'CN' } },
      );
      const bogonFnaAMsg = dns.parse(new Uint8Array(await bogonFnaA.arrayBuffer()));
      assert.equal(bogonFnaAMsg.rcode, 2, 'bogon IPs on *.fna.fbcdn.net must still be rejected by blockedCidrs');
      assert.equal(bogonFnaAMsg.answers.length, 0);

      // 6. allowStage1Fallback = false: unlisted Stage-1 META_CIDRS domain must NEVER leak blackholed Stage-1 IP when Role 2 fails
      await withSpyMiniflare({}, async (freshMf, freshCtrl) => {
        freshCtrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'], 300)));
          }
          if (q.name === 'unlisted-meta-blackhole.example' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.192'], 300)));
          }
          if (q.name === 'star-mini.c10r.facebook.com') {
            return new MfResponse('carrier unavailable', { status: 503 });
          }
          return new MfResponse(`unexpected ${q.name}`, { status: 500 });
        });
        const sfRes = await postDohWire(
          freshMf,
          dns.query('unlisted-meta-blackhole.example', 'A', { id: 0x7100, edns: true }),
          { headers: cnHeaders, cf: { country: 'CN' } },
        );
        const sfMsg = dns.parse(new Uint8Array(await sfRes.arrayBuffer()));
        assert.equal(sfMsg.rcode, 2);
        assert.equal(sfMsg.answers.length, 0);
      });

      // 7. Role 3 defensive fallback: if metaEcsGroups only has hk-hkt/us-sjc, fall back to config.metaEcsGroups instead of empty
      await withSpyMiniflare({ configMode: 'meta-hk-us-only' }, async (defMf, defCtrl) => {
        const defEcsSeen = [];
        defCtrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? null;
          if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'], 300)));
          }
          if (q.name === 'video.xx.fbcdn.net' && q.rtype === dns.TYPES.A) {
            defEcsSeen.push(ecsAddr);
            return dnsWireResponse(
              makeDnsAnswerWire(
                qMsg,
                makeARecords(q.name, [ecsAddr === '218.102.0.0' ? '57.144.188.129' : '57.144.96.129'], 300),
              ),
            );
          }
          return new MfResponse(`unexpected ${q.name}`, { status: 500 });
        });
        const defRes = await postDohWire(
          defMf,
          dns.query('scontent.xx.fbcdn.net', 'A', { id: 0x7101 }),
          { headers: cnHeaders, cf: { country: 'CN' } },
        );
        assert.deepEqual(
          dns.parse(new Uint8Array(await defRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['57.144.188.129', '57.144.96.129'],
        );
        assert.deepEqual(defEcsSeen, ['218.102.0.0', '208.67.222.0']);
      });
    });
  });

  it('pipelines 4 v4Only Meta ECS queries over a single RFC 7766 DoT/TCP socket (1 write, out-of-order + fragmented responses, persistent socket)', async () => {
    // 1. Default metaUpstream (tls://8.8.8.8:853) over mocked __DNS_CONNECT__
    await withSpyMiniflare({ configMode: 'meta-pipeline' }, async (mf) => {
      const cnHeaders = { 'CF-Connecting-IP': '123.153.84.60' };
      const igA = await postDohWire(mf, dns.query('www.instagram.com', 'A', { id: 0x8001 }), {
        headers: cnHeaders,
        cf: { country: 'CN' },
      });
      assert.equal(igA.status, 200);
      assert.deepEqual(
        dns.parse(new Uint8Array(await igA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['57.144.248.34', '57.145.20.34', '57.144.188.34', '57.144.96.34'],
      );

      const igAaaa = await postDohWire(mf, dns.query('www.instagram.com', 'AAAA', { id: 0x8002 }), {
        headers: cnHeaders,
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await igAaaa.arrayBuffer())).answers.length, 0);

      const stats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.deepEqual(stats.dnsConnectCalls, [
        { hostname: '8.8.8.8', port: 853, secureTransport: 'on' },
      ]);
      assert.equal(stats.metaPipelineWriteCalls, 1, 'All 4 queries must be written in 1 single write() call');
      assert.equal(stats.metaPipelineWrittenFrames.length, 4);
      assert.deepEqual(
        stats.metaPipelineWrittenFrames.map((f) => f.name),
        Array(4).fill('z-p42-instagram.c10r.instagram.com'),
      );
      assert.deepEqual(
        stats.metaPipelineWrittenFrames.map((f) => f.id),
        [0, 1, 2, 3],
      );
      assert.equal(
        stats.metaPipelineSocketClosed,
        true,
        'Socket must be closed immediately once all 4 frames arrive without waiting for server EOF',
      );
    });

    // 2. Real workerd cloudflare:sockets TCP pipeline against local node:net server
    //    returning out-of-order + fragmented chunks without closing socket
    let serverConnections = 0;
    let ecsConnections = 0;
    let serverDataEvents = 0;
    const serverQueries = [];
    const v4BySubnet = {
      '218.102.0.0': '57.144.188.34',
      '168.126.63.0': '57.145.20.34',
      '210.130.1.0': '57.144.248.34',
      '208.67.222.0': '57.144.96.34',
    };
    const v6BySubnet = {
      '218.102.0.0': '2a03:2880:f35e:22:face:b00c:0:4420',
      '168.126.63.0': '2a03:2880:f37c:22:face:b00c:0:4420',
      '210.130.1.0': '2a03:2880:f38c:22:face:b00c:0:4420',
      '208.67.222.0': '2a03:2880:f38a:22:face:b00c:0:4420',
    };

    const tcpServerClean = net.createServer((sock) => {
      serverConnections++;
      let countedEcsConn = false;
      const framer = tcp.createTcpFramer();
      const collected = [];
      sock.on('data', (chunk) => {
        serverDataEvents++;
        const frames = framer.push(new Uint8Array(chunk));
        for (const qWire of frames) {
          const qMsg = dns.parse(qWire);
          const q = qMsg.questions[0];
          if (q.name === 'www.meta.com') {
            sock.write(
              tcp.frameTcpMessage(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'], 300)),
              ),
            );
            continue;
          }
          if (!countedEcsConn) {
            countedEcsConn = true;
            ecsConnections++;
          }
          const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? '';
          serverQueries.push({ id: qMsg.id, name: q.name, rtype: q.rtype, ecsAddr });
          if (q.rtype === dns.TYPES.A) {
            collected.push(
              tcp.frameTcpMessage(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, [v4BySubnet[ecsAddr]], 300)),
              ),
            );
          } else {
            collected.push(
              tcp.frameTcpMessage(
                makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, [v6BySubnet[ecsAddr]], 300)),
              ),
            );
          }
        }
        if (collected.length === 4) {
          const batch = collected.splice(0);
          const order = [3, 1, 2, 0];
          const combined = Buffer.concat(order.map((idx) => Buffer.from(batch[idx])));
          sock.write(combined.subarray(0, 3));
          setTimeout(() => {
            sock.write(combined.subarray(3, 40));
            setTimeout(() => {
              sock.write(combined.subarray(40));
            }, 5);
          }, 5);
        }
      });
      sock.on('error', () => {});
    });

    await new Promise((r) => tcpServerClean.listen(0, '127.0.0.1', r));
    try {
      const port = tcpServerClean.address().port;
      await withSpyMiniflare(
        {
          useRealDnsSocket: true,
          extraBindings: {
            META_UPSTREAM: `tcp://127.0.0.1:${port}`,
          },
        },
        async (mf) => {
          const fbA = await postDohWire(mf, dns.query('www.facebook.com', 'A', { id: 0x8010 }), {
            headers: { 'CF-Connecting-IP': '123.153.84.60' },
            cf: { country: 'CN' },
          });
          assert.deepEqual(
            dns.parse(new Uint8Array(await fbA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
            ['57.144.248.34', '57.145.20.34', '57.144.188.34', '57.144.96.34'],
          );
          const fbAaaa = await postDohWire(mf, dns.query('www.facebook.com', 'AAAA', { id: 0x8011 }), {
            headers: { 'CF-Connecting-IP': '123.153.84.60' },
            cf: { country: 'CN' },
          });
          assert.equal(dns.parse(new Uint8Array(await fbAaaa.arrayBuffer())).answers.length, 0);
          assert.equal(serverConnections, 1);
          assert.equal(ecsConnections, 1);
          assert.equal(serverQueries.length, 4);
          assert.ok(serverQueries.every((q) => q.name === 'star-mini.c10r.facebook.com'));
          assert.ok(serverDataEvents >= 1);
        },
      );

      // 3. PRIMARY_UPSTREAM=tcp://... (without META_UPSTREAM) follows PRIMARY_UPSTREAM socket pipeline
      serverConnections = 0;
      ecsConnections = 0;
      serverQueries.length = 0;
      await withSpyMiniflare(
        {
          useRealDnsSocket: true,
          extraBindings: {
            PRIMARY_UPSTREAM: `tcp://127.0.0.1:${port}`,
          },
        },
        async (mf) => {
          const igViaPrimaryTcp = await postDohWire(
            mf,
            dns.query('www.instagram.com', 'A', { id: 0x8012 }),
            { headers: { 'CF-Connecting-IP': '123.153.84.60' }, cf: { country: 'CN' } },
          );
          assert.deepEqual(
            dns.parse(new Uint8Array(await igViaPrimaryTcp.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
            ['57.144.248.34', '57.145.20.34', '57.144.188.34', '57.144.96.34'],
          );
          assert.equal(ecsConnections, 1);
          assert.equal(serverQueries.length, 4);
          assert.ok(serverQueries.every((q) => q.name === 'z-p42-instagram.c10r.instagram.com'));
        },
      );
    } finally {
      tcpServerClean.close();
    }
  });

  it('respects custom HTTPS PRIMARY_UPSTREAM without bypassing it', async () => {
    // Custom HTTPS PRIMARY_UPSTREAM (without META_UPSTREAM) must NOT touch 8.8.8.8:853
    await withSpyMiniflare(
      {
        extraBindings: {
          PRIMARY_UPSTREAM: 'https://custom-primary.test/dns-query',
        },
      },
      async (mf, ctrl) => {
        const seenMetaUrls = [];
        ctrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          if (q.name === 'www.meta.com') {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'], 300)));
          }
          seenMetaUrls.push(req.url);
          const ecsAddr = dns.edns.ecs.get(qMsg)?.address ?? '';
          if (q.name === 'z-p42-instagram.c10r.instagram.com') {
            if (q.rtype === dns.TYPES.A) {
              const last = ecsAddr.split('.')[0] || '1';
              return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, [`57.144.44.${last}`], 300)));
            }
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
          return new MfResponse(`unexpected ${q.name}`, { status: 500 });
        });

        const res = await postDohWire(mf, dns.query('www.instagram.com', 'A', { id: 0x8020 }), {
          headers: { 'CF-Connecting-IP': '123.153.84.60' },
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await res.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['57.144.44.210', '57.144.44.168', '57.144.44.218', '57.144.44.208'],
        );
        assert.equal(seenMetaUrls.length, 4);
        assert.ok(seenMetaUrls.every((u) => u === 'https://custom-primary.test/dns-query'));
        const stats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
        assert.deepEqual(stats.dnsConnectCalls, [], 'Must not attempt socket connect when PRIMARY_UPSTREAM is custom HTTPS');
      },
    );
  });

  it('routes newly added forced CF/VRC domains with 0 Stage-1 queries & ECH while never capturing companion/blacklisted domains', async () => {
    await withSpyMiniflare({}, async (mf, ctrl) => {
      const stage1Seen = [];
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.132.229'])));
        }
        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.22'])));
        }
        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }
        if (q.name === 'worker.vercel.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.61'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }

        stage1Seen.push(`${q.name}:${q.rtype}`);
        if (q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['203.0.113.77'], 123)));
        }
        if (q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }
        return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
      });

      const forcedCfHosts = [
        'i.pximg.net',
        'downloads.fanbox.cc',
        's2.booth.pm',
        'www.notion.so',
        'api.notion.com',
        'ollama.com',
        'registry.gitlab.com',
        'update.greasyfork.org',
        'hello.vrchat.com',
        'upld.e-hentai.org',
        'www.yahoo.com',
        'www.okx.com',
      ];
      for (const host of forcedCfHosts) {
        const expectedIp =
          host === 'i.pximg.net' || host === 'downloads.fanbox.cc' || host === 's2.booth.pm'
            ? '104.20.28.74'
            : '104.18.33.47';
        const aRes = await postDohWire(mf, dns.query(host, 'A', { id: 0x9101 }), { cf: { country: 'CN' } });
        const aMsg = dns.parse(new Uint8Array(await aRes.arrayBuffer()));
        assert.deepEqual(
          aMsg.answers.map((a) => a.rdata.A.addr),
          [expectedIp],
          `${host} A must return forced CF IP`,
        );
        const aaaaRes = await postDohWire(mf, dns.query(host, 'AAAA', { id: 0x9102 }), { cf: { country: 'CN' } });
        assert.equal(dns.parse(new Uint8Array(await aaaaRes.arrayBuffer())).answers.length, 0);

        const httpsRes = await postDohWire(mf, dns.query(host, 'HTTPS', { id: 0x9103 }), { cf: { country: 'CN' } });
        const httpsSummary = ech.inspectHttps(new Uint8Array(await httpsRes.arrayBuffer()));
        assert.deepEqual(httpsSummary.echConfigs, [CF_ECH_BASE64]);
        assert.deepEqual(
          httpsSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
          [expectedIp],
        );
      }

      // Forced Vercel domain ddex.io
      const ddexA = await postDohWire(mf, dns.query('ddex.io', 'A', { id: 0x9201 }), { cf: { country: 'CN' } });
      assert.deepEqual(
        dns.parse(new Uint8Array(await ddexA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['76.76.21.61'],
      );
      const ddexHttps = await postDohWire(mf, dns.query('ddex.io', 'HTTPS', { id: 0x9202 }), { cf: { country: 'CN' } });
      const ddexSummary = ech.inspectHttps(new Uint8Array(await ddexHttps.arrayBuffer()));
      assert.deepEqual(ddexSummary.alpn, ['h2']);
      assert.deepEqual(ddexSummary.echConfigs, [VRC_ECH_BASE64]);
      assert.deepEqual(
        ddexSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['76.76.21.61'],
      );

      assert.deepEqual(stage1Seen, [], 'All forced CF & VRC domains must make 0 Stage-1 upstream queries');

      // Companion / blacklist domains MUST pass through Stage-1 unmodified (never forced to CF/VRC)
      const untouchedHosts = [
        'www.pixiv.co.jp',
        'files.vrchat.cloud',
        'ehgt.org',
        's.yimg.com',
        'guce.yahoo.com',
        'static.okx.com',
        'static.coinall.ltd',
        'hex.pm',
        'hexdocs.pm',
        'repo.hex.pm',
        'sstm.moe',
        't66y.com',
        'yande.re',
        'www.yande.re',
        'claude.ai',
        'app.uniswap.org',
      ];
      for (const host of untouchedHosts) {
        const res = await postDohWire(mf, dns.query(host, 'A', { id: 0x9301 }), { cf: { country: 'CN' } });
        const msg = dns.parse(new Uint8Array(await res.arrayBuffer()));
        assert.deepEqual(
          msg.answers.map((a) => a.rdata.A.addr),
          ['203.0.113.77'],
          `${host} must pass through Stage-1 unmodified without forced CF/VRC routing`,
        );
      }
      assert.deepEqual(
        new Set(stage1Seen),
        new Set(untouchedHosts.map((h) => `${h}:${dns.TYPES.A}`)),
      );
    });
  });

  it('translates Fastly Anycast IPv4 via 10-bit /22 slot preservation without ECH, drops AAAA, strips HTTPS CNAME/ipv6hint, and never captures GitHub or forced CF domains', async () => {
    await withSpyMiniflare({}, async (mf, ctrl) => {
      const upstreamQueries = [];
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }

        if (req.url === 'https://dns.google/dns-query') {
          upstreamQueries.push(`${q.name}:${q.rtype}`);
        }

        if (q.name === 'pypi.org') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.64.223', '151.101.128.223'], 30)),
            );
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a04:4e42::223'], 30)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(
                qMsg,
                [
                  {
                    name: 'pypi.org',
                    rtype: dns.TYPES.CNAME,
                    class: 1,
                    ttl: 300,
                    rdata: { Cname: { cname: 'dualstack.python.map.fastly.net' } },
                  },
                ],
                { authority: [makeSoaRecord('fastly.net', 60, 60)] },
              ),
            );
          }
        }

        if (q.name === 'rubygems.org') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.193.227'], 45)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [], { authority: [makeSoaRecord('rubygems.org', 60, 60)] }),
            );
          }
        }

        if (q.name === 'crates.io' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.194.137'], 30)),
          );
        }

        if (q.name === 'www.redditstatic.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['146.75.33.140'], 30)),
          );
        }

        if (q.name === 'fastly199.example' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['199.232.0.223'], 60)),
          );
        }

        if (q.name === 'fastly-svc.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = makeServiceHttpsRecord('fastly-svc.example', {
            ttl: 120,
            alpn: ['h2'],
            ipv4hint: ['151.101.1.91'],
            ipv6hint: ['2a04:4e42::347'],
          });
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }

        if (q.name === 'fastly-v6hint.example') {
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord('fastly-v6hint.example', {
              ttl: 120,
              alpn: ['h2'],
              ipv6hint: ['2a04:4e42::347'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.3.77'], 90)),
            );
          }
        }

        if (q.name === 'raw.githubusercontent.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['185.199.108.133'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:50c0:8000::154'], 300)),
            );
          }
        }

        return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
      });

      // 1. pypi.org: slot (s=0, y=223) deduplicated across 151.101.64.223 & 151.101.128.223
      const pypiA = await postDohWire(mf, dns.query('pypi.org', 'A', { id: 0xa101 }), { cf: { country: 'CN' } });
      const pypiAMsg = dns.parse(new Uint8Array(await pypiA.arrayBuffer()));
      assert.deepEqual(
        pypiAMsg.answers.map((a) => a.rdata.A.addr),
        ['167.82.0.223', '167.82.48.223', '167.82.80.223'],
      );
      assert.equal(pypiAMsg.answers[0].ttl, 30);

      const pypiAaaa = await postDohWire(mf, dns.query('pypi.org', 'AAAA', { id: 0xa102 }), { cf: { country: 'CN' } });
      const pypiAaaaMsg = dns.parse(new Uint8Array(await pypiAaaa.arrayBuffer()));
      assert.equal(pypiAaaaMsg.rcode, 0);
      assert.equal(pypiAaaaMsg.answers.length, 0);

      // pypi.org HTTPS with cached 'fastly' classification & CNAME+SOA: 0 extra A queries, strips CNAME, no fake ECH
      const queriesBeforePypiHttps = upstreamQueries.length;
      const pypiHttps = await postDohWire(mf, dns.query('pypi.org', 'HTTPS', { id: 0xa103 }), { cf: { country: 'CN' } });
      const pypiHttpsWire = new Uint8Array(await pypiHttps.arrayBuffer());
      const pypiHttpsMsg = dns.parse(pypiHttpsWire);
      assert.equal(pypiHttpsMsg.rcode, 0);
      assert.equal(pypiHttpsMsg.answers.length, 0);
      assert.deepEqual(ech.extractHttpsEch(pypiHttpsMsg), []);
      assert.deepEqual(
        upstreamQueries.slice(queriesBeforePypiHttps),
        [`pypi.org:${dns.TYPES.HTTPS}`],
        'HTTPS NODATA on cached fastly domain must make 0 extra A queries',
      );

      // 2. Cold-start HTTPS NODATA (rubygems.org): 1 fallback A for classification, 0 extra A for slot translation
      const queriesBeforeRubyHttps = upstreamQueries.length;
      const rubyHttps = await postDohWire(mf, dns.query('rubygems.org', 'HTTPS', { id: 0xa104 }), { cf: { country: 'CN' } });
      const rubyHttpsMsg = dns.parse(new Uint8Array(await rubyHttps.arrayBuffer()));
      assert.equal(rubyHttpsMsg.rcode, 0);
      assert.equal(rubyHttpsMsg.answers.length, 0);
      assert.deepEqual(ech.extractHttpsEch(rubyHttpsMsg), []);
      assert.deepEqual(upstreamQueries.slice(queriesBeforeRubyHttps), [
        `rubygems.org:${dns.TYPES.HTTPS}`,
        `rubygems.org:${dns.TYPES.A}`,
      ]);

      // 3. Non-zero slots: crates.io (s=2, y=137), www.redditstatic.com (s=1, y=140), 199.232.0.223 (s=0, y=223)
      const cratesA = await postDohWire(mf, dns.query('crates.io', 'A', { id: 0xa105 }), { cf: { country: 'CN' } });
      assert.deepEqual(
        dns.parse(new Uint8Array(await cratesA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['167.82.2.137', '167.82.50.137', '167.82.82.137'],
      );

      const redditStaticA = await postDohWire(
        mf,
        dns.query('www.redditstatic.com', 'A', { id: 0xa106 }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await redditStaticA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['167.82.1.140', '167.82.49.140', '167.82.81.140'],
      );

      const fastly199A = await postDohWire(
        mf,
        dns.query('fastly199.example', 'A', { id: 0xa107 }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await fastly199A.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['167.82.0.223', '167.82.48.223', '167.82.80.223'],
      );

      // 4. ServiceMode HTTPS(65) with ipv4hint + ipv6hint -> rewrites ipv4hint, removes ipv6hint, no ECH
      const svcHttps = await postDohWire(
        mf,
        dns.query('fastly-svc.example', 'HTTPS', { id: 0xa108 }),
        { cf: { country: 'CN' } },
      );
      const svcSummary = ech.inspectHttps(new Uint8Array(await svcHttps.arrayBuffer()));
      assert.equal(svcSummary.serviceModeCount, 1);
      assert.deepEqual(svcSummary.alpn, ['h2']);
      assert.deepEqual(
        svcSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['167.82.1.91', '167.82.49.91', '167.82.81.91'],
      );
      assert.deepEqual(svcSummary.ipv6Hints, []);
      assert.deepEqual(svcSummary.echConfigs, []);

      // 5. ServiceMode HTTPS(65) with ipv6hint only -> fetches A, translates slot (s=3, y=77), sets ipv4hint, clears ipv6hint
      const v6HintHttps = await postDohWire(
        mf,
        dns.query('fastly-v6hint.example', 'HTTPS', { id: 0xa109 }),
        { cf: { country: 'CN' } },
      );
      const v6HintSummary = ech.inspectHttps(new Uint8Array(await v6HintHttps.arrayBuffer()));
      assert.equal(v6HintSummary.serviceModeCount, 1);
      assert.deepEqual(v6HintSummary.alpn, ['h2']);
      assert.deepEqual(
        v6HintSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['167.82.3.77', '167.82.51.77', '167.82.83.77'],
      );
      assert.deepEqual(v6HintSummary.ipv6Hints, []);
      assert.deepEqual(v6HintSummary.echConfigs, []);

      // 6. Anti-collateral: GitHub 185.199.108.133 passes through untouched; x.com stays on cf + ECH
      const ghA = await postDohWire(
        mf,
        dns.query('raw.githubusercontent.com', 'A', { id: 0xa10a }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await ghA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['185.199.108.133'],
      );
      const ghAaaa = await postDohWire(
        mf,
        dns.query('raw.githubusercontent.com', 'AAAA', { id: 0xa10b }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await ghAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
        ['2606:50c0:8000::154'],
      );

      const xA = await postDohWire(mf, dns.query('x.com', 'A', { id: 0xa10c }), { cf: { country: 'CN' } });
      assert.deepEqual(
        dns.parse(new Uint8Array(await xA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['104.20.28.74'],
      );
      const xHttps = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0xa10d }), { cf: { country: 'CN' } });
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await xHttps.arrayBuffer())), [CF_ECH_BASE64]);
    });
  });

  it('classifies cold-start HTTPS(65) directly from ech publicName (0 fallback A queries), falls back lazily if preferredDomain fails, and keeps CF_ALPN=[h3,h2]', async () => {
    const metaPublicEchBase64 = ech.filterEchConfigList(RAW_META_ECH, 'ech-public.atmeta.com').base64;

    await withSpyMiniflare({}, async (mf, ctrl) => {
      const targetAQueries = new Map();
      const incTargetA = (name) => targetAQueries.set(name, (targetAQueries.get(name) ?? 0) + 1);

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'])));
        }
        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.22'])));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700::33'], 300)));
        }
        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:4700:10::ac42:9e73'], 300)));
        }
        if (q.name === 'worker.vercel.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.99'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }
        if (q.name === 'star-mini.c10r.facebook.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.1'], 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }

        if (q.name === 'cdn.grok.com') {
          if (q.rtype === dns.TYPES.A) {
            incTargetA(q.name);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.10.20'], 120)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const target = 'cdn.grok.com.cdn.cloudflare.net';
            const rec = makeServiceHttpsRecord(target, {
              alpn: ['h2'],
              ech: ALT_CF_ECH_BASE64,
              ttl: 120,
            });
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                { name: q.name, rtype: dns.TYPES.CNAME, class: 1, ttl: 120, rdata: { Cname: { cname: target } } },
                rec,
              ]),
            );
          }
        }

        if (q.name === 'ech-vrc.example') {
          if (q.rtype === dns.TYPES.A) {
            incTargetA(q.name);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'], 120)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              alpn: ['h2'],
              ech: ALT_VRC_ECH_BASE64,
              ttl: 120,
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        if (q.name === 'ech-meta.example') {
          if (q.rtype === dns.TYPES.A) {
            incTargetA(q.name);
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.9'], 120)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              alpn: ['h2'],
              ech: metaPublicEchBase64,
              ttl: 120,
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      // 1. Cold-start cdn.grok.com HTTPS(65) with CNAME + alpn=['h2'] + cloudflare-ech.com ECH and NO IP hints
      const grokHttps = await postDohWire(mf, dns.query('cdn.grok.com', 'HTTPS', { id: 0xb101 }), {
        cf: { country: 'CN' },
      });
      assert.equal(grokHttps.status, 200);
      const grokWire = new Uint8Array(await grokHttps.arrayBuffer());
      const grokMsg = dns.parse(grokWire);
      const grokSummary = ech.inspectHttps(grokWire);
      assert.equal(targetAQueries.get('cdn.grok.com') ?? 0, 0, 'cdn.grok.com must issue 0 fallback A queries');
      assert.equal(grokMsg.answers.some((r) => r.rtype === dns.TYPES.CNAME), false, 'CNAME must be flattened');
      assert.equal(grokMsg.answers[0].name, 'cdn.grok.com');
      assert.deepEqual(grokSummary.echConfigs, [CF_ECH_BASE64]);
      assert.deepEqual(grokSummary.alpn, ['h2']);
      assert.deepEqual(
        grokSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['104.18.33.47'],
      );

      // 2. Cold-start vercel-ech.com & ech-public.atmeta.com HTTPS(65) without IP hints -> 0 target A queries
      const vrcHttps = await postDohWire(mf, dns.query('ech-vrc.example', 'HTTPS', { id: 0xb102 }), {
        cf: { country: 'CN' },
      });
      const vrcSummary = ech.inspectHttps(new Uint8Array(await vrcHttps.arrayBuffer()));
      assert.equal(targetAQueries.get('ech-vrc.example') ?? 0, 0, 'ech-vrc.example must issue 0 fallback A queries');
      assert.deepEqual(vrcSummary.echConfigs, [VRC_ECH_BASE64]);
      assert.deepEqual(vrcSummary.alpn, ['h2']);
      assert.deepEqual(
        vrcSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['76.76.21.99'],
      );

      const metaHttps = await postDohWire(mf, dns.query('ech-meta.example', 'HTTPS', { id: 0xb103 }), {
        cf: { country: 'CN' },
      });
      const metaSummary = ech.inspectHttps(new Uint8Array(await metaHttps.arrayBuffer()));
      assert.equal(targetAQueries.get('ech-meta.example') ?? 0, 0, 'ech-meta.example must issue 0 fallback A queries');
      assert.deepEqual(metaSummary.echConfigs, [metaPublicEchBase64]);
      assert.deepEqual(metaSummary.alpn, ['h2']);
      assert.deepEqual(
        metaSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['57.144.44.1'],
      );
      assert.deepEqual(metaSummary.ipv6Hints, []);

      // 3. Confirm CF_ALPN remains ['h3', 'h2'] on synthetic x.com HTTPS(65)
      const xHttps = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0xb104 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(ech.inspectHttps(new Uint8Array(await xHttps.arrayBuffer())).alpn, ['h3', 'h2']);
    });

    // 4. Preferred domain outage (cloudflare.182682.xyz returns 503): 0-RTT echConfigs path lazily fetches target A
    //    and falls back to Stage-1 CF IP instead of returning SERVFAIL.
    await withSpyMiniflare({}, async (mf, ctrl) => {
      let lazyFallbackAHits = 0;
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          return new MfResponse('preferred down', { status: 503 });
        }
        if (q.name === 'cdn-fallback.grok.com') {
          if (q.rtype === dns.TYPES.A) {
            lazyFallbackAHits++;
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.10.20'], 120)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              alpn: ['h2'],
              ech: ALT_CF_ECH_BASE64,
              ttl: 120,
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }
        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      const fbRes = await postDohWire(mf, dns.query('cdn-fallback.grok.com', 'HTTPS', { id: 0xb105 }), {
        cf: { country: 'CN' },
      });
      assert.equal(fbRes.status, 200);
      const fbWire = new Uint8Array(await fbRes.arrayBuffer());
      const fbMsg = dns.parse(fbWire);
      const fbSummary = ech.inspectHttps(fbWire);
      assert.equal(fbMsg.rcode, 0, 'preferredDomain outage must fall back lazily to Stage-1 IP without SERVFAIL');
      assert.ok(lazyFallbackAHits >= 1, 'must lazily query target A when preferredDomain fails with empty stage1Ips');
      assert.deepEqual(fbSummary.echConfigs, [CF_ECH_BASE64]);
      assert.deepEqual(fbSummary.alpn, ['h2']);
      assert.deepEqual(
        fbSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['104.18.10.20'],
      );
    });
  });
});
