import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { after, before } from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';

import { decode } from '../../packages/ech-probe/test/support.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '../..');
export const PUBLIC_DIR = path.join(REPO_ROOT, 'public');
export const ENTRANCE = '/aloneowo';

const require = createRequire(path.join(REPO_ROOT, 'package.json'));
export const { Miniflare, Response: MfResponse } = require('miniflare');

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

export const CF_ECH_BASE64 = (() => {
  const msg = dns.parse(Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64'));
  const extracted = ech.extractHttpsEch(msg);
  assert.equal(extracted.length, 1);
  return extracted[0];
})();

export const ALT_CF_ECH_BASE64 = (() => {
  const raw = decode(CF_ECH_BASE64);
  const copy = new Uint8Array(raw);
  // Flip ECHConfig.config_id (byte 6 of single-entry ECHConfigList)
  copy[6] = copy[6] ^ 0x55;
  return ech.parseEchConfigList(copy).base64;
})();

export const RAW_META_ECH = decode(metaFixture.base64);

export const FBCDN_ONLY_ECH_BYTES = (() => {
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

export const ALT_META_ECH_BYTES = (() => {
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

export const VRC_ECH_BYTES = makeSingleEntryEchConfigListBytes('vercel-ech.com');
export const VRC_ECH_BASE64 = ech.parseEchConfigList(VRC_ECH_BYTES).base64;
export const ALT_VRC_ECH_BYTES = makeSingleEntryEchConfigListBytes('vercel-ech.com', 0x44);
export const ALT_VRC_ECH_BASE64 = ech.parseEchConfigList(ALT_VRC_ECH_BYTES).base64;
export const SPOOFED_VRC_ECH_BYTES = makeSingleEntryEchConfigListBytes('evil-ech.example');
export const MIXED_VRC_ECH_BYTES = (() => {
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

export const WORKERD_MODULE_RULES = [
  { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
  { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
];

export const STATIC_ASSETS_CONFIG = {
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

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function makeDnsAnswerWire(queryMsg, answers, extra = {}) {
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

export function makeARecords(name, addrs, ttl = 300) {
  return addrs.map((addr) => ({
    name,
    rtype: dns.TYPES.A,
    class: 1,
    ttl,
    rdata: { A: { addr } },
  }));
}

export function makeAaaaRecords(name, addrs, ttl = 300) {
  return addrs.map((addr) => ({
    name,
    rtype: dns.TYPES.AAAA,
    class: 1,
    ttl,
    rdata: { Aaaa: { addr } },
  }));
}

export function makeSoaRecord(zone = 'example.com', ttl = 300, minimum = 300) {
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

export function makeRrsigRdata(typeCovered, signerName = 'example') {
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

export function makeServiceHttpsRecord(name, opts = {}) {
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

export function dnsWireResponse(wire, status = 200, extraHeaders = {}) {
  return new MfResponse(wire, {
    status,
    headers: {
      'Content-Type': doh.DNS_MEDIA_TYPE,
      ...extraHeaders,
    },
  });
}

export function makeCfEchHttpsWire(queryMsg, echBase64, ttl = 600) {
  const rec = makeServiceHttpsRecord('cloudflare-ech.com', {
    ttl,
    alpn: ['h2'],
    ech: echBase64,
  });
  return makeDnsAnswerWire(queryMsg, [rec]);
}

export async function postDohWire(mf, wire, opts = {}) {
  const pathname = opts.entrance ?? ENTRANCE;
  const headers = {
    'Content-Type': doh.DNS_MEDIA_TYPE,
    ...(opts.headers ?? {}),
  };
  return mf.dispatchFetch(`https://superdoh.test${pathname}`, {
    method: 'POST',
    headers,
    body: wire,
    redirect: opts.redirect ?? 'manual',
    ...(opts.cf ? { cf: opts.cf } : {}),
  });
}

export async function getDohWire(mf, wire, opts = {}) {
  const pathname = opts.entrance ?? ENTRANCE;
  const b64 = doh.encodeDnsBase64Url(wire);
  return mf.dispatchFetch(`https://superdoh.test${pathname}?dns=${b64}`, {
    method: opts.method ?? 'GET',
    headers: opts.headers ?? {},
    redirect: opts.redirect ?? 'manual',
    ...(opts.cf ? { cf: opts.cf } : {}),
  });
}

const tcpServerSockets = new WeakMap();

export function trackTcpServer(server) {
  const sockets = new Set();
  tcpServerSockets.set(server, sockets);
  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.once('close', () => sockets.delete(sock));
  });
  return server;
}

export async function closeTcpServer(server) {
  if (!server) return;
  const sockets = tcpServerSockets.get(server);
  if (sockets) {
    for (const sock of sockets) {
      try {
        sock.destroy();
      } catch {
        // Ignore already-destroyed sockets.
      }
    }
    sockets.clear();
  }
  try {
    server.closeAllConnections?.();
  } catch {
    // Ignore if unavailable or already closed.
  }
  await new Promise((resolve) => {
    server.close(() => resolve());
  });
}

export async function buildWorkerBundles(targetDir) {
  const wasmSrc = path.join(REPO_ROOT, 'packages/dns/dist/wasm/dns_bindgen_bg.wasm');
  fs.copyFileSync(wasmSrc, path.join(targetDir, 'dns_bindgen_bg.wasm'));

  const wasmExternalPlugin = {
    name: 'wasm-flat-external',
    setup(build) {
      build.onResolve({ filter: /\.wasm$/ }, () => ({
        path: './dns_bindgen_bg.wasm',
        external: true,
      }));
    },
  };

  const prodBundlePath = path.join(targetDir, 'worker-prod.js');
  const wrapperEntryPath = path.join(targetDir, 'worker-wrapper-entry.ts');
  const wrapperBundlePath = path.join(targetDir, 'worker-wrapper.js');

  const srcFsPath = (rel) => path.join(REPO_ROOT, 'src', rel).replaceAll('\\', '/');
  const supportFsPath = path
    .join(REPO_ROOT, 'packages/ech-probe/test/support.mjs')
    .replaceAll('\\', '/');

  fs.writeFileSync(
    wrapperEntryPath,
    `import { createWorkerHandler } from ${JSON.stringify(srcFsPath('index.ts'))};
import { DEFAULT_CONFIG } from ${JSON.stringify(srcFsPath('config.ts'))};
import { matchCompiledBytes } from ${JSON.stringify(srcFsPath('infra/cidr.ts'))};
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
      readable: new ReadableStream<Uint8Array>({ start(c) { rCtrl = c; } }),
      writable: new WritableStream<Uint8Array>({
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
    const asnHeader = request.headers.get('X-Test-Asn');
    const regionHeader = request.headers.get('X-Test-Region');
    const orgHeader = request.headers.get('X-Test-Org');
    const effectiveReq =
      countryHeader || asnHeader || regionHeader || orgHeader
        ? (() => {
            const clone = new Request(request);
            const existingCf = (request as Request & { cf?: Record<string, unknown> }).cf ?? {};
            const cfOverride: Record<string, unknown> = { ...existingCf };
            if (countryHeader) cfOverride.country = countryHeader;
            if (asnHeader) {
              const parsedAsn = Number(asnHeader);
              if (Number.isFinite(parsedAsn)) cfOverride.asn = parsedAsn;
            }
            if (regionHeader) cfOverride.regionCode = regionHeader;
            if (orgHeader) cfOverride.asOrganization = orgHeader;
            Object.defineProperty(clone, 'cf', { value: cfOverride });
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

  return {
    bundleDir: targetDir,
    prodBundlePath,
    wrapperBundlePath,
  };
}

function hasPrebuiltBundles(dir) {
  return (
    Boolean(dir) &&
    fs.existsSync(path.join(dir, 'worker-prod.js')) &&
    fs.existsSync(path.join(dir, 'worker-wrapper.js')) &&
    fs.existsSync(path.join(dir, 'dns_bindgen_bg.wasm'))
  );
}

export function setupWorkerSuite({ withProd = false } = {}) {
  let tmpDir = '';
  let ownsTmpDir = false;
  let prodBundlePath = '';
  let wrapperBundlePath = '';
  let mfProd = null;
  let prodOutbound = async () => new MfResponse('unexpected prod outbound', { status: 500 });
  const activeMiniflares = new Set();

  function cleanupTmpDir() {
    if (ownsTmpDir && tmpDir && fs.existsSync(tmpDir)) {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Best-effort exit fallback; after() asserts removal.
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

  before(async () => {
    try {
      const sharedDir = process.env.SUPERDOH_TEST_BUNDLE_DIR;
      if (hasPrebuiltBundles(sharedDir)) {
        tmpDir = sharedDir;
        ownsTmpDir = false;
        prodBundlePath = path.join(tmpDir, 'worker-prod.js');
        wrapperBundlePath = path.join(tmpDir, 'worker-wrapper.js');
      } else {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-worker-test-'));
        ownsTmpDir = true;
        const built = await buildWorkerBundles(tmpDir);
        prodBundlePath = built.prodBundlePath;
        wrapperBundlePath = built.wrapperBundlePath;
      }

      if (withProd) {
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
      }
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
    mfProd = null;
    if (ownsTmpDir) {
      cleanupTmpDir();
      assert.equal(
        tmpDir ? fs.existsSync(tmpDir) : false,
        false,
        'Temporary test bundle directory must be completely removed',
      );
    }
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

  return {
    getProdMf() {
      if (!mfProd) {
        throw new Error('setupWorkerSuite({ withProd: true }) is required to access mfProd');
      }
      return mfProd;
    },
    setProdOutbound(fn) {
      prodOutbound = fn;
    },
    withSpyMiniflare,
    withProdMiniflare,
  };
}
