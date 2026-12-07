import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';
import * as initMod from '@superdoh/dns/init';
import * as tcp from '@superdoh/dns/tcp';
import { name as wireName, record as wireRecord, u16, u32, wire } from './wire.mjs';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(testDir, '..');
const fixturesDir = path.join(testDir, 'fixtures');

const recordFixtures = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'records.json'), 'utf8'));
const realCaptures = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'real-dns.json'), 'utf8'));
const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));

const rec = (rtype, rdata, owner = 'example.com', ttl = 60, cls = 1) => ({
  name: owner,
  rtype,
  class: cls,
  ttl,
  rdata,
});

const baseMsg = (overrides = {}) => ({
  id: 0x4242,
  flags: 0x8180,
  questions: [{ name: 'example.com', rtype: 1, class: 1 }],
  answers: [],
  authority: [],
  additional: [],
  ...overrides,
});

function makeRrsig(typeCovered, signer = 'example') {
  return [
    ...u16(typeCovered),
    15, // algorithm Ed25519
    2, // labels
    ...u32(60), // original TTL
    ...u32(1900000000), // expiration
    ...u32(1700000000), // inception
    ...u16(1234), // key tag
    ...wireName(signer),
    ...Array(64).fill(0x42),
  ];
}

function makeTsig() {
  return [
    ...wireName('hmac-sha256'),
    0, 0, 0, 0, 0, 1,
    ...u16(300),
    ...u16(32),
    ...Array(32).fill(0x42),
    ...u16(0x4242),
    0, 0,
    0, 0,
  ];
}

function makeSig0() {
  return [
    ...u16(0), // type covered = 0 -> SIG(0)
    15,
    0,
    ...u32(0),
    ...u32(1900000000),
    ...u32(1700000000),
    ...u16(1234),
    ...wireName('example'),
    ...Array(64).fill(0x42),
  ];
}

function extractRealCloudflareEchBase64() {
  const raw = Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64');
  const parsed = dns.parse(raw);
  const httpsRec = parsed.answers.find((r) => r.rtype === dns.TYPES.HTTPS);
  assert.ok(httpsRec, 'expected HTTPS record in cloudflare-ech.com:65');
  const echBase64 = dns.svcb.getParam(httpsRec, dns.SVC_PARAMS.ECH);
  assert.equal(typeof echBase64, 'string');
  return echBase64;
}

function runIsolatedNode(code) {
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: pkgRoot,
    encoding: 'utf8',
    timeout: 15000,
  });
  return JSON.parse(out.trim());
}

describe('package exports and initialization (@superdoh/dns/init)', () => {
  it('all package.json conditional export targets exist in dist/ and top-level surface is clean', () => {
    const paths = [];
    const collect = (node) => {
      if (typeof node === 'string') {
        paths.push(node);
      } else if (node && typeof node === 'object') {
        for (const value of Object.values(node)) collect(value);
      }
    };
    collect(pkgJson.exports);
    assert.ok(paths.length >= 16, `expected >=16 export targets, got ${paths.length}`);
    for (const rel of paths) {
      const full = path.resolve(pkgRoot, rel);
      assert.ok(fs.existsSync(full), `missing export target: ${rel}`);
    }
    const workerdRuntime = fs.readFileSync(path.join(pkgRoot, 'dist/runtime/workerd.js'), 'utf8');
    assert.ok(!workerdRuntime.includes('node:'), 'workerd runtime must not import node:*');

    // Verify internal helpers are not leaked on the top-level namespace
    assert.equal('u16' in dns, false);
    assert.equal('u32' in dns, false);
    assert.equal('integer' in dns, false);
  });

  it('already-initialized singleton via @superdoh/dns works and @superdoh/dns/init is idempotent', async () => {
    assert.equal(initMod.isInitialized(), true);
    const wasmBytes = fs.readFileSync(path.join(pkgRoot, 'dist/wasm/dns_bindgen_bg.wasm'));
    await initMod.init(wasmBytes);
    initMod.initSync(wasmBytes);
    assert.equal(initMod.isInitialized(), true);
  });

  it('explicit async init() and sync initSync() work from uninitialized browser entrypoint', () => {
    const indexUrl = pathToFileURL(path.join(pkgRoot, 'dist/index.js')).href;
    const wasmPath = path.join(pkgRoot, 'dist/wasm/dns_bindgen_bg.wasm');

    const asyncResult = runIsolatedNode(`
      import fs from 'node:fs';
      import * as core from ${JSON.stringify(indexUrl)};
      import init, { isInitialized } from '@superdoh/dns/init';
      const before = isInitialized();
      let preInitError = null;
      try { core.query('example.com', 1, { id: 1 }); } catch (e) { preInitError = e.message; }
      const bytes = fs.readFileSync(${JSON.stringify(wasmPath)});
      await Promise.all([init(bytes), init(bytes)]);
      const after = isInitialized();
      const parsed = core.parse(core.query('example.com', 'HTTPS', { id: 42 }));
      console.log(JSON.stringify({ before, preInitError, after, id: parsed.id, qtype: parsed.questions[0].rtype }));
    `);
    assert.equal(asyncResult.before, false);
    assert.match(asyncResult.preInitError, /not initialized/i);
    assert.equal(asyncResult.after, true);
    assert.equal(asyncResult.id, 42);
    assert.equal(asyncResult.qtype, 65);

    const syncResult = runIsolatedNode(`
      import fs from 'node:fs';
      import * as core from ${JSON.stringify(indexUrl)};
      import { initSync, isInitialized } from '@superdoh/dns/init';
      const before = isInitialized();
      const bytes = fs.readFileSync(${JSON.stringify(wasmPath)});
      initSync(bytes);
      initSync({ module: bytes });
      const parsed = core.parse(core.query('sync.example', 28, { id: 7 }));
      console.log(JSON.stringify({ before, after: isInitialized(), id: parsed.id, qtype: parsed.questions[0].rtype }));
    `);
    assert.equal(syncResult.before, false);
    assert.equal(syncResult.after, true);
    assert.equal(syncResult.id, 7);
    assert.equal(syncResult.qtype, 28);
  });

  it('standalone subpath imports initialize WASM for /doh and /ech, and keep /tcp zero-WASM', () => {
    const tcpResult = runIsolatedNode(`
      import { frameTcpMessage, unframeTcpMessage, tcp } from '@superdoh/dns/tcp';
      import { isInitialized } from '@superdoh/dns/init';
      const pkt = new Uint8Array(12);
      pkt[0] = 0x12; pkt[1] = 0x34;
      const out = tcp.unframe(frameTcpMessage(pkt));
      console.log(JSON.stringify({ initialized: isInitialized(), len: out.byteLength, b0: unframeTcpMessage(tcp.frame(pkt))[0] }));
    `);
    assert.equal(tcpResult.initialized, false);
    assert.equal(tcpResult.len, 12);
    assert.equal(tcpResult.b0, 0x12);

    const dohResult = runIsolatedNode(`
      import { parseDohRequest } from '@superdoh/dns/doh';
      import { isInitialized } from '@superdoh/dns/init';
      const req = new Request('https://dns.example/resolve?name=example.com&type=AAAA', { headers: { Accept: 'application/dns-json' } });
      const parsed = await parseDohRequest(req, { allowJson: true });
      console.log(JSON.stringify({ initialized: isInitialized(), qtype: parsed.query.questions[0].rtype }));
    `);
    assert.equal(dohResult.initialized, true);
    assert.equal(dohResult.qtype, 28);

    const cfEch = extractRealCloudflareEchBase64();
    const echResult = runIsolatedNode(`
      import { setHttpsEch, getHttpsEch } from '@superdoh/dns/ech';
      import { isInitialized } from '@superdoh/dns/init';
      const rec = { name: 'example.com', rtype: 65, class: 1, ttl: 60, rdata: { Https: { priority: 1, target: '.', params: [] } } };
      setHttpsEch(rec, ${JSON.stringify(cfEch)});
      console.log(JSON.stringify({ initialized: isInitialized(), matched: getHttpsEch(rec) === ${JSON.stringify(cfEch)} }));
    `);
    assert.equal(echResult.initialized, true);
    assert.equal(echResult.matched, true);
  });
});

describe('all 38 native RR types (records.json)', () => {
  it('fixture contains all 38 native RR types', () => {
    assert.equal(recordFixtures.length, 38);
  });

  for (const row of recordFixtures) {
    it(`round-trips native RR type ${row.label} (${row.rtype})`, () => {
      const decoded = dns.rr.decodeRdata(row.rtype, row.bytes);
      const reEncoded = dns.rr.encodeRdata(row.rtype, decoded);
      assert.deepEqual(Array.from(reEncoded), row.bytes);

      const inputWire = Uint8Array.from(
        wire({ qtype: row.rtype, answers: [wireRecord(row.rtype, row.bytes)] }),
      );
      const parsed = dns.parse(inputWire);
      assert.equal('data' in parsed.answers[0], false, 'parse must omit data by default');
      assert.equal(parsed.answers[0].data, undefined);

      const withDisplay = dns.parse(inputWire, { includeDisplay: true });
      assert.equal(typeof withDisplay.answers[0].data, 'string');
      assert.ok(withDisplay.answers[0].data.length > 0);

      parsed.answers[0].name = 'longer-owner.example';
      parsed.answers[0].ttl = 123;
      const encoded = dns.encode(parsed);
      const reparsed = dns.parse(encoded);
      assert.equal(reparsed.answers[0].name, 'longer-owner.example');
      assert.equal(reparsed.answers[0].ttl, 123);
      assert.deepEqual(reparsed.answers[0].rdata, decoded);
      assert.deepEqual(Array.from(encoded.slice(-row.bytes.length)), row.bytes);
    });
  }
});

describe('all 21 real DNS captures (real-dns.json)', () => {
  const captureEntries = Object.entries(realCaptures);

  it('fixture contains all 21 real captures', () => {
    assert.equal(captureEntries.length, 21);
  });

  for (const [label, b64] of captureEntries) {
    it(`parses, inspects, extracts IPs, converts DNS-JSON, and round-trips ${label}`, () => {
      const raw = new Uint8Array(Buffer.from(b64, 'base64'));
      const expectedType = Number(label.split(':').at(-1));

      const pkt = dns.inspect(raw);
      assert.equal(pkt.valid, true);
      assert.equal(pkt.isResponse, true);
      assert.equal(pkt.ok, pkt.rcode === 0);

      const parsedDefault = dns.parse(raw);
      assert.equal(parsedDefault.isResponse, true);
      assert.equal(parsedDefault.questions[0].rtype, expectedType);
      for (const sec of [parsedDefault.answers, parsedDefault.authority, parsedDefault.additional]) {
        for (const r of sec) {
          assert.equal('data' in r, false, `${label}: default parse must omit data`);
        }
      }

      const parsedDisplay = dns.parse(raw, { includeDisplay: true });
      for (const sec of [parsedDisplay.answers, parsedDisplay.authority, parsedDisplay.additional]) {
        for (const r of sec) {
          assert.equal(typeof r.data, 'string', `${label}: includeDisplay must populate data`);
        }
      }

      const encoded = dns.encode(parsedDefault);
      assert.deepEqual(dns.parse(encoded), parsedDefault);
      assert.deepEqual(dns.parse(encoded, { includeDisplay: true }), parsedDisplay);

      const dnsJson = pkt.json();
      assert.equal(dnsJson.Question[0].type, expectedType);
      assert.equal(dnsJson.Answer.length, parsedDefault.answers.length);

      const expectedIps = parsedDefault.answers.filter(
        (r) => r.rtype === dns.TYPES.A || r.rtype === dns.TYPES.AAAA,
      );
      const ipsAll = dns.ip.extract(raw);
      assert.equal(ipsAll.length, expectedIps.length);
      assert.equal(pkt.ips.length, expectedIps.length);
      const ipsV4 = dns.ip.extract(raw, dns.TYPES.A);
      assert.equal(
        ipsV4.length,
        expectedIps.filter((r) => r.rtype === dns.TYPES.A).length,
      );
      assert.equal(pkt.ipv4s().length, ipsV4.length);
      const ipsV6 = dns.ip.extract(raw, 'AAAA');
      assert.equal(
        ipsV6.length,
        expectedIps.filter((r) => r.rtype === dns.TYPES.AAAA).length,
      );
      assert.equal(pkt.ipv6s().length, ipsV6.length);
    });
  }
});

describe('human-friendly verbs: query, inspect, reply, and rr.* record builders', () => {
  it('supports query() with clientIp, explicit ecs, RFC 8467 pad, and TCP framing', () => {
    const qSimple = dns.query('example.com', 'A', { id: 0x1001 });
    assert.equal(dns.inspect(qSimple).id, 0x1001);

    const qEcs = dns.query('example.com', 'AAAA', {
      id: 0x1002,
      clientIp: '203.0.114.99',
      ipv4Prefix: 24,
    });
    const parsedEcs = dns.parse(qEcs);
    assert.deepEqual(dns.edns.ecs.get(parsedEcs), {
      address: '203.0.114.0',
      sourcePrefix: 24,
      scopePrefix: 0,
    });

    // Private clientIp is NOT leaked into ECS
    const qPrivate = dns.query('example.com', 'A', { clientIp: '192.168.1.9' });
    assert.equal(dns.edns.ecs.get(dns.parse(qPrivate)), null);

    // Explicit ecs + RFC 8467 query padding + TCP framing
    const qExplicitPaddedTcp = dns.query('example.com', 'HTTPS', {
      id: 0x1003,
      ecs: { address: '198.51.100.0', sourcePrefix: 24 },
      pad: true,
      tcp: true,
    });
    const unframed = tcp.unframeTcpMessage(qExplicitPaddedTcp);
    assert.equal(unframed.byteLength % 128, 0);
    assert.deepEqual(dns.edns.ecs.get(dns.parse(unframed)), {
      address: '198.51.100.0',
      sourcePrefix: 24,
      scopePrefix: 0,
    });
  });

  it('supports reply(), reply.{ips,nodata,nxdomain,servfail,error}, and DnsPacketView helpers', () => {
    const cfEch = extractRealCloudflareEchBase64();
    const q = dns.query('service.example', 'A', { id: 0x2233, edns: true });

    const ipWire = dns.reply(q, ['1.1.1.1', '1.0.0.1'], { ttl: 90 });
    const pkt = dns.inspect(ipWire, q);
    assert.equal(pkt.ok, true);
    assert.equal(pkt.rcode, 0);
    assert.deepEqual(pkt.ipStrings, ['1.1.1.1', '1.0.0.1']);

    assert.equal(dns.inspect(dns.reply.nodata(q), q).answerCount, 0);
    assert.equal(dns.inspect(dns.reply.nodata(q), q).rcode, 0);
    assert.equal(dns.inspect(dns.reply.nxdomain(q), q).rcode, 3);

    const sf = dns.reply.servfail(q, { edeCode: 22, edeText: 'No Reachable Authority' });
    const sfPkt = dns.inspect(sf, q);
    assert.equal(sfPkt.ok, false);
    assert.equal(sfPkt.rcode, 2);
    assert.deepEqual(dns.edns.ede.get(sfPkt.parse()), {
      code: 22,
      text: 'No Reachable Authority',
    });

    // Mixed records + HTTPS ECH via reply()
    const hq = dns.query('service.example', 'HTTPS', { id: 0x3344 });
    const hWire = dns.reply(
      hq,
      [
        dns.rr.cname('service.example', 'cdn.service.example', 120),
        dns.rr.https('cdn.service.example', {
          alpn: ['h2', 'h3'],
          ipv4Hint: ['198.51.100.10'],
          ech: cfEch,
          port: 8443,
        }),
      ],
      { pad: true },
    );
    assert.equal(hWire.byteLength % 468, 0);
    const hView = dns.inspect(hWire, hq);
    assert.equal(hView.ech, cfEch);
    assert.deepEqual(hView.https().alpn, ['h2', 'h3']);

    // pkt.edit() fluent editing directly from DnsPacketView
    const editedFromView = hView.edit().ttl(45).bytes();
    assert.equal(dns.parse(editedFromView).answers[0].ttl, 45);
  });

  it('supports all rr.* record builders, rr.value(), rr.record(), rr.raw(), and plain mutators', () => {
    const cfEch = extractRealCloudflareEchBase64();
    const records = [
      dns.rr.a('example.com', '93.184.216.34', 60),
      dns.rr.aaaa('example.com', '2001:db8::1', 60),
      dns.rr.cname('www.example.com', 'example.com', 120),
      dns.rr.ns('example.com', 'ns1.example.com'),
      dns.rr.ptr('34.216.184.93.in-addr.arpa', 'example.com'),
      dns.rr.dname('legacy.example.com', 'modern.example.com'),
      dns.rr.txt('example.com', 'v=spf1 -all'),
      dns.rr.mx('example.com', 'mail.example.com', 10),
      dns.rr.srv('_sip._tcp.example.com', 'sip.example.com', 5060, { priority: 10, weight: 20 }),
      dns.rr.soa('example.com', 'ns1.example.com', 'hostmaster.example.com', 2026120501),
      dns.rr.caa('example.com', 'issue', 'letsencrypt.org'),
      dns.rr.https('example.com', { alpn: ['h2'], ech: cfEch, dohPath: '/dns-query{?dns}', ohttp: true }),
      dns.rr.svcb('_dns.example.com', { target: 'doh.example.com', alpn: ['h2'], port: 443 }),
      dns.rr.tlsa('_443._tcp.example.com', 3, 1, 1, new Uint8Array(32).fill(0xab)),
      dns.rr.ds('example.com', 12345, 13, 2, 'aa'.repeat(32)),
      dns.rr.dnskey('example.com', 257, 15, Buffer.alloc(32, 7).toString('base64')),
      dns.rr.sshfp('example.com', 4, 2, new Uint8Array(32).fill(0xcd)),
      dns.rr.naptr('example.com', 100, 10, 'u', 'E2U+sip', '!^.*$!sip:info@example.com!', '.'),
      dns.rr.raw('example.com', 65280, [1, 2, 3, 4]),
      dns.rr.record('example.com', 'HINFO', { Hinfo: { cpu: 'ARM64', os: 'Linux' } }),
    ];

    assert.equal(dns.rr.value(records[0]), '93.184.216.34');
    assert.equal(dns.rr.value(records[1]), '2001:db8::1');
    assert.equal(dns.rr.value(records[2]), 'example.com');
    assert.deepEqual(dns.rr.value(records[6]), ['v=spf1 -all']);

    const msg = dns.rr.createMessage({
      id: 0x7788,
      flags: dns.FLAGS.QR | dns.FLAGS.RA,
      questions: [{ name: 'example.com', rtype: dns.TYPES.ANY, class: 1 }],
    });
    dns.rr.add(msg, records);
    const wireBytes = dns.encode(msg);
    const roundtripped = dns.parse(wireBytes);
    assert.equal(roundtripped.answers.length, records.length);
  });
});

describe('core packet, wire fast-scan, RDATA, and validation ops', () => {
  it('supports query, reply, inspect, ip.extract, toDnsJson, and 12-bit extended RCODE', () => {
    const q = dns.query('example.com', 'TXT', {
      id: 0x4242,
      class: 3,
      flags: dns.FLAGS.RD | dns.FLAGS.CD,
    });
    const vQuery = dns.inspect(q);
    assert.equal(vQuery.valid, true);
    assert.equal(vQuery.id, 0x4242);
    assert.equal(vQuery.isResponse, false);
    assert.equal(vQuery.rcode, 0);
    assert.equal(vQuery.questionCount, 1);
    assert.equal(vQuery.answerCount, 0);

    const respWire = dns.reply(q, [], { rcode: 3, ra: false });
    const parsedResp = dns.parse(respWire);
    assert.equal(parsedResp.id, 0x4242);
    assert.equal(parsedResp.flags, 0x8113); // QR | RD | CD | NXDOMAIN, no RA when ra: false
    assert.equal(parsedResp.additional.length, 0);

    const matched = dns.inspect(respWire, q);
    assert.equal(matched.valid, true);
    assert.equal(matched.rcode, 3);

    // Mismatching ID / class / QR fails inspect(resp, query)
    parsedResp.id += 1;
    assert.throws(() => dns.inspect(dns.encode(parsedResp), q));
    parsedResp.id -= 1;
    parsedResp.questions[0].class = 1;
    assert.throws(() => dns.inspect(dns.encode(parsedResp), q));
    assert.throws(() => dns.inspect(q, q));

    // Extended RCODE in reply
    const extResp = dns.parse(dns.reply(q, [], { rcode: 16, udpPayloadSize: 1232 }));
    assert.equal(dns.edns.getRcode(extResp), 16);

    // ip.extract + toDnsJson
    const ipMsg = baseMsg({
      answers: [
        dns.rr.a('example.com', '8.8.8.8'),
        dns.rr.aaaa('example.com', '2001:db8::1'),
        dns.rr.txt('example.com', ['hello']),
      ],
    });
    const ipWire = dns.encode(ipMsg);
    const ips = dns.ip.extract(ipWire);
    assert.equal(ips.length, 2);
    assert.deepEqual(ips[0], {
      name: 'example.com',
      rtype: 1,
      address: '8.8.8.8',
      bytes: new Uint8Array([8, 8, 8, 8]),
      ttl: 300,
    });
    assert.equal(ips[1].address, '2001:db8::1');
    assert.equal(ips[1].bytes.length, 16);
    assert.equal(dns.ip.extract(ipWire, 1).length, 1);
    assert.equal(dns.ip.extract(ipWire, 28).length, 1);

    const dj = dns.toDnsJson(ipWire);
    assert.equal(dj.Status, 0);
    assert.equal(dj.RD, true);
    assert.equal(dj.RA, true);
    assert.equal(dj.Answer.length, 3);
  });

  it('handles byteOffset views, root names, compressed RDATA, non-IN class, and typeCode/typeName', () => {
    const q = dns.query('.', 2, { id: 0 });
    const storage = new Uint8Array(q.length + 16);
    storage.set(q, 5);
    const p1 = dns.parse(storage.subarray(5, 5 + q.length));
    const p2 = dns.parse(new DataView(storage.buffer, 5, q.length));
    assert.equal(p1.questions[0].name, '.');
    assert.deepEqual(p1, p2);

    // Compressed RDATA pointers survive inserting and moving sections
    const ptr = [0xc0, 12];
    const compressed = Uint8Array.from(
      wire({
        answers: [wireRecord(5, ptr), wireRecord(15, [...u16(10), ...ptr])],
        authority: [wireRecord(6, [...ptr, ...ptr, ...[1, 2, 3, 4, 5].flatMap(u32)])],
        additional: [wireRecord(33, [...u16(1), ...u16(2), ...u16(443), ...ptr])],
      }),
    );
    const parsed = dns.parse(compressed, { includeDisplay: true });
    const before = [...parsed.answers, ...parsed.authority, ...parsed.additional].map((r) => r.data);
    parsed.answers.unshift(rec(1, { A: { addr: '8.8.8.8' } }, 'added.example'));
    parsed.additional.push(parsed.authority.pop());
    const out = dns.parse(dns.encode(parsed), { includeDisplay: true });
    assert.deepEqual(
      [out.answers[1].data, out.answers[2].data, out.additional[1].data, out.additional[0].data],
      before,
    );

    assert.equal(dns.typeCode('https'), 65);
    assert.equal(dns.typeName(65), 'HTTPS');
    assert.equal(dns.typeCode('TYPE65280'), 65280);
    assert.equal(dns.typeName(65280), 'TYPE65280');
    assert.throws(() => dns.typeName(65536));
    assert.equal(dns.normalizeDomainName('Example.COM.'), 'example.com');
    assert.equal(dns.normalizeDomainName('.'), '.');
    assert.equal(dns.normalizeDomainName(''), '.');
  });

  it('enforces single-pass validation, OPT placement, trailing bytes, Raw passthrough, and encode.response size/auth rules', () => {
    assert.deepEqual(Array.from(dns.rr.encodeRdata(1, { Raw: [1, 2] })), [1, 2]);
    assert.deepEqual(Array.from(dns.rr.encodeRdata(1, { Raw: new Uint8Array([3, 4]) })), [3, 4]);
    assert.throws(() => dns.rr.encodeRdata(1, { Raw: new Uint8Array(65536) }));

    assert.throws(() => dns.rr.encodeRdata(28, { A: { addr: '1.2.3.4' } }));
    assert.throws(() => dns.rr.decodeRdata(5, [192, 0]));
    assert.throws(() => dns.encode(baseMsg({ answers: [{ ...rec(1, { A: { addr: '1.2.3.4' } }), ttl: -1 }] })));

    const viewMsg = dns.parse(dns.encode(baseMsg({
      answers: [
        rec(65, { Https: { priority: 1, target: '.', params: [{ key: 65001, data: new Uint8Array([9, 8]) }] } }),
      ],
      additional: [
        { name: '.', rtype: 41, class: 1232, ttl: 0, rdata: { Opt: { options: [{ code: 65001, data: new Uint8Array([7, 6]) }] } } },
      ],
    })));
    assert.equal(viewMsg.isResponse, true);
    const reEncodedParsed = dns.encode(viewMsg);
    assert.deepEqual(dns.parse(reEncodedParsed), viewMsg);

    const opt = { name: '.', rtype: 41, class: 1232, ttl: 0, rdata: { Opt: { options: [] } } };
    assert.throws(() => dns.encode(baseMsg({ additional: [opt, opt] })));
    assert.throws(() => dns.encode(baseMsg({ answers: [opt] })));
    assert.throws(() => dns.encode(baseMsg({ additional: [{ ...opt, name: 'bad.example' }] })));
    assert.throws(() => dns.parse(Uint8Array.from([...wire(), 0])));
    assert.throws(() => dns.inspect(Uint8Array.from([...wire(), 0])));
    assert.throws(() => dns.toDnsJson(Uint8Array.from([...wire(), 0])));

    const q = dns.query('example.com', 1, { id: 0x4242 });
    const resp = baseMsg({ answers: [rec(1, { A: { addr: '1.2.3.4' } })] });
    const fullWire = dns.encode(resp);
    assert.deepEqual(dns.encode.response(resp, q, fullWire.length), fullWire);
    assert.equal(dns.encode.response(resp, q, fullWire.length - 1), null);
    assert.throws(() => dns.encode.response(baseMsg({ id: 7 }), q, 65535));
    assert.equal(dns.encode.response(baseMsg({ id: 7 }), q, 0), null);

    for (const [rtype, data, owner, cls] of [
      [250, makeTsig(), wireName('key.example'), 255],
      [24, makeSig0(), wireName('example.com'), 1],
    ]) {
      const signed = dns.parse(
        Uint8Array.from(wire({ additional: [wireRecord(rtype, data, owner, cls, 0)] })),
      );
      assert.throws(() => dns.encode(signed));
      assert.throws(() => dns.encode.response(signed, q, 65535, { stripAuth: false }));
      const stripped = dns.encode(signed, { stripAuth: true });
      assert.deepEqual(dns.encode.response(signed, q, 65535), stripped);
      assert.equal(dns.parse(stripped).additional.length, 0);
    }
  });

  it('enforces domain 0.13.1 protocol invariants (0-byte TXT, ZONEMD digest >= 12, DS/CDS SHA-512)', () => {
    assert.throws(() => dns.rr.decodeRdata(dns.TYPES.TXT, []));
    assert.throws(() => dns.parse(Uint8Array.from(wire({ qtype: 16, answers: [wireRecord(16, [])] }))));
    assert.deepEqual(dns.rr.decodeRdata(dns.TYPES.TXT, [0]), { Txt: [''] });

    const shortZonemdWire = [...u32(1), 1, 1, ...Array(11).fill(0xaa)];
    assert.throws(() => dns.rr.decodeRdata(63, shortZonemdWire));
    assert.throws(() =>
      dns.rr.encodeRdata(63, { Zonemd: { serial: 1, scheme: 1, algo: 1, digest: Array(11).fill(0xaa) } }),
    );
    const validZonemdWire = [...u32(1), 1, 1, ...Array(12).fill(0xaa)];
    const decodedZonemd = dns.rr.decodeRdata(63, validZonemdWire);
    assert.deepEqual(Array.from(dns.rr.encodeRdata(63, decodedZonemd)), validZonemdWire);

    const sha512Digest = Array(64).fill(0x5a);
    const dsWire = [...u16(12345), 15, 6, ...sha512Digest];
    for (const rtype of [dns.TYPES.DS, 59]) {
      const decoded = dns.rr.decodeRdata(rtype, dsWire);
      assert.deepEqual(Array.from(dns.rr.encodeRdata(rtype, decoded)), dsWire);
    }
  });

  it('rejects Unknown RDATA bypass, oversized standalone decoders (>65535), and Unicode typeCode folding', () => {
    const unknownCases = [
      [1, { Unknown: { rtype: 'A', data: '010203' } }],
      [16, { Unknown: { rtype: 'TXT', data: '' } }],
      [5, { Unknown: { rtype: 'CNAME', data: 'c000' } }],
      [41, { Unknown: { rtype: 'OPT', data: '000c00020001' } }],
      [65, { Unknown: { rtype: 'HTTPS', data: '00010000020000' } }],
    ];
    for (const [rtype, rdata] of unknownCases) {
      assert.throws(() => dns.rr.encodeRdata(rtype, rdata), `encodeRdata(${rtype}) must reject Unknown`);
      const section = rtype === 41 ? 'additional' : 'answers';
      const owner = rtype === 41 ? '.' : 'example.com';
      assert.throws(
        () => dns.encode(baseMsg({ [section]: [rec(rtype, rdata, owner)] })),
        `encode(${rtype}) must reject Unknown`,
      );
    }

    assert.throws(() => dns.edns.ede.decode(new Uint8Array(70000)));
    assert.throws(() => dns.svcb.decodeParam(4, new Uint8Array(65536)));
    assert.throws(() => dns.svcb.decodeParam(10, new Uint8Array(70000)));
    assert.throws(() => dns.svcb.decodeParam(1, new Uint8Array(70000)));
    assert.throws(() => dns.svcb.decodeParam(6, new Uint8Array(65536)));

    assert.throws(() => dns.typeCode('s\u0131g'));
    assert.throws(() => dns.typeCode('ts\u0131g'));
  });
});

describe('SVCB/HTTPS params (svcb.*) and EDNS options (edns.*) + RFC 8467 padding (pad)', () => {
  it('supports SVCB/HTTPS dohpath(7), ohttp(8), tls-supported-groups(9), ech(5), alpn(1), mandatory(0), port(3), hints(4,6), and unknown keys', () => {
    assert.deepEqual(dns.SVC_PARAMS, {
      MANDATORY: 0,
      ALPN: 1,
      NO_DEFAULT_ALPN: 2,
      PORT: 3,
      IPV4HINT: 4,
      ECH: 5,
      IPV6HINT: 6,
      DOHPATH: 7,
      OHTTP: 8,
      TLS_SUPPORTED_GROUPS: 9,
    });

    const cfEch = extractRealCloudflareEchBase64();
    let r = rec(dns.TYPES.HTTPS, { Https: { priority: 1, target: '.', params: [{ key: 65001, data: [0, 255] }] } });
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.ALPN, ['h2', 'h3']);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.NO_DEFAULT_ALPN, null);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.PORT, 8443);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.IPV4HINT, ['192.0.2.1', '192.0.2.2']);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.ECH, cfEch);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.IPV6HINT, ['2001:db8::1']);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.DOHPATH, '/dns-query{?dns}');
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.OHTTP, null);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, [29, 23, 24]);
    r = dns.svcb.setParam(r, dns.SVC_PARAMS.MANDATORY, [7, 1, 8]);

    const encodedWire = dns.encode(baseMsg({ answers: [r] }));
    const reparsed = dns.parse(encodedWire).answers[0];
    assert.deepEqual(
      reparsed.rdata.Https.params.map((p) => p.key),
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 65001],
    );
    assert.deepEqual(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.MANDATORY), [1, 7, 8]);
    assert.deepEqual(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.ALPN), ['h2', 'h3']);
    assert.deepEqual(
      dns.svcb.decodeParam(
        dns.SVC_PARAMS.ALPN,
        dns.svcb.encodeParam(dns.SVC_PARAMS.ALPN, ['h2', [0x68, 0x33]]),
      ),
      ['h2', 'h3'],
    );
    assert.deepEqual(dns.svcb.decodeParam(dns.SVC_PARAMS.ALPN, [1, 0xff]), ['\u00ff']);
    assert.equal(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.NO_DEFAULT_ALPN), null);
    assert.equal(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.PORT), 8443);
    assert.deepEqual(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.IPV4HINT), ['192.0.2.1', '192.0.2.2']);
    assert.equal(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.ECH), cfEch);
    assert.deepEqual(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.IPV6HINT), ['2001:db8::1']);
    assert.equal(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.DOHPATH), '/dns-query{?dns}');
    assert.equal(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.OHTTP), null);
    assert.deepEqual(dns.svcb.getParam(reparsed, dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS), [29, 23, 24]);
    assert.deepEqual(dns.svcb.getParam(reparsed, 65001), [0, 255]);

    assert.throws(() => dns.svcb.encodeParam(dns.SVC_PARAMS.OHTTP, 'not-null'));
    assert.throws(() => dns.svcb.decodeParam(dns.SVC_PARAMS.OHTTP, [1]));
    assert.throws(() => dns.svcb.encodeParam(dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, []));
    assert.throws(() => dns.svcb.decodeParam(dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, [0, 29, 1]));
    assert.throws(() => dns.svcb.decodeParam(dns.SVC_PARAMS.DOHPATH, [0xff, 0xfe]));
    assert.throws(() => dns.svcb.encodeParam(dns.SVC_PARAMS.ECH, 'AAE='));

    dns.svcb.removeParam(reparsed, dns.SVC_PARAMS.DOHPATH);
    assert.throws(() => dns.rr.encodeRdata(65, reparsed.rdata));
    dns.svcb.removeParam(reparsed, dns.SVC_PARAMS.MANDATORY);
    assert.ok(dns.rr.encodeRdata(65, reparsed.rdata).byteLength > 0);
  });

  it('supports EDNS ECS(8), Cookie(10), TcpKeepalive(11), Padding(12), EDE(15), and extended RCODE', () => {
    assert.deepEqual(dns.EDNS_OPTIONS, {
      ECS: 8,
      COOKIE: 10,
      TCP_KEEPALIVE: 11,
      PADDING: 12,
      EDE: 15,
    });

    let msg = baseMsg();
    assert.throws(() => dns.edns.set(msg, { flags: 0x8000 })); // udpPayloadSize required on create
    msg = dns.edns.set(msg, {
      udpPayloadSize: 1232,
      version: 0,
      extendedRcode: 0,
      dnssecOk: true,
      options: [{ code: 65001, data: [0, 255] }],
    });

    dns.edns.ecs.set(msg, { address: '10.1.2.255', sourcePrefix: 25 });
    assert.deepEqual(dns.edns.ecs.get(msg), { address: '10.1.2.128', sourcePrefix: 25, scopePrefix: 0 });
    for (const [address, width] of [['192.168.1.255', 32], ['2001:db8::abcd', 128]]) {
      for (const prefix of [0, 1, 7, width - 1, width]) {
        const bytes = dns.edns.ecs.encode({ address, sourcePrefix: prefix });
        assert.equal(bytes.length, 4 + Math.ceil(prefix / 8));
        const val = dns.edns.ecs.decode(bytes);
        assert.equal(val.sourcePrefix, prefix);
        assert.deepEqual(dns.edns.ecs.encode(val), bytes);
      }
    }
    assert.throws(() => dns.edns.ecs.encode({ address: '1.2.3.4', sourcePrefix: 33 }));
    assert.throws(() => dns.edns.ecs.decode([0, 1, 25, 0, 1, 2, 3, 255]));

    const clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
    const serverCookie = [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
    dns.edns.cookie.set(msg, { client: clientCookie });
    assert.deepEqual(dns.edns.cookie.get(msg), { client: clientCookie });
    dns.edns.cookie.set(msg, { client: clientCookie, server: serverCookie });
    assert.deepEqual(dns.edns.cookie.get(msg), { client: clientCookie, server: serverCookie });
    assert.throws(() => dns.edns.cookie.encode({ client: [1, 2, 3] }));
    assert.throws(() => dns.edns.cookie.encode({ client: clientCookie, server: [1, 2, 3, 4] }));
    assert.throws(() => dns.edns.cookie.encode({ client: clientCookie, server: Array(33).fill(1) }));

    dns.edns.keepalive.set(msg, {});
    assert.deepEqual(dns.edns.keepalive.get(msg), {});
    assert.equal(dns.edns.keepalive.encode({}).byteLength, 0);
    dns.edns.keepalive.set(msg, { timeout: 300 });
    assert.deepEqual(dns.edns.keepalive.get(msg), { timeout: 300 });
    assert.deepEqual(Array.from(dns.edns.keepalive.encode({ timeout: 300 })), [1, 44]);
    assert.throws(() => dns.edns.keepalive.decode([1]));
    assert.throws(() => dns.edns.keepalive.decode([1, 2, 3]));

    dns.edns.padding.set(msg, 16);
    assert.equal(dns.edns.padding.get(msg), 16);
    assert.deepEqual(Array.from(dns.edns.padding.encode(4)), [0, 0, 0, 0]);
    assert.equal(dns.edns.padding.decode([0, 1, 0]), 3);

    // Duplicate ECS in a single OPT record is rejected (RFC 7871 §6)
    const dupEcsMsg = baseMsg({
      additional: [
        {
          name: '.',
          rtype: 41,
          class: 1232,
          ttl: 0,
          rdata: {
            Opt: {
              options: [
                { code: 8, data: [0, 1, 0, 0] },
                { code: 8, data: [0, 1, 0, 0] },
              ],
            },
          },
        },
      ],
    });
    assert.throws(() => dns.encode(dupEcsMsg), /duplicate ECS/i);

    dns.edns.ede.set(msg, { code: 22, text: '测试 EDE' });
    assert.deepEqual(dns.edns.ede.get(msg), { code: 22, text: '测试 EDE' });
    assert.throws(() => dns.edns.ede.decode([0]));

    const roundtripped = dns.parse(dns.encode(msg));
    assert.deepEqual(dns.edns.ecs.get(roundtripped), { address: '10.1.2.128', sourcePrefix: 25, scopePrefix: 0 });
    assert.deepEqual(dns.edns.cookie.get(roundtripped), { client: clientCookie, server: serverCookie });
    assert.deepEqual(dns.edns.keepalive.get(roundtripped), { timeout: 300 });
    assert.equal(dns.edns.padding.get(roundtripped), 16);
    assert.deepEqual(dns.edns.ede.get(roundtripped), { code: 22, text: '测试 EDE' });
    assert.deepEqual(Array.from(dns.edns.getOption(roundtripped, 65001)), [0, 255]);

    dns.edns.setRcode(roundtripped, 0xabc);
    const extWire = dns.encode(roundtripped);
    assert.equal(dns.edns.getRcode(dns.parse(extWire)), 0xabc);
    assert.equal(dns.toDnsJson(extWire).Status, 0xabc);

    dns.edns.removeOption(roundtripped, dns.EDNS_OPTIONS.ECS);
    assert.equal(dns.edns.ecs.get(roundtripped), null);
    assert.ok(dns.edns.cookie.get(roundtripped) !== null);
    dns.edns.remove(roundtripped);
    assert.equal(dns.edns.get(roundtripped), null);
  });

  it('unified pad() applies RFC 8467 block multiples on both wire bytes and DnsMessage', () => {
    const qMsg = dns.parse(dns.query('example.com', 'HTTPS', { id: 0x1111 }));
    dns.pad(qMsg);
    const qWire = dns.encode(qMsg);
    assert.equal(qWire.byteLength % 128, 0);
    assert.ok(dns.edns.padding.get(dns.parse(qWire)) !== null);

    dns.pad(qMsg);
    assert.equal(dns.encode(qMsg).byteLength, qWire.byteLength);

    const rMsg = baseMsg({ answers: [rec(1, { A: { addr: '1.2.3.4' } })] });
    dns.pad(rMsg);
    const rWire = dns.encode(rMsg);
    assert.equal(rWire.byteLength % 468, 0);

    const customMsg = baseMsg({ answers: [rec(1, { A: { addr: '9.9.9.9' } })] });
    dns.pad(customMsg, 64, 1400);
    const cWire = dns.encode(customMsg);
    assert.equal(cWire.byteLength % 64, 0);
    assert.equal(dns.edns.get(dns.parse(cWire)).udpPayloadSize, 1400);

    const spMsg = baseMsg({ answers: [rec(1, { A: { addr: '9.9.9.9' } })] });
    const spWire = dns.encode(spMsg, { padBlockSize: 64, padUdpPayloadSize: 1400 });
    assert.deepEqual(spWire, cWire);
    assert.equal(dns.edns.get(spMsg), null);

    // Wire-to-wire pad(wire, blockSize)
    const rawResp = dns.encode(spMsg);
    const wirePadded = dns.pad(rawResp, 468);
    assert.equal(wirePadded.byteLength % 468, 0);

    const q = dns.query('example.com', 1, { id: 0x4242 });
    const edWire = dns.edit(spMsg, { clone: true }).pad(468, 1232).bytes();
    assert.equal(edWire.byteLength % 468, 0);
    const edRespWire = dns.edit(spMsg, { clone: true }).pad(468, 1232).toResponseWire(q, 4096);
    assert.deepEqual(edRespWire, edWire);
    const canceledWire = dns.edit(spMsg, { clone: true }).pad(468).removeEdns().bytes();
    assert.equal(dns.edns.get(dns.parse(canceledWire)), null);
    assert.notEqual(canceledWire.byteLength % 468, 0);
  });
});

describe('DNSSEC-safe DnsEditor / edit() and record helpers', () => {
  it('clears AD and strips ONLY invalidated RRSIGs when editing A, HTTPS, TTL, or owner name', () => {
    const aSig = makeRrsig(dns.TYPES.A);
    const aaaaSig = makeRrsig(dns.TYPES.AAAA);
    const otherASig = makeRrsig(dns.TYPES.A);
    const httpsSig = makeRrsig(dns.TYPES.HTTPS);

    const signedWire = Uint8Array.from(
      wire({
        flags: 0x81a0, // QR | RD | RA | AD
        answers: [
          wireRecord(1, [1, 2, 3, 4], wireName('example.com')),
          wireRecord(46, aSig, wireName('EXAMPLE.COM')),
          wireRecord(28, [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], wireName('example.com')),
          wireRecord(46, aaaaSig, wireName('example.com')),
          wireRecord(1, [5, 6, 7, 8], wireName('other.example')),
          wireRecord(46, otherASig, wireName('other.example')),
        ],
      }),
    );

    const untouched = dns.parse(dns.edit(signedWire).bytes());
    assert.equal(untouched.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    assert.equal(untouched.answers.filter((r) => r.rtype === 46).length, 3);

    const editedA = dns.parse(
      dns
        .edit(signedWire)
        .replace({ section: 'answers', name: 'example.com', rtype: 'A' }, dns.rr.a('example.com', '9.9.9.9', 60))
        .bytes(),
    );
    assert.equal(editedA.flags & dns.FLAGS.AD, 0);
    const remainingSigsA = editedA.answers.filter((r) => r.rtype === 46);
    assert.equal(remainingSigsA.length, 2);
    assert.ok(remainingSigsA.some((r) => r.rdata.Rrsig.type_covered === 'AAAA'));
    assert.ok(remainingSigsA.some((r) => r.name === 'other.example' && r.rdata.Rrsig.type_covered === 'A'));
    assert.equal(editedA.answers.find((r) => r.name === 'example.com' && r.rtype === 1).rdata.A.addr, '9.9.9.9');

    const editedTtl = dns.parse(
      dns.edit(signedWire).ttl(300, { name: 'example.com', rtype: 'AAAA' }).bytes(),
    );
    assert.equal(editedTtl.flags & dns.FLAGS.AD, 0);
    const remainingSigsTtl = editedTtl.answers.filter((r) => r.rtype === 46);
    assert.equal(remainingSigsTtl.length, 2);
    assert.ok(!remainingSigsTtl.some((r) => r.rdata.Rrsig.type_covered === 'AAAA'));

    const editedOwner = dns.parse(
      dns.edit(signedWire).rename('renamed.example', { name: 'other.example', rtype: 1 }).bytes(),
    );
    assert.equal(editedOwner.flags & dns.FLAGS.AD, 0);
    const remainingSigsOwner = editedOwner.answers.filter((r) => r.rtype === 46);
    assert.equal(remainingSigsOwner.length, 2);
    assert.ok(!remainingSigsOwner.some((r) => r.name === 'other.example'));

    const cfEch = extractRealCloudflareEchBase64();
    const httpsWire = Uint8Array.from(
      wire({
        flags: 0x81a0,
        qtype: 65,
        answers: [
          wireRecord(65, [0, 1, 0], wireName('example.com')),
          wireRecord(46, httpsSig, wireName('example.com')),
          wireRecord(1, [1, 2, 3, 4], wireName('example.com')),
          wireRecord(46, aSig, wireName('example.com')),
        ],
      }),
    );
    const paddedHttpsWire = dns
      .edit(httpsWire)
      .ech(cfEch, { name: 'example.com' })
      .pad(468)
      .bytes();
    assert.equal(paddedHttpsWire.byteLength % 468, 0);
    const editedHttps = dns.parse(paddedHttpsWire);
    assert.equal(editedHttps.flags & dns.FLAGS.AD, 0);
    const sigsAfterHttps = editedHttps.answers.filter((r) => r.rtype === 46);
    assert.equal(sigsAfterHttps.length, 1);
    assert.equal(sigsAfterHttps[0].rdata.Rrsig.type_covered, 'A');
    assert.equal(ech.getHttpsEch(editedHttps.answers[0]), cfEch);
  });

  it('rewriteQuery clears AD and strips ALL RRSIGs across all sections', () => {
    const aSig = makeRrsig(dns.TYPES.A);
    const nsSig = makeRrsig(dns.TYPES.NS);
    const signedWire = Uint8Array.from(
      wire({
        flags: 0x81a0,
        answers: [wireRecord(1, [1, 2, 3, 4]), wireRecord(46, aSig)],
        authority: [wireRecord(46, nsSig)],
      }),
    );

    const editor = dns.edit(signedWire).rewriteQuery({ name: 'rewritten.example', rtype: 'AAAA' });
    assert.equal(editor.questionChanged, true);
    assert.equal(editor.message.flags & dns.FLAGS.AD, 0);
    const out = dns.parse(editor.bytes());
    assert.equal(out.flags & dns.FLAGS.AD, 0);
    assert.equal(out.questions[0].name, 'rewritten.example');
    assert.equal(out.questions[0].rtype, 28);
    assert.equal(out.answers.filter((r) => r.rtype === 46).length, 0);
    assert.equal(out.authority.filter((r) => r.rtype === 46).length, 0);

    // No-op rewriteQuery preserves AD and questionChanged === false on both fast and slow paths;
    // substantive rewriteQuery immediately clears AD on both WASM fast path and materialized slow path.
    const fastNoop = dns.edit(signedWire).rewriteQuery({ name: 'EXAMPLE.COM.', rtype: 1, class: 1 });
    assert.equal(fastNoop.questionChanged, false);
    assert.equal(fastNoop.message.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    fastNoop.dispose();

    const slowEd = dns.edit(signedWire);
    assert.equal(slowEd.message.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    slowEd.rewriteQuery({ name: 'EXAMPLE.COM.' });
    assert.equal(slowEd.questionChanged, false);
    assert.equal(slowEd.message.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    slowEd.rewriteQuery('slow-rewritten.example');
    assert.equal(slowEd.questionChanged, true);
    assert.equal(slowEd.message.flags & dns.FLAGS.AD, 0);

    const plainMsg = dns.parse(signedWire);
    dns.rr.rewriteQuery(plainMsg, { rtype: 'AAAA' });
    assert.equal(plainMsg.flags & dns.FLAGS.AD, 0);
  });

  it('enforces TSIG and SIG(0) guard in DnsEditor, mutates in-place by default, and clones when { clone: true }', () => {
    const inPlaceOrig = baseMsg({ answers: [rec(1, { A: { addr: '1.1.1.1' } })] });
    const edInPlace = dns.edit(inPlaceOrig).ttl(777).rcode(3);
    assert.equal(edInPlace.message, inPlaceOrig);
    assert.equal(inPlaceOrig.answers[0].ttl, 777);
    assert.equal(dns.edns.getRcode(inPlaceOrig), 3);

    const orig = baseMsg({ answers: [rec(1, { A: { addr: '1.1.1.1' } })] });
    const edClone = dns.edit(orig, { clone: true }).ttl(999).rcode(3);
    assert.notEqual(edClone.message, orig);
    assert.equal(orig.answers[0].ttl, 60);
    assert.equal(dns.edns.getRcode(orig), 0);
    assert.equal(edClone.message.answers[0].ttl, 999);
    assert.equal(dns.edns.getRcode(edClone.message), 3);

    const extAdMsg = baseMsg({ flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA | dns.FLAGS.AD });
    dns.edns.setRcode(extAdMsg, 16, 1232);
    const extAdWire = dns.encode(extAdMsg);

    const sameRcode = dns.parse(dns.edit(extAdWire).edns({ udpPayloadSize: 1400 }).bytes());
    assert.equal(dns.edns.getRcode(sameRcode), 16);
    assert.equal(sameRcode.flags & dns.FLAGS.AD, dns.FLAGS.AD);

    const clearedViaSetEdns = dns.parse(dns.edit(extAdWire).edns({ extendedRcode: 0 }).bytes());
    assert.equal(dns.edns.getRcode(clearedViaSetEdns), 0);
    assert.equal(clearedViaSetEdns.flags & dns.FLAGS.AD, 0);

    const clearedViaRemoveEdns = dns.parse(dns.edit(extAdWire).removeEdns().bytes());
    assert.equal(dns.edns.getRcode(clearedViaRemoveEdns), 0);
    assert.equal(clearedViaRemoveEdns.flags & dns.FLAGS.AD, 0);

    const optZeroAdMsg = baseMsg({ flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA | dns.FLAGS.AD });
    dns.edns.set(optZeroAdMsg, { udpPayloadSize: 1232, extendedRcode: 0 });
    const keptAfterRemoveEdns = dns.parse(dns.edit(optZeroAdMsg).removeEdns().bytes());
    assert.equal(keptAfterRemoveEdns.flags & dns.FLAGS.AD, dns.FLAGS.AD);

    const q = dns.query('example.com', 1, { id: 0x4242 });
    for (const [rtype, data, owner, cls] of [
      [250, makeTsig(), wireName('key.example'), 255],
      [24, makeSig0(), wireName('example.com'), 1],
    ]) {
      const signed = Uint8Array.from(wire({ additional: [wireRecord(rtype, data, owner, cls, 0)] }));
      const ed = dns.edit(signed);
      assert.throws(() => ed.encode());
      const stripped = ed.encode({ stripAuth: true });
      assert.equal(dns.parse(stripped).additional.length, 0);
      const checked = ed.toResponseWire(q, 65535);
      assert.ok(checked instanceof Uint8Array);
      assert.equal(dns.parse(checked).additional.length, 0);
      assert.throws(() => ed.toResponseWire(q, 65535, { stripAuth: false }));
    }
  });
});

describe('@superdoh/dns/doh (RFC 8484 + DNS-JSON + serveDoh)', () => {
  it('encodes and decodes strict canonical base64url', () => {
    const q = dns.query('example.com', 'HTTPS', { id: 0x1234 });
    const encoded = doh.encodeDnsBase64Url(q);
    assert.ok(!encoded.includes('='));
    assert.deepEqual(doh.decodeDnsBase64Url(encoded), q);

    for (const bad of ['', 'AAAA=', 'A', 'AAAAA', 'A+B/', 'ab cd', 'AB', 'AP', 'AAB', 'AAD']) {
      assert.throws(
        () => doh.decodeDnsBase64Url(bad),
        (err) => err instanceof doh.DohHttpError && err.status === 400,
        `expected 400 for ${JSON.stringify(bad)}`,
      );
    }
    assert.deepEqual(Array.from(doh.decodeDnsBase64Url('AQ')), [1]);
    assert.deepEqual(Array.from(doh.decodeDnsBase64Url('AAA')), [0, 0]);
    assert.deepEqual(Array.from(doh.decodeDnsBase64Url('AAE')), [0, 1]);
    assert.throws(
      () => doh.decodeDnsBase64Url(encoded, q.byteLength - 1),
      (err) => err instanceof doh.DohHttpError && err.status === 414 && err.code === 'URI_TOO_LONG',
    );
  });

  it('createDohRequest & parseDohRequest round-trip POST wire, GET ?dns=, and opt-in DNS-JSON', async () => {
    const q = dns.query('example.com', 'HTTPS', { id: 0x0000 });

    const postReq = doh.createDohRequest('https://doh.example/dns-query', q, {
      method: 'POST',
      headers: { 'X-Custom': '1' },
    });
    assert.equal(postReq.method, 'POST');
    assert.equal(postReq.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(postReq.headers.get('Accept'), doh.DNS_MEDIA_TYPE);
    assert.equal(postReq.headers.get('X-Custom'), '1');

    const parsedPost = await doh.parseDohRequest(postReq);
    assert.equal(parsedPost.format, 'wire');
    assert.deepEqual(parsedPost.wire, q);
    assert.equal(parsedPost.query.questions[0].name, 'example.com');
    assert.equal(parsedPost.query.questions[0].rtype, 65);

    const getReq = doh.createDohRequest('https://doh.example/dns-query', q, { method: 'GET' });
    assert.equal(getReq.method, 'GET');
    assert.equal(getReq.headers.get('Accept'), doh.DNS_MEDIA_TYPE);
    assert.ok(new URL(getReq.url).searchParams.get('dns'));

    const parsedGet = await doh.parseDohRequest(getReq);
    assert.equal(parsedGet.format, 'wire');
    assert.deepEqual(parsedGet.wire, q);

    const jsonReq = new Request(
      'https://doh.example/resolve?name=Example.COM&type=HTTPS&cd=true',
      { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
    );
    await assert.rejects(
      () => doh.parseDohRequest(jsonReq),
      (err) => err instanceof doh.DohHttpError && err.status === 404 && err.code === 'JSON_DISABLED',
    );
    const parsedJson = await doh.parseDohRequest(jsonReq, { allowJson: true });
    assert.equal(parsedJson.format, 'json');
    assert.equal(parsedJson.query.questions[0].name, 'example.com');
    assert.equal(parsedJson.query.questions[0].rtype, 65);
    assert.equal(parsedJson.query.flags & dns.FLAGS.RD, dns.FLAGS.RD);
    assert.equal(parsedJson.query.flags & dns.FLAGS.CD, dns.FLAGS.CD);

    const jsonDefault = await doh.parseDohRequest(
      new Request('https://doh.example/resolve?name=example.com'),
      { allowJson: true },
    );
    assert.equal(jsonDefault.query.questions[0].rtype, 1);
    const jsonNumeric = await doh.parseDohRequest(
      new Request('https://doh.example/resolve?name=example.com&type=28&cd=false'),
      { allowJson: true },
    );
    assert.equal(jsonNumeric.query.questions[0].rtype, 28);
    assert.equal(jsonNumeric.query.flags & dns.FLAGS.CD, 0);
  });

  it('rejects malformed DoH requests with RFC-accurate status codes and DohHttpError codes', async () => {
    const q = dns.query('example.com', 1, { id: 0 });
    const b64 = doh.encodeDnsBase64Url(q);

    const cases = [
      [new Request('https://doh.example/dns-query', { method: 'PUT' }), {}, 405, 'METHOD_NOT_ALLOWED'],
      [new Request(`https://doh.example/dns-query?dns=${b64}`, { headers: { Accept: 'text/html' } }), {}, 406, 'NOT_ACCEPTABLE'],
      [new Request(`https://doh.example/dns-query?dns=${b64}`, { headers: { Accept: 'application/dns-message;q=0' } }), {}, 406, 'NOT_ACCEPTABLE'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: q }), {}, 415, 'UNSUPPORTED_MEDIA_TYPE'],
      [new Request('https://doh.example/dns-query?extra=1', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: q }), {}, 400, 'INVALID_PARAMETER'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: q }), { maxQueryBytes: 10 }, 413, 'PAYLOAD_TOO_LARGE'],
      [new Request(`https://doh.example/dns-query?dns=${b64}`), { maxQueryBytes: 10 }, 414, 'URI_TOO_LONG'],
      [new Request('https://doh.example/dns-query'), {}, 400, 'INVALID_PARAMETER'],
      [new Request(`https://doh.example/dns-query?dns=${b64}&dns=${b64}`), {}, 400, 'DUPLICATE_PARAMETER'],
      [new Request(`https://doh.example/dns-query?dns=${b64}&foo=bar`), {}, 400, 'INVALID_PARAMETER'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: new Uint8Array(5) }), {}, 400, 'INVALID_DNS_QUERY'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: dns.reply.nodata(q) }), {}, 400, 'INVALID_DNS_QUERY'],
      [new Request('https://doh.example/resolve?name=example.com', { method: 'POST' }), { allowJson: true }, 405, 'METHOD_NOT_ALLOWED'],
      [new Request('https://doh.example/resolve?name=example.com&name=other.com'), { allowJson: true }, 400, 'DUPLICATE_PARAMETER'],
      [new Request('https://doh.example/resolve?name=example.com&foo=1'), { allowJson: true }, 400, 'INVALID_PARAMETER'],
      [new Request('https://doh.example/resolve?name=example.com&type=NOTATYPE'), { allowJson: true }, 400, 'INVALID_TYPE'],
      [new Request('https://doh.example/resolve?name=example.com&cd=maybe'), { allowJson: true }, 400, 'INVALID_PARAMETER'],
      [new Request('https://doh.example/resolve?name=example.com', { headers: { Accept: 'text/plain' } }), { allowJson: true }, 406, 'NOT_ACCEPTABLE'],
    ];

    for (const [req, opts, status, code] of cases) {
      await assert.rejects(
        () => doh.parseDohRequest(req, opts),
        (err) => err instanceof doh.DohHttpError && err.status === status && err.code === code,
        `expected ${status}/${code} for ${req.method} ${req.url}`,
      );
    }

    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      () => doh.parseDohRequest(new Request(`https://doh.example/dns-query?dns=${b64}`), { signal: ac.signal }),
      (err) => err instanceof doh.DohHttpError && err.status === 408 && err.code === 'REQUEST_TIMEOUT',
    );

    const streamBody = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(16));
        controller.enqueue(new Uint8Array(16));
        controller.close();
      },
    });
    const streamReq = new Request('https://doh.example/dns-query', {
      method: 'POST',
      headers: { 'Content-Type': `${doh.DNS_MEDIA_TYPE}; charset=utf-8` },
      body: streamBody,
      duplex: 'half',
    });
    await assert.rejects(
      () => doh.parseDohRequest(streamReq, { maxQueryBytes: 20 }),
      (err) => err instanceof doh.DohHttpError && err.status === 413 && err.code === 'PAYLOAD_TOO_LARGE',
    );

    const rootJson = await doh.parseDohRequest(
      new Request('https://doh.example/resolve?name=.&type=NS', { headers: { Accept: '*/*' } }),
      { allowJson: true },
    );
    assert.equal(rootJson.query.questions[0].name, '.');
    assert.equal(rootJson.query.questions[0].rtype, 2);

    const paramCtReq = new Request('https://doh.example/dns-query', {
      method: 'POST',
      headers: {
        'Content-Type': `${doh.DNS_MEDIA_TYPE}; foo=bar`,
        Accept: 'text/html;q=0.5, application/dns-message;q=0.9',
      },
      body: q,
    });
    assert.deepEqual((await doh.parseDohRequest(paramCtReq)).wire, q);

    await assert.rejects(
      () => doh.parseDohRequest(new Request('https://doh.example/resolve?name=%E2%84%AA.example.com'), { allowJson: true }),
      (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_NAME',
    );
    await assert.rejects(
      () => doh.parseDohRequest(new Request('https://doh.example/resolve?name=example.com&type=s%C4%B1g'), { allowJson: true }),
      (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_TYPE',
    );

    for (const withSignal of [false, true]) {
      const errStream = new ReadableStream({
        pull(controller) {
          controller.error(new Error('stream boom'));
        },
      });
      const errReq = new Request('https://doh.example/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
        body: errStream,
        duplex: 'half',
      });
      const opts = withSignal ? { signal: new AbortController().signal } : {};
      await assert.rejects(
        () => doh.parseDohRequest(errReq, opts),
        (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_HTTP',
      );
      assert.equal(errReq.body.locked, false, `reader lock leaked (withSignal=${withSignal})`);
    }
  });

  it('createDohResponse, finalizeResponse, and serveDoh handle wire, DNS-JSON, envelope alignment, and errors', async () => {
    const clientQueryWire = dns.query('client.example', 'A', {
      id: 0x5555,
      flags: dns.FLAGS.RD | dns.FLAGS.CD,
    });
    const clientQuery = dns.parse(clientQueryWire);

    const aSig = makeRrsig(dns.TYPES.A);
    const upstreamResp = dns.parse(
      Uint8Array.from(
        wire({
          id: 0x9999,
          flags: 0x80a0, // QR | RA | AD (RD=0, CD=0)
          qname: 'upstream.example',
          qtype: 1,
          answers: [wireRecord(1, [203, 0, 113, 1], wireName('upstream.example')), wireRecord(46, aSig, wireName('upstream.example'))],
        }),
      ),
    );

    const finalized = doh.finalizeResponse(upstreamResp, clientQuery, clientQueryWire);
    const parsedFinal = dns.parse(finalized);
    assert.equal(parsedFinal.id, 0x5555);
    assert.equal(parsedFinal.questions[0].name, 'client.example');
    assert.equal(parsedFinal.flags & dns.FLAGS.RD, dns.FLAGS.RD);
    assert.equal(parsedFinal.flags & dns.FLAGS.CD, dns.FLAGS.CD);
    assert.equal(parsedFinal.flags & dns.FLAGS.AD, 0);
    assert.equal(parsedFinal.answers.filter((r) => r.rtype === 46).length, 0);

    assert.throws(
      () => doh.finalizeResponse(upstreamResp, clientQuery, clientQueryWire, { maxResponseBytes: finalized.byteLength - 1 }),
      RangeError,
    );

    const wireRes = doh.createDohResponse(finalized, { cacheControl: 'max-age=60' });
    assert.equal(wireRes.status, 200);
    assert.equal(wireRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(wireRes.headers.get('Cache-Control'), 'max-age=60');
    assert.deepEqual(new Uint8Array(await wireRes.arrayBuffer()), finalized);

    const jsonRes = doh.createDohResponse(finalized, { format: 'json' });
    assert.equal(jsonRes.headers.get('Content-Type'), doh.DNS_JSON_MEDIA_TYPE);
    assert.equal(jsonRes.headers.get('Cache-Control'), 'no-store');
    const body = await jsonRes.json();
    assert.equal(body.Status, 0);
    assert.equal(body.Question[0].name, 'client.example');
    assert.equal(body.Answer[0].data, '203.0.113.1');

    const aaaaSig = makeRrsig(dns.TYPES.AAAA);
    const matchingUpstream = dns.parse(
      Uint8Array.from(
        wire({
          id: 0x7777,
          flags: 0x80a0,
          qname: 'client.example',
          qtype: 1,
          answers: [
            wireRecord(1, [203, 0, 113, 1], wireName('client.example')),
            wireRecord(46, aSig, wireName('client.example')),
            wireRecord(46, aaaaSig, wireName('client.example')),
          ],
          additional: [wireRecord(250, makeTsig(), wireName('key.example'), 255, 0)],
        }),
      ),
    );
    const preserved = dns.parse(doh.finalizeResponse(matchingUpstream, clientQuery, clientQueryWire));
    assert.equal(preserved.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    assert.equal(preserved.answers.filter((r) => r.rtype === 46).length, 2);
    assert.equal(preserved.additional.length, 0);
    assert.throws(() =>
      doh.finalizeResponse(matchingUpstream, clientQuery, clientQueryWire, {
        stripAuth: false,
      }),
    );

    const selective = dns.parse(
      doh.finalizeResponse(matchingUpstream, clientQuery, clientQueryWire, {
        invalidateRrsets: [{ name: 'CLIENT.EXAMPLE.', rtype: 1, class: 1 }],
      }),
    );
    assert.equal(selective.flags & dns.FLAGS.AD, 0);
    const remaining = selective.answers.filter((r) => r.rtype === 46);
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].rdata.Rrsig.type_covered, 'AAAA');
    assert.equal(typeof doh.toDnsJson(finalized).Status, 'number');

    // serveDoh end-to-end: Uint8Array return, DnsMessage return, object return, and automatic RFC error status
    const servedJsonRes = await dns.serveDoh(
      new Request('https://doh.example/dns-query?name=Serve.Example.&type=A', {
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      }),
      (ctx) => {
        assert.equal(ctx.name, 'serve.example');
        assert.equal(ctx.typeName, 'A');
        assert.equal(ctx.hasEdns, false);
        const prep = ctx.prepare({ clientIp: '203.0.114.7' });
        assert.deepEqual(dns.edns.ecs.get(dns.parse(prep)), {
          address: '203.0.114.0',
          sourcePrefix: 24,
          scopePrefix: 0,
        });
        return {
          wire: dns.reply(ctx.wire, ['198.51.100.88']),
          cacheControl: 'max-age=45',
          headers: { 'X-Served-By': 'superdoh' },
        };
      },
    );
    assert.equal(servedJsonRes.status, 200);
    assert.equal(servedJsonRes.headers.get('Cache-Control'), 'max-age=45');
    assert.equal(servedJsonRes.headers.get('X-Served-By'), 'superdoh');
    const servedBody = await servedJsonRes.json();
    assert.equal(servedBody.Answer[0].data, '198.51.100.88');

    const badPut = await dns.serveDoh(
      new Request('https://doh.example/dns-query', { method: 'DELETE' }),
      () => new Uint8Array(0),
    );
    assert.equal(badPut.status, 405);
    assert.equal(badPut.headers.get('Allow'), 'GET, HEAD, POST');

    // serveDoh catches post-handler encoding/finalization errors via onError or default 500
    const qServeErr = dns.query('serve-err.example', 'A', { id: 0x1313 });
    const hugeAnswers = Array.from({ length: 10 }, (_, idx) =>
      dns.rr.txt('serve-err.example', `payload-${idx}-${'x'.repeat(200)}`),
    );
    let capturedEncodeErr;
    const customEncodeErrRes = await dns.serveDoh(
      doh.createDohRequest('https://doh.example/dns-query', qServeErr),
      () =>
        dns.rr.createMessage({
          id: 0x1313,
          flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA,
          questions: [{ name: 'serve-err.example', rtype: dns.TYPES.A, class: 1 }],
          answers: hugeAnswers,
        }),
      {
        maxResponseBytes: 128,
        cors: true,
        onError(err) {
          capturedEncodeErr = err;
          return new Response('custom encode fail', { status: 502 });
        },
      },
    );
    assert.ok(capturedEncodeErr instanceof RangeError);
    assert.equal(customEncodeErrRes.status, 502);
    assert.equal(customEncodeErrRes.headers.get('Access-Control-Allow-Origin'), '*');

    const defaultEncodeErrRes = await dns.serveDoh(
      doh.createDohRequest('https://doh.example/dns-query', qServeErr),
      () =>
        dns.rr.createMessage({
          id: 0x1313,
          flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA,
          questions: [{ name: 'serve-err.example', rtype: dns.TYPES.A, class: 1 }],
          answers: hugeAnswers,
        }),
      { maxResponseBytes: 128, cors: true },
    );
    assert.equal(defaultEncodeErrRes.status, 500);
    assert.equal(defaultEncodeErrRes.headers.get('Access-Control-Allow-Origin'), '*');
    assert.equal(await defaultEncodeErrRes.text(), 'Internal Server Error');

    const jsonEncodeErrRes = await dns.serveDoh(
      new Request('https://doh.example/resolve?name=serve-err.example&type=A', {
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      }),
      () => new Uint8Array(5),
    );
    assert.equal(jsonEncodeErrRes.status, 500);
  });

  it('supports HEAD, CORS, full dns-json query params (do, cd=1/0, edns_client_subnet, TYPE<N>, ct, random_padding), allowBadEdnsVersion, and sanitizeDohResponseWire', async () => {
    assert.equal(dns.sanitizeDohResponseWire, doh.sanitizeDohResponseWire);
    assert.equal(doh.doh.sanitizeResponse, doh.sanitizeDohResponseWire);

    // 1. HEAD support on wire (?dns=) and dns-json (?name=) in parseDohRequest, createDohResponse, and serveDoh
    const qHead = dns.query('head.example', 'A', { id: 0x1212 });
    const headWireReq = doh.createDohRequest('https://doh.example/dns-query', qHead, {
      method: 'HEAD',
    });
    assert.equal(headWireReq.method, 'HEAD');
    const parsedHeadWire = await doh.parseDohRequest(headWireReq);
    assert.equal(parsedHeadWire.isHead, true);
    assert.equal(parsedHeadWire.ednsVersion, null);
    assert.equal(parsedHeadWire.hasClientEcs, false);
    assert.equal(parsedHeadWire.clientEcsOptOut, false);

    const sampleRespWire = dns.reply(qHead, ['93.184.216.34'], { ttl: 120 });
    const headHttpRes = doh.createDohResponse(sampleRespWire, {
      format: 'wire',
      cacheControl: 'max-age=120',
      isHead: true,
    });
    assert.equal(headHttpRes.status, 200);
    assert.equal(headHttpRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(headHttpRes.headers.get('Cache-Control'), 'max-age=120');
    assert.equal(headHttpRes.headers.get('Content-Length'), String(sampleRespWire.byteLength));
    assert.equal((await headHttpRes.arrayBuffer()).byteLength, 0);

    const fullJsonRes = doh.createDohResponse(sampleRespWire, { format: 'json' });
    const fullJsonBytes = new Uint8Array(await fullJsonRes.arrayBuffer());
    const headJsonRes = await dns.serveDoh(
      new Request('https://doh.example/resolve?name=head.example&type=A', {
        method: 'HEAD',
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      }),
      (ctx) => {
        assert.equal(ctx.isHead, true);
        return dns.reply(ctx.wire, ['93.184.216.34'], { ttl: 120 });
      },
      { randomizeJsonId: false, cacheControl: 'max-age=120', cors: true },
    );
    assert.equal(headJsonRes.status, 200);
    assert.equal(headJsonRes.headers.get('Content-Type'), doh.DNS_JSON_MEDIA_TYPE);
    assert.equal(headJsonRes.headers.get('Cache-Control'), 'max-age=120');
    assert.equal(headJsonRes.headers.get('Content-Length'), String(fullJsonBytes.byteLength));
    assert.equal(headJsonRes.headers.get('Access-Control-Allow-Origin'), '*');
    assert.equal((await headJsonRes.arrayBuffer()).byteLength, 0);

    // CORS preflight OPTIONS -> 204
    const corsPreflight = await dns.serveDoh(
      new Request('https://doh.example/dns-query', { method: 'OPTIONS' }),
      () => new Uint8Array(0),
      { cors: true },
    );
    assert.equal(corsPreflight.status, 204);
    assert.equal(corsPreflight.headers.get('Access-Control-Allow-Origin'), '*');
    assert.match(corsPreflight.headers.get('Access-Control-Allow-Methods') ?? '', /HEAD/);

    // 2. Full Google/Cloudflare dns-json parameters: cd=1/0, do=1/0, edns_client_subnet, TYPE65, ct, random_padding
    const fullJsonParsed = await doh.parseDohRequest(
      new Request(
        'https://doh.example/resolve?name=Example.COM&type=TYPE65&cd=1&do=1&edns_client_subnet=203.0.113.9/28&ct=application/dns-json&random_padding=XXXXYYYY',
      ),
      { allowJson: true },
    );
    assert.equal(fullJsonParsed.format, 'json');
    assert.equal(fullJsonParsed.isHead, false);
    assert.equal(fullJsonParsed.ednsVersion, 0);
    assert.equal(fullJsonParsed.hasClientEcs, true);
    assert.equal(fullJsonParsed.clientEcsOptOut, false);
    assert.equal(fullJsonParsed.query.questions[0].rtype, 65);
    assert.equal(fullJsonParsed.query.flags & dns.FLAGS.CD, dns.FLAGS.CD);
    const fullJsonEdns = dns.edns.get(fullJsonParsed.query);
    assert.equal(fullJsonEdns.udpPayloadSize, 4096);
    assert.equal(fullJsonEdns.flags & 0x8000, 0x8000);
    assert.deepEqual(dns.edns.ecs.get(fullJsonParsed.query), {
      address: '203.0.113.0',
      sourcePrefix: 28,
      scopePrefix: 0,
    });

    // Opt-out ECS 0.0.0.0/0 & ::/0, cd=0, do=0, type257, ct=application/dns-message, ct=""
    const optOutParsed = await doh.parseDohRequest(
      new Request(
        'https://doh.example/resolve?name=example.com&type=type257&cd=0&do=0&edns_client_subnet=0.0.0.0/0&ct=application/dns-message',
      ),
      { allowJson: true },
    );
    assert.equal(optOutParsed.format, 'wire');
    assert.equal(optOutParsed.query.questions[0].rtype, 257);
    assert.equal(optOutParsed.query.flags & dns.FLAGS.CD, 0);
    assert.equal(dns.edns.get(optOutParsed.query).flags & 0x8000, 0);
    assert.equal(optOutParsed.hasClientEcs, true);
    assert.equal(optOutParsed.clientEcsOptOut, true);

    const v6OptOutParsed = await doh.parseDohRequest(
      new Request('https://doh.example/resolve?name=example.com&edns_client_subnet=::/0&ct='),
      { allowJson: true },
    );
    assert.equal(v6OptOutParsed.format, 'json');
    assert.equal(v6OptOutParsed.hasClientEcs, true);
    assert.equal(v6OptOutParsed.clientEcsOptOut, true);

    const bareIpParsed = await doh.parseDohRequest(
      new Request('https://doh.example/resolve?name=example.com&edns_client_subnet=198.51.100.7'),
      { allowJson: true },
    );
    assert.deepEqual(dns.edns.ecs.get(bareIpParsed.query), {
      address: '198.51.100.7',
      sourcePrefix: 32,
      scopePrefix: 0,
    });

    for (const [badUrl, expectedStatus, expectedCode] of [
      ['https://doh.example/resolve?name=example.com&do=maybe', 400, 'INVALID_PARAMETER'],
      ['https://doh.example/resolve?name=example.com&edns_client_subnet=999.1.1.1/24', 400, 'INVALID_PARAMETER'],
      ['https://doh.example/resolve?name=example.com&edns_client_subnet=1.2.3.4/33', 400, 'INVALID_PARAMETER'],
      ['https://doh.example/resolve?name=example.com&edns_client_subnet=2001:db8::/129', 400, 'INVALID_PARAMETER'],
      ['https://doh.example/resolve?name=example.com&type=0', 400, 'INVALID_TYPE'],
      ['https://doh.example/resolve?name=example.com&type=TYPE0', 400, 'INVALID_TYPE'],
      ['https://doh.example/resolve?name=example.com&ct=text/plain', 415, 'UNSUPPORTED_MEDIA_TYPE'],
    ]) {
      await assert.rejects(
        () => doh.parseDohRequest(new Request(badUrl), { allowJson: true }),
        (err) => err instanceof doh.DohHttpError && err.status === expectedStatus && err.code === expectedCode,
        `expected ${expectedStatus}/${expectedCode} for ${badUrl}`,
      );
    }

    // 3. allowBadEdnsVersion: default false -> 400, true -> returns ednsVersion: 1 for BADVERS(16)
    const badVerMsg = dns.parse(dns.query('example.com', 'A', { id: 0x3434 }));
    dns.edns.set(badVerMsg, { udpPayloadSize: 1232, version: 1 });
    const badVerWire = dns.encode(badVerMsg);
    const makeBadVerReq = () =>
      doh.createDohRequest('https://doh.example/dns-query', badVerWire, { method: 'POST' });

    await assert.rejects(
      () => doh.parseDohRequest(makeBadVerReq()),
      (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_DNS_QUERY',
    );
    const allowedBadVer = await doh.parseDohRequest(makeBadVerReq(), {
      allowBadEdnsVersion: true,
    });
    assert.equal(allowedBadVer.ednsVersion, 1);

    // Query with non-zero ECS scope is rejected on both parseDohRequest and query.prepare
    const badScopeMsg = dns.parse(dns.query('example.com', 'A', { id: 0x3535 }));
    dns.edns.set(badScopeMsg, { udpPayloadSize: 1232 });
    dns.edns.ecs.set(badScopeMsg, { address: '203.0.114.0', sourcePrefix: 24, scopePrefix: 24 });
    const badScopeWire = dns.encode(badScopeMsg);
    assert.throws(() => dns.query.prepare(badScopeWire), /scope prefix-length must be 0/i);
    await assert.rejects(
      () => doh.parseDohRequest(doh.createDohRequest('https://doh.example/dns-query', badScopeWire)),
      (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_DNS_QUERY',
    );

    // 4. query.prepare strips COOKIE/KEEPALIVE/PADDING/CHAIN, preserves 0.0.0.0/0, clamps /32 -> /24 & /128 -> /56
    const noisyClientMsg = dns.parse(dns.query('example.com', 'A', { id: 0x4545 }));
    dns.edns.set(noisyClientMsg, {
      udpPayloadSize: 4096,
      dnssecOk: true,
      options: [{ code: 13, data: [0] }],
    });
    dns.edns.cookie.set(noisyClientMsg, { client: [1, 2, 3, 4, 5, 6, 7, 8] });
    dns.edns.keepalive.set(noisyClientMsg, { timeout: 100 });
    dns.edns.padding.set(noisyClientMsg, 12);
    dns.edns.ecs.set(noisyClientMsg, { address: '198.51.101.99', sourcePrefix: 32 });
    const preppedClamped = dns.parse(
      dns.query.prepare(dns.encode(noisyClientMsg), { clientIp: '8.8.8.8', ipv4Prefix: 24 }),
    );
    assert.equal(dns.edns.cookie.get(preppedClamped), null);
    assert.equal(dns.edns.keepalive.get(preppedClamped), null);
    assert.equal(dns.edns.padding.get(preppedClamped), null);
    assert.equal(dns.edns.getOption(preppedClamped, 13), null);
    assert.deepEqual(dns.edns.ecs.get(preppedClamped), {
      address: '198.51.101.0',
      sourcePrefix: 24,
      scopePrefix: 0,
    });

    const v6WideMsg = dns.parse(dns.query('example.com', 'AAAA', { id: 0x4646 }));
    dns.edns.set(v6WideMsg, { udpPayloadSize: 4096, dnssecOk: true });
    dns.edns.ecs.set(v6WideMsg, { address: '2400:cb00:2048:1::abcd', sourcePrefix: 128 });
    const preppedV6 = dns.parse(
      dns.query.prepare(dns.encode(v6WideMsg), { clientIp: '2606:4700::1', ipv6Prefix: 56 }),
    );
    assert.deepEqual(dns.edns.ecs.get(preppedV6), {
      address: '2400:cb00:2048::',
      sourcePrefix: 56,
      scopePrefix: 0,
    });

    const optOutPrepped = dns.parse(
      dns.query.prepare(optOutParsed.wire, { clientIp: '203.0.114.99' }),
    );
    assert.deepEqual(dns.edns.ecs.get(optOutPrepped), {
      address: '0.0.0.0',
      sourcePrefix: 0,
      scopePrefix: 0,
    });

    // 4b. query.prepare dnssecOk modes: true (set DO=1), false (clear DO=0), 'preserve' (keep input DO)
    const qRawNoOpt = dns.query('do-mode.example', 'A', { id: 0x4747 });
    const qOptDo0 = dns.query('do-mode.example', 'A', {
      id: 0x4748,
      edns: { udpPayloadSize: 4096, dnssecOk: false },
    });
    const qOptDo1 = dns.query('do-mode.example', 'A', {
      id: 0x4749,
      edns: { udpPayloadSize: 4096, dnssecOk: true },
    });
    assert.equal(dns.inspect(dns.query.prepare(qRawNoOpt)).ednsDnssecOk, true);
    assert.equal(dns.inspect(dns.query.prepare(qRawNoOpt, { dnssecOk: false })).ednsDnssecOk, false);
    assert.equal(dns.inspect(dns.query.prepare(qRawNoOpt, { dnssecOk: 'preserve' })).ednsDnssecOk, false);
    assert.equal(dns.inspect(dns.query.prepare(qOptDo0, { dnssecOk: true })).ednsDnssecOk, true);
    assert.equal(dns.inspect(dns.query.prepare(qOptDo0, { dnssecOk: false })).ednsDnssecOk, false);
    assert.equal(dns.inspect(dns.query.prepare(qOptDo0, { dnssecOk: 'preserve' })).ednsDnssecOk, false);
    assert.equal(dns.inspect(dns.query.prepare(qOptDo1, { dnssecOk: true })).ednsDnssecOk, true);
    assert.equal(dns.inspect(dns.query.prepare(qOptDo1, { dnssecOk: false })).ednsDnssecOk, false);
    assert.equal(dns.inspect(dns.query.prepare(qOptDo1, { dnssecOk: 'preserve' })).ednsDnssecOk, true);

    // 5. sanitizeDohResponseWire across clientHadOpt=true/false, DO=0/1, ECS leak prevention, padding clamp, TSIG, and cacheTtl
    const qClientOptNoEcs = dns.query('example.com', 'A', {
      id: 0x7171,
      flags: dns.FLAGS.RD | dns.FLAGS.CD,
      edns: { udpPayloadSize: 4096, dnssecOk: false },
    });
    const aSig = makeRrsig(dns.TYPES.A);
    const rawUpstream = Uint8Array.from(
      wire({
        id: 0x0001,
        flags: 0x80a0, // QR | RA | AD
        answers: [
          wireRecord(1, [93, 184, 216, 34], wireName('example.com'), 1, 90),
          wireRecord(46, aSig, wireName('example.com'), 1, 15),
        ],
        additional: [
          wireRecord(250, makeTsig(), wireName('key.example'), 255, 0),
          wireRecord(
            41,
            [
              ...u16(8), ...u16(7), 0, 1, 24, 24, 203, 0, 114,
              ...u16(10), ...u16(8), 1, 2, 3, 4, 5, 6, 7, 8,
              ...u16(15), ...u16(4), 0, 15, 0x6f, 0x6b,
            ],
            [0],
            4096,
            0x00008000,
          ),
        ],
      }),
    );

    const san1 = dns.sanitizeDohResponseWire(rawUpstream, qClientOptNoEcs, { padBlockSize: 468 });
    assert.equal(san1.rcode, 0);
    assert.equal(san1.cacheTtl, 90); // RRSIG (ttl=15) stripped for DO=0 client
    assert.equal(san1.wire.byteLength, 468);
    const pSan1 = dns.parse(san1.wire);
    assert.equal(pSan1.id, 0x7171);
    assert.equal(pSan1.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    assert.equal(pSan1.answers.length, 1); // RRSIG stripped
    assert.equal(dns.edns.ecs.get(pSan1), null); // server-injected ECS stripped!
    assert.equal(dns.edns.cookie.get(pSan1), null);
    assert.deepEqual(dns.edns.ede.get(pSan1), { code: 15, text: 'ok' });

    // Client with ECS keeps upstream ECS; client without OPT strips OPT when rcode <= 15 and keeps on BADVERS(16)
    const qClientWithEcs = dns.query('example.com', 'A', {
      id: 0x7272,
      ecs: { address: '203.0.114.0', sourcePrefix: 24 },
    });
    const sanKeepEcs = dns.sanitizeDohResponseWire(rawUpstream, qClientWithEcs, {
      padBlockSize: 468,
    });
    assert.deepEqual(dns.edns.ecs.get(dns.parse(sanKeepEcs.wire)), {
      address: '203.0.114.0',
      sourcePrefix: 24,
      scopePrefix: 24,
    });

    const qNoOpt = dns.query('example.com', 'A', { id: 0x7373 });
    const sanNoOpt = dns.sanitizeDohResponseWire(rawUpstream, qNoOpt, { padBlockSize: 468 });
    assert.equal(dns.edns.get(dns.parse(sanNoOpt.wire)), null);
    assert.notEqual(sanNoOpt.wire.byteLength % 468, 0);

    const badversResp = dns.reply.error(qNoOpt, 16);
    const sanBadvers = dns.sanitizeDohResponseWire(badversResp, qNoOpt, { padBlockSize: 468 });
    assert.equal(sanBadvers.rcode, 16);
    assert.equal(sanBadvers.cacheTtl, null);
    assert.ok(dns.edns.get(dns.parse(sanBadvers.wire)) !== null);

    // Negative SOA cacheTtl = min(soa.ttl, soa.minimum)
    const nxWithSoa = dns.reply(qNoOpt, [], {
      rcode: 3,
      authority: [
        dns.rr.soa('example.com', 'ns1.example.com', 'admin.example.com', 1, {
          ttl: 500,
          minimum: 120,
        }),
      ],
    });
    const sanNx = dns.sanitizeDohResponseWire(nxWithSoa, qNoOpt);
    assert.equal(sanNx.rcode, 3);
    assert.equal(sanNx.cacheTtl, 120);

    // Synthesize OPT when upstream omitted OPT, and clamp padding to clientUdpPayloadSize (512)
    const qSmallUdp = dns.parse(dns.query('example.com', 'TXT', { id: 0x7474 }));
    dns.edns.set(qSmallUdp, { udpPayloadSize: 512, dnssecOk: false });
    const medTxtResp = dns.reply(qSmallUdp, [
      dns.rr.txt('example.com', ['a'.repeat(220), 'b'.repeat(220)], 75),
    ]);
    const sanClamped = dns.sanitizeDohResponseWire(medTxtResp, dns.encode(qSmallUdp), {
      padBlockSize: 468,
    });
    assert.equal(sanClamped.wire.byteLength, 512);
    assert.equal(sanClamped.cacheTtl, 75);
  });
});

describe('@superdoh/dns/tcp (RFC 1035 framing)', () => {
  it('frames and unframes messages and rejects invalid lengths', () => {
    const q = dns.query('tcp.example', 'A', { id: 0x2222 });
    const framed = tcp.frameTcpMessage(q);
    assert.equal(framed.byteLength, q.byteLength + 2);
    assert.equal((framed[0] << 8) | framed[1], q.byteLength);
    assert.deepEqual(tcp.unframeTcpMessage(framed), q);

    assert.throws(() => tcp.frameTcpMessage(new Uint8Array(11)), RangeError);
    assert.throws(() => tcp.frameTcpMessage(new Uint8Array(65536)), RangeError);
    assert.throws(() => tcp.unframeTcpMessage(new Uint8Array(1)), RangeError);
    assert.throws(() => tcp.unframeTcpMessage(new Uint8Array([0, 11, ...Array(11).fill(0)])), RangeError);
    assert.throws(() => tcp.unframeTcpMessage(framed, q.byteLength - 1), RangeError);
    assert.throws(() => tcp.unframeTcpMessage(new Uint8Array([...framed, 0])), RangeError);
  });

  it('createTcpFramer handles 1-byte chunks, multi-frame coalescing, buffer isolation, reset, and limit rejection', () => {
    const m1 = dns.query('one.example', 1, { id: 1 });
    const m2 = dns.query('two.example', 28, { id: 2 });
    const m3 = dns.query('three.example', 65, { id: 3 });
    const f1 = tcp.frameTcpMessage(m1);
    const f2 = tcp.frameTcpMessage(m2);
    const f3 = tcp.frameTcpMessage(m3);

    const framer = tcp.createTcpFramer();
    const combined = new Uint8Array(f1.length + f2.length + f3.length);
    combined.set(f1, 0);
    combined.set(f2, f1.length);
    combined.set(f3, f1.length + f2.length);

    const decoded = [];
    for (let i = 0; i < combined.length; i++) {
      const out = framer.push(combined.subarray(i, i + 1));
      decoded.push(...out);
    }
    assert.equal(framer.bufferedBytes, 0);
    assert.equal(decoded.length, 3);
    assert.deepEqual(decoded[0], m1);
    assert.deepEqual(decoded[1], m2);
    assert.deepEqual(decoded[2], m3);

    const partHead = f3.slice(0, 5);
    const coalesced = new Uint8Array(f1.length + f2.length + partHead.length);
    coalesced.set(f1, 0);
    coalesced.set(f2, f1.length);
    coalesced.set(partHead, f1.length + f2.length);

    const batch1 = framer.push(coalesced);
    assert.equal(batch1.length, 2);
    assert.equal(framer.bufferedBytes, 5);
    coalesced.fill(0xff);
    const batch2 = framer.push(f3.slice(5));
    assert.equal(batch2.length, 1);
    assert.deepEqual(batch2[0], m3);
    assert.equal(framer.bufferedBytes, 0);

    framer.push(f1.slice(0, 4));
    assert.equal(framer.bufferedBytes, 4);
    framer.reset();
    assert.equal(framer.bufferedBytes, 0);

    const limited = tcp.createTcpFramer({ maxMessageBytes: 20, maxBufferBytes: 32 });
    assert.throws(() => limited.push(f3), RangeError);
    const limitedBuf = tcp.createTcpFramer({ maxMessageBytes: 64, maxBufferBytes: 70 });
    assert.throws(() => limitedBuf.push(new Uint8Array(71)), RangeError);
    const invalidLen = tcp.createTcpFramer();
    assert.throws(() => invalidLen.push(new Uint8Array([0, 5, 1, 2, 3, 4, 5])), RangeError);
  });
});

describe('@superdoh/dns/ech (zero-network ECH config & HTTPS helpers)', () => {
  it('parses real Cloudflare ECH from real-dns.json (Base64, Base64url, and raw bytes)', () => {
    const cfEchB64 = extractRealCloudflareEchBase64();
    const parsed = ech.parseEchConfigList(cfEchB64);

    assert.equal(parsed.base64, cfEchB64);
    assert.ok(parsed.configs.length >= 1);
    const first = parsed.configs[0];
    assert.equal(first.version, ech.ECH_VERSION_DRAFT_18);
    assert.equal(first.known, true);
    assert.equal(first.publicName, 'cloudflare-ech.com');
    assert.equal(first.kemId, 0x0020);
    assert.equal(first.publicKey.byteLength, 32);
    assert.ok(first.cipherSuites.length >= 1);

    const cfEchUrl = cfEchB64.replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const fromUrl = ech.parseEchConfigList(cfEchUrl);
    const fromBytes = ech.parseEchConfigList(parsed.bytes);
    assert.equal(fromUrl.base64, cfEchB64);
    assert.equal(fromBytes.base64, cfEchB64);
    assert.deepEqual(fromBytes.configs[0].publicName, 'cloudflare-ech.com');
  });

  it('preserves unknown ECH versions losslessly and throws typed EchConfigError on invalid inputs', () => {
    const unknownList = new Uint8Array([0, 8, 0xfe, 0x0e, 0, 4, 1, 2, 3, 4]);
    const parsed = ech.parseEchConfigList(unknownList);
    assert.equal(parsed.configs.length, 1);
    assert.equal(parsed.configs[0].known, false);
    assert.equal(parsed.configs[0].version, 0xfe0e);
    assert.deepEqual(Array.from(parsed.configs[0].contents), [1, 2, 3, 4]);

    assert.throws(
      () => ech.parseEchConfigList(''),
      (err) => err instanceof ech.EchConfigError && err.code === 'INVALID_BASE64',
    );
    assert.throws(
      () => ech.parseEchConfigList('!!!not-base64!!!'),
      (err) => err instanceof ech.EchConfigError && err.code === 'INVALID_BASE64',
    );
    assert.throws(
      () => ech.parseEchConfigList(new Uint8Array([0, 0])),
      (err) => err instanceof ech.EchConfigError && err.code === 'MALFORMED',
    );
    assert.throws(
      () => ech.parseEchConfigList(new Uint8Array(65538)),
      (err) => err instanceof ech.EchConfigError && err.code === 'LIMIT',
    );
    const badKeyContents = [
      1, 0x00, 0x20,
      0x00, 31, ...Array(31).fill(0x11),
      0x00, 4, 0x00, 0x01, 0x00, 0x01,
      64,
      11, ...Buffer.from('example.com'),
      0x00, 0x00,
    ];
    const badKeyCfg = [...u16(0xfe0d), ...u16(badKeyContents.length), ...badKeyContents];
    assert.throws(
      () => ech.parseEchConfigList(new Uint8Array([...u16(badKeyCfg.length), ...badKeyCfg])),
      (err) => err instanceof ech.EchConfigError && err.code === 'MALFORMED',
    );

    const makeCfg = (pubName, exts = []) => {
      const nameBytes = Array.from(Buffer.from(pubName));
      const contents = [
        1, 0x00, 0x20, 0x00, 32, ...Array(32).fill(0x22),
        0x00, 4, 0x00, 0x01, 0x00, 0x01,
        64, nameBytes.length, ...nameBytes,
        ...u16(exts.length), ...exts,
      ];
      const cfg = [...u16(0xfe0d), ...u16(contents.length), ...contents];
      return new Uint8Array([...u16(cfg.length), ...cfg]);
    };
    assert.throws(
      () => ech.parseEchConfigList(makeCfg('1.2.3.4')),
      (err) => err instanceof ech.EchConfigError && err.code === 'MALFORMED',
    );
    assert.throws(
      () => ech.parseEchConfigList(makeCfg('example.com', [0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00])),
      (err) => err instanceof ech.EchConfigError && err.code === 'MALFORMED',
    );
    const validWithExt = ech.parseEchConfigList(makeCfg('ech.example', [0x00, 0x05, 0x00, 0x02, 0xaa, 0xbb]));
    assert.equal(validWithExt.configs[0].extensions.length, 1);
    assert.equal(validWithExt.configs[0].extensions[0].type, 5);
    assert.deepEqual(Array.from(validWithExt.configs[0].extensions[0].data), [0xaa, 0xbb]);
  });

  it('getHttpsEch, setHttpsEch, extractHttpsEch (wire & msg), and applyHttpsEch work with DNSSEC invalidation', () => {
    const cfRaw = Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64');
    const cfMsg = dns.parse(cfRaw);
    assert.deepEqual(ech.extractHttpsEch(cfRaw), ech.extractHttpsEch(cfMsg));
    const extractedStrings = ech.extractHttpsEch(cfMsg, { name: 'CLOUDFLARE-ECH.COM.' });
    assert.equal(extractedStrings.length, 1);
    const extractedParsed = ech.extractHttpsEch(cfRaw, { parse: true });
    assert.equal(extractedParsed.length, 1);
    assert.equal(extractedParsed[0].configs[0].publicName, 'cloudflare-ech.com');

    const cfEch = extractedStrings[0];

    const aliasRec = rec(65, { Https: { priority: 0, target: 'alias.example', params: [] } });
    assert.equal(ech.getHttpsEch(aliasRec), undefined);
    assert.throws(() => ech.setHttpsEch(aliasRec, cfEch), TypeError);

    const svcRec = rec(65, { Https: { priority: 1, target: '.', params: [] } }, 'app.example');
    ech.setHttpsEch(svcRec, cfEch);
    assert.equal(ech.getHttpsEch(svcRec), cfEch);

    const msg = baseMsg({
      answers: [
        aliasRec,
        rec(65, { Https: { priority: 1, target: '.', params: [] } }, 'app.example'),
        rec(65, { Https: { priority: 2, target: 'b.example', params: [] } }, 'other.example'),
      ],
    });
    const res1 = ech.applyHttpsEch(msg, cfEch, { name: 'APP.EXAMPLE.' });
    assert.equal(res1.changed, 1);
    assert.deepEqual(res1.invalidatedRrsets, [{ name: 'app.example', rtype: 65, class: 1 }]);
    assert.equal(ech.getHttpsEch(msg.answers[1]), cfEch);
    assert.equal(ech.getHttpsEch(msg.answers[2]), undefined);

    const res2 = ech.applyHttpsEch(msg, cfEch, { name: 'app.example' });
    assert.equal(res2.changed, 0);
    assert.deepEqual(res2.invalidatedRrsets, []);

    const res3 = ech.applyHttpsEch(msg, cfEch, {
      predicate: (r) => r.rdata.Https.priority === 2,
    });
    assert.equal(res3.changed, 1);
    assert.equal(ech.getHttpsEch(msg.answers[2]), cfEch);
  });

  it('supports native WASM wire-to-wire APIs (query.prepare, StreamTarget, reply.ips, reply.error, inspectHttps, rewriteHttpsEch)', async () => {
    assert.deepEqual(Array.from(dns.ip.parseBytes('8.8.8.8')), [8, 8, 8, 8]);
    assert.equal(dns.ip.parseBytes('64:ff9b::8.8.8.8').byteLength, 16);
    assert.equal(dns.ip.parseBytes('not-an-ip'), null);
    assert.equal(dns.ip.isPublic('203.0.114.9'), true);
    assert.equal(dns.ip.isPublic('100.64.0.1'), false);
    assert.equal(dns.ip.isPublic('fe80::1'), false);

    const q = dns.query('stream.example.com', 'A', { id: 0x3131 });
    const prep = dns.query.prepare(q, { clientIp: '203.0.114.99' });
    const prepTcp = dns.query.prepare(q, { clientIp: '203.0.114.99', tcp: true });
    assert.equal(prepTcp.byteLength, prep.byteLength + 2);
    assert.deepEqual(tcp.unframeTcpMessage(prepTcp), prep);
    assert.deepEqual(dns.edns.ecs.get(dns.parse(prep)), {
      address: '203.0.114.0',
      sourcePrefix: 24,
      scopePrefix: 0,
    });

    const ipResp = dns.reply.ips(q, ['1.1.1.1', new Uint8Array([8, 8, 8, 8])], { ttl: 120 });
    assert.deepEqual(dns.inspect(ipResp, q).ipStrings, ['1.1.1.1', '8.8.8.8']);
    const padded = dns.pad(ipResp, 468);
    assert.equal(padded.byteLength % 468, 0);

    const errResp = dns.reply.error(prep, 2, { edeCode: 17, edeText: 'Filtered' });
    const parsedErr = dns.parse(errResp);
    assert.equal(dns.edns.getRcode(parsedErr), 2);
    assert.deepEqual(dns.edns.ede.get(parsedErr), { code: 17, text: 'Filtered' });

    const wireJsonAcceptReq = new Request('https://doh.example/dns-query', {
      method: 'POST',
      headers: {
        'Content-Type': doh.DNS_MEDIA_TYPE,
        Accept: doh.DNS_JSON_MEDIA_TYPE,
      },
      body: q,
    });
    const negotiated = await doh.parseDohRequest(wireJsonAcceptReq, {
      allowJson: true,
      negotiateResponseFormat: true,
    });
    assert.equal(negotiated.format, 'json');

    const bodyRead = await doh.readDohResponse(new Response(ipResp));
    assert.deepEqual(bodyRead, ipResp);

    // readDohResponse throws client-appropriate errors (never server DohHttpError)
    const acPre = new AbortController();
    const customAbortErr = new DOMException('The operation timed out.', 'TimeoutError');
    acPre.abort(customAbortErr);
    await assert.rejects(
      () => doh.readDohResponse(new Response(ipResp), { signal: acPre.signal }),
      (err) => err === customAbortErr && !(err instanceof doh.DohHttpError),
    );

    const acMid = new AbortController();
    const hangingStream = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const midPromise = doh.readDohResponse(new Response(hangingStream), { signal: acMid.signal });
    acMid.abort();
    await assert.rejects(
      () => midPromise,
      (err) => err instanceof DOMException && err.name === 'AbortError' && !(err instanceof doh.DohHttpError),
    );

    await assert.rejects(
      () => doh.readDohResponse(new Response(ipResp), { maxBytes: ipResp.byteLength - 1 }),
      (err) => err instanceof RangeError && !(err instanceof doh.DohHttpError),
    );
    await assert.rejects(
      () =>
        doh.readDohResponse(
          new Response(new Uint8Array(64), { headers: { 'Content-Length': '64' } }),
          { maxBytes: 32 },
        ),
      (err) => err instanceof RangeError && !(err instanceof doh.DohHttpError),
    );
    for (const shortRes of [
      new Response(null),
      new Response(new Uint8Array(0)),
      new Response(new Uint8Array(11)),
      new Response(new Uint8Array(5), { headers: { 'Content-Length': '5' } }),
    ]) {
      await assert.rejects(
        () => doh.readDohResponse(shortRes),
        (err) => err instanceof RangeError && !(err instanceof doh.DohHttpError),
      );
    }

    const causeErr = new TypeError('socket reset');
    const brokenStream = new ReadableStream({
      pull(controller) {
        controller.error(causeErr);
      },
    });
    await assert.rejects(
      () => doh.readDohResponse(new Response(brokenStream)),
      (err) =>
        err instanceof Error &&
        !(err instanceof doh.DohHttpError) &&
        err.cause === causeErr,
    );
    assert.equal(brokenStream.locked, false);

    const cfEch = extractRealCloudflareEchBase64();
    const hQuery = dns.query('https.example.com', 'HTTPS', { id: 0x6565 });
    const emptyNoerror = dns.reply.nodata(hQuery);
    const rewritten = ech.rewriteHttpsEch(emptyNoerror, hQuery, cfEch, {
      alpn: ['h2', 'h3'],
    });
    assert.equal(rewritten.changed, true);
    assert.equal(rewritten.status, 'built');
    const summary = ech.inspectHttps(rewritten.wire);
    assert.equal(summary.serviceModeCount, 1);
    assert.deepEqual(summary.alpn, ['h2', 'h3']);
    assert.deepEqual(summary.echConfigs, [cfEch]);

    const hintedHttps = dns.reply(hQuery, [
      dns.rr.https('https.example.com', {
        alpn: ['h3', 'h2'],
        ipv4Hint: ['104.16.0.1'],
        ipv6Hint: ['2606:4700::1'],
        port: 8443,
      }),
    ]);
    const hintedBefore = ech.inspectHttps(hintedHttps);
    assert.equal(hintedBefore.ipv4Hints.length, 1);
    assert.equal(hintedBefore.ipv6Hints.length, 1);
    assert.deepEqual(hintedBefore.alpn, ['h3', 'h2']);

    const rewrittenHintStripped = ech.rewriteHttpsEch(hintedHttps, hQuery, cfEch, {
      alpn: ['h2'],
      stripHints: true,
      overrideAlpn: true,
    });
    assert.equal(rewrittenHintStripped.changed, true);
    assert.equal(rewrittenHintStripped.status, 'injected');
    const hintedAfter = ech.inspectHttps(rewrittenHintStripped.wire);
    assert.equal(hintedAfter.ipv4Hints.length, 0);
    assert.equal(hintedAfter.ipv6Hints.length, 0);
    assert.deepEqual(hintedAfter.alpn, ['h2']);
    assert.deepEqual(hintedAfter.echConfigs, [cfEch]);
    assert.equal(
      dns.svcb.getParam(dns.parse(rewrittenHintStripped.wire).answers[0], dns.SVC_PARAMS.PORT),
      8443,
    );

    // AliasMode (priority == 0) preserved when stripCname is false, synthesized when stripCname is true
    const aliasResp = dns.reply(hQuery, [
      dns.rr.https('https.example.com', { priority: 0, target: 'svc.other.example' }),
    ]);
    const aliasPreserved = ech.rewriteHttpsEch(aliasResp, hQuery, cfEch, { alpn: ['h2'] });
    assert.equal(aliasPreserved.changed, false);
    assert.equal(aliasPreserved.status, 'unchanged');
    assert.equal(dns.parse(aliasPreserved.wire).answers[0].rdata.Https.priority, 0);

    const aliasReplaced = ech.rewriteHttpsEch(aliasResp, hQuery, cfEch, {
      alpn: ['h2'],
      stripCname: true,
    });
    assert.equal(aliasReplaced.changed, true);
    assert.equal(aliasReplaced.status, 'built');

    // Non-self ServiceMode target skipped; no-default-alpn (key 2) stripped on overrideAlpn: true
    const mixedHttps = dns.reply(hQuery, [
      dns.rr.https('https.example.com', {
        priority: 1,
        target: 'HTTPS.EXAMPLE.COM',
        alpn: ['h3'],
        noDefaultAlpn: true,
        mandatory: [1, 2],
      }),
      dns.rr.https('https.example.com', {
        priority: 2,
        target: 'backup.other-cdn.example',
        alpn: ['h3'],
        ipv4Hint: ['198.51.100.9'],
      }),
    ]);
    const mixedRewritten = ech.rewriteHttpsEch(mixedHttps, hQuery, cfEch, {
      alpn: ['h2'],
      stripHints: true,
      overrideAlpn: true,
    });
    assert.equal(mixedRewritten.changed, true);
    assert.equal(mixedRewritten.status, 'injected');
    const mixedParsed = dns.parse(mixedRewritten.wire);
    assert.equal(
      dns.svcb.getParam(mixedParsed.answers[0], dns.SVC_PARAMS.NO_DEFAULT_ALPN),
      undefined,
    );
    assert.deepEqual(dns.svcb.getParam(mixedParsed.answers[0], dns.SVC_PARAMS.MANDATORY), [1]);
    assert.equal(ech.getHttpsEch(mixedParsed.answers[0]), cfEch);
    // Third-party target record untouched
    assert.equal(ech.getHttpsEch(mixedParsed.answers[1]), undefined);
    assert.deepEqual(dns.svcb.getParam(mixedParsed.answers[1], dns.SVC_PARAMS.IPV4HINT), [
      '198.51.100.9',
    ]);

    const thirdPartyOnly = dns.reply(hQuery, [
      dns.rr.https('https.example.com', {
        priority: 1,
        target: 'backup.other-cdn.example',
        alpn: ['h2'],
      }),
    ]);
    const tpRes = ech.rewriteHttpsEch(thirdPartyOnly, hQuery, cfEch, { alpn: ['h2'] });
    assert.equal(tpRes.changed, false);
    assert.equal(tpRes.status, 'unchanged');
  });
});

describe('WasmPacket zero-JSON fast paths, DnsEditor extensions, inspect/ip metadata, and filterEchConfigList', () => {
  it('supports DnsEditor zero-JSON WasmPacket fast path, multi-encode lifecycle, and dispose()', () => {
    const cfEch = extractRealCloudflareEchBase64();
    const qWire = dns.query('fast.example', 'HTTPS', {
      id: 0x1122,
      ecs: { address: '203.0.114.99', sourcePrefix: 24 },
      pad: true,
    });
    const qView = dns.inspect(qWire);
    assert.equal(qView.qname, 'fast.example');
    assert.equal(qView.qtype, dns.TYPES.HTTPS);
    assert.equal(qView.qclass, 1);
    assert.equal(qView.hasEdns, true);
    assert.equal(qView.ednsVersion, 0);
    assert.equal(qView.ednsUdpPayload, 4096);
    assert.equal(qView.ednsDnssecOk, true);
    assert.deepEqual(qView.clientEcs, {
      address: '203.0.114.0',
      sourcePrefix: 24,
      scopePrefix: 0,
    });
    assert.equal(qView.minAnswerTtl, null);

    const aSig = makeRrsig(dns.TYPES.A);
    const respWire = Uint8Array.from(
      wire({
        id: 0x9999,
        flags: 0x81a0, // QR | RD | RA | AD
        qname: 'other.example',
        qtype: 1,
        answers: [
          wireRecord(1, [1, 2, 3, 4], wireName('fast.example'), 1, 600),
          wireRecord(46, aSig, wireName('fast.example'), 1, 600),
        ],
      }),
    );

    const ed = dns
      .edit(respWire)
      .alignToQuery(qView)
      .id(0x1122)
      .a('fast.example', '93.184.216.34', 120)
      .aaaa('fast.example', '2001:db8::1', 45)
      .txt('fast.example', ['hello', 'world'], 90)
      .https('fast.example', {
        priority: 1,
        target: '.',
        alpn: ['h2', 'h3'],
        port: 443,
        ech: cfEch,
        ipv4Hint: ['93.184.216.34'],
        ipv6Hint: ['2001:db8::1'],
        ttl: 300,
      })
      .clampTtl(60, 200)
      .edns({ udpPayloadSize: 1232, dnssecOk: true })
      .ecs({ address: '198.51.100.77', sourcePrefix: 24 })
      .ede({ code: 0, text: 'fast-path' })
      .cookie({ client: [1, 2, 3, 4, 5, 6, 7, 8] })
      .keepalive({ timeout: 250 })
      .pad(468);

    // .toWire() must NOT destroy the resident WasmPacket handle
    const wire1 = ed.toWire();
    assert.equal(wire1.byteLength % 468, 0);
    const wire2 = ed.cname('alias.fast.example', 'fast.example', 180).toWire();
    assert.equal(wire2.byteLength % 468, 0);

    const view2 = dns.inspect(wire2, qView);
    assert.equal(view2.id, 0x1122);
    assert.equal(view2.minAnswerTtl, 60); // 45 was clamped to 60!
    assert.equal(view2.qdcount, 1);
    assert.equal(view2.ancount, 6);
    assert.equal(view2.nscount, 0);
    assert.equal(view2.arcount, 1);
    assert.equal(view2.ips[0].bytes instanceof Uint8Array, true);
    assert.equal(view2.ips[0].ttl, 200); // 600 was clamped to 200!
    assert.equal(view2.ips[2].ttl, 60); // 45 was clamped to 60!

    const parsed2 = view2.parse();
    assert.equal(parsed2.flags & dns.FLAGS.AD, 0);
    assert.equal(parsed2.answers.filter((r) => r.rtype === dns.TYPES.RRSIG).length, 0);
    assert.equal(ech.getHttpsEch(parsed2.answers.find((r) => r.rtype === dns.TYPES.HTTPS)), cfEch);

    // .toResponseWire() fast path
    const respChecked = ed.toResponseWire(qView, 4096);
    assert.ok(respChecked instanceof Uint8Array);

    // dispose() & Symbol.dispose are idempotent, and post-dispose calls throw
    ed.dispose();
    ed[Symbol.dispose]();
    assert.throws(() => ed.toWire(), /disposed/i);
  });

  it('supports .flattenHttps(), .httpsHints() with mandatory pruning, and seamless lazy fallback', () => {
    const cfEch = extractRealCloudflareEchBase64();
    const httpsSig = makeRrsig(dns.TYPES.HTTPS);
    const aSig = makeRrsig(dns.TYPES.A);

    const editor = dns
      .edit(dns.reply(dns.query('app.example', 'HTTPS', { id: 0x2020 }), []))
      .mutate((msg) => {
        msg.flags |= dns.FLAGS.AD;
      })
      .cname('app.example', 'cdn.app.example', 120)
      .https('app.example', { priority: 0, target: 'alias.app.example', ttl: 60 })
      .add(
        dns.rr.https('cdn.app.example', {
          priority: 2,
          target: 'edge.cdn.app.example',
          port: 8443,
          alpn: ['h2', 'h3'],
          ech: cfEch,
          ipv4Hint: ['192.0.2.1'],
          ipv6Hint: ['2001:db8::1'],
          mandatory: [3, 4, 6],
        }),
      );
    // Test wire-backed editor (without initial .mutate()) for full WASM flattenHttps + httpsHints
    const wireWithExtras = editor.toWire();
    const signedEditor = dns
      .edit(wireWithExtras)
      .add(
        [
          { name: 'app.example', rtype: 46, class: 1, ttl: 60, rdata: dns.rr.decodeRdata(46, httpsSig) },
          { name: 'keep.example', rtype: 46, class: 1, ttl: 60, rdata: dns.rr.decodeRdata(46, aSig) },
        ],
        'answers',
      );
    const signedWire = signedEditor.toWire();
    signedEditor.dispose();

    const flattened = dns
      .edit(signedWire)
      .flattenHttps('app.example')
      .httpsHints({
        ipv4: new Uint8Array([203, 0, 113, 10, 203, 0, 113, 11]),
        ipv6: null, // removes ipv6hint(6) and prunes 6 from mandatory(0)
      });

    const outWire = flattened.toWire();
    const parsed = dns.parse(outWire);
    assert.equal(parsed.flags & dns.FLAGS.AD, 0);
    // CNAME and AliasMode HTTPS stripped; only ServiceMode HTTPS + unrelated RRSIG remain
    const httpsList = parsed.answers.filter((r) => r.rtype === dns.TYPES.HTTPS);
    assert.equal(httpsList.length, 1);
    assert.equal(httpsList[0].name, 'app.example');
    assert.equal(httpsList[0].rdata.Https.priority, 2);
    assert.equal(httpsList[0].rdata.Https.target, '.');
    assert.equal(dns.svcb.getParam(httpsList[0], dns.SVC_PARAMS.PORT), 8443);
    assert.deepEqual(dns.svcb.getParam(httpsList[0], dns.SVC_PARAMS.IPV4HINT), [
      '203.0.113.10',
      '203.0.113.11',
    ]);
    assert.equal(dns.svcb.getParam(httpsList[0], dns.SVC_PARAMS.IPV6HINT), undefined);
    assert.deepEqual(dns.svcb.getParam(httpsList[0], dns.SVC_PARAMS.MANDATORY), [3, 4]);

    // Remove ipv4hint too -> mandatory(0) had only [3, 4], so mandatory becomes [3]; then test empty mandatory removal
    const strippedV4 = dns.edit(outWire).httpsHints({ ipv4: [] }).toWire();
    const parsedV4 = dns.parse(strippedV4);
    assert.deepEqual(
      dns.svcb.getParam(parsedV4.answers.find((r) => r.rtype === 65), dns.SVC_PARAMS.MANDATORY),
      [3],
    );

    // When mandatory only contained [4, 6], removing both removes key 0 completely
    const onlyHintsWire = dns.encode(
      baseMsg({
        answers: [
          dns.rr.https('hints.example', {
            ipv4Hint: ['1.1.1.1'],
            ipv6Hint: ['2606:4700::1'],
            mandatory: [4, 6],
          }),
        ],
      }),
    );
    const clearedHints = dns.parse(
      dns.edit(onlyHintsWire).httpsHints({ ipv4: null, ipv6: [] }).toWire(),
    );
    assert.equal(dns.svcb.getParam(clearedHints.answers[0], dns.SVC_PARAMS.MANDATORY), undefined);
    assert.equal(dns.svcb.getParam(clearedHints.answers[0], dns.SVC_PARAMS.IPV4HINT), undefined);
    assert.equal(dns.svcb.getParam(clearedHints.answers[0], dns.SVC_PARAMS.IPV6HINT), undefined);

    // Lazy fallback: WASM edits -> access .message / .mutate() preserves state & invalidations
    const fallbackEd = dns
      .edit(signedWire)
      .a('extra.example', '1.1.1.1', 60)
      .flattenHttps('app.example');
    assert.ok(fallbackEd.invalidatedRrsets.length >= 2);
    const msgRef = fallbackEd.message;
    assert.ok(msgRef.answers.some((r) => r.name === 'extra.example'));
    fallbackEd.mutate((m) => {
      m.answers.push(dns.rr.txt('mutated.example', 'via-js'));
    });
    const fallbackParsed = dns.parse(fallbackEd.toWire());
    assert.ok(fallbackParsed.answers.some((r) => r.name === 'mutated.example'));
    assert.equal(fallbackParsed.flags & dns.FLAGS.AD, 0);
  });

  it('supports filterEchConfigList and broad DnsPacketView/DnsEditor input compatibility', () => {
    const makeEntry = (id, pubName) => {
      const nameBytes = Array.from(Buffer.from(pubName));
      const contents = [
        id, 0x00, 0x20, 0x00, 32, ...Array(32).fill(id),
        0x00, 4, 0x00, 0x01, 0x00, 0x01,
        64, nameBytes.length, ...nameBytes,
        0x00, 0x00,
      ];
      return [...u16(0xfe0d), ...u16(contents.length), ...contents];
    };
    const e1 = makeEntry(1, 'alpha.example');
    const e2 = makeEntry(2, 'beta.example');
    const unknown = [...u16(0xfe0e), ...u16(2), 0xaa, 0xbb];
    const body = [...e1, ...unknown, ...e2];
    const listBytes = new Uint8Array([...u16(body.length), ...body]);

    const byStr = ech.filterEchConfigList(listBytes, 'BETA.EXAMPLE.');
    assert.equal(byStr.configs.length, 1);
    assert.equal(byStr.configs[0].configId, 2);
    assert.equal(byStr.configs[0].publicName, 'beta.example');
    assert.equal(ech.parseEchConfigList(byStr.base64).configs.length, 1);

    const byFn = ech.filterEchConfigList(
      Buffer.from(listBytes).toString('base64'),
      (cfg) => cfg.configId === 1,
    );
    assert.equal(byFn.configs.length, 1);
    assert.equal(byFn.configs[0].publicName, 'alpha.example');
    assert.equal(ech.parseEchConfigList(byFn.bytes).configs[0].configId, 1);

    const emptyFilter = ech.filterEchConfigList(listBytes, 'missing.example');
    assert.equal(emptyFilter.configs.length, 0);
    assert.deepEqual(Array.from(emptyFilter.bytes), [0, 0]);

    // Broad input compatibility across reply.ips, pad, ech.inspect, doh.sanitizeResponse
    const qView = dns.inspect(dns.query('compat.example', 'A', { id: 0x5151, edns: true }));
    const fastIp = dns.reply.ips(qView, ['1.1.1.1'], { ttl: 77 });
    const ed = dns.edit(fastIp).ttl(88);
    const padded = dns.pad(dns.inspect(ed), 468);
    assert.equal(padded.byteLength % 468, 0);
    assert.equal(ech.inspectHttps(ed).rcode, 0);
    const sanitized = doh.sanitizeDohResponseWire(ed, qView, { padBlockSize: 468 });
    assert.equal(sanitized.wire.byteLength, 468);
    assert.equal(sanitized.cacheTtl, 88);
    ed.dispose();
  });

  it('unifies DnsEditor.ech() EchConfigError across WASM fast and materialized slow paths, and supports DnsEditor reuse/clone', () => {
    const cfEch = extractRealCloudflareEchBase64();
    const hWire = dns.reply(dns.query('ech-err.example', 'HTTPS', { id: 0x6161 }), [
      dns.rr.https('ech-err.example', { priority: 1, target: '.' }),
    ]);

    const cases = [
      ['', 'INVALID_BASE64'],
      ['!!!not-base64!!!', 'INVALID_BASE64'],
      ['AAA=', 'MALFORMED'],
      [new Uint8Array(0), 'MALFORMED'],
      [new Uint8Array([0, 0]), 'MALFORMED'],
      [new Uint8Array([0, 1]), 'MALFORMED'],
      [new Uint8Array(65538), 'LIMIT'],
    ];

    for (const [badInput, expectedCode] of cases) {
      const fastEd = dns.edit(hWire);
      assert.throws(
        () => fastEd.ech(badInput),
        (err) => err instanceof ech.EchConfigError && err.code === expectedCode,
        `fast path ech() must throw EchConfigError(${expectedCode})`,
      );
      assert.throws(
        () => fastEd.https('ech-err.example', { ech: badInput }),
        (err) => err instanceof ech.EchConfigError && err.code === expectedCode,
        `fast path https() must throw EchConfigError(${expectedCode})`,
      );
      fastEd.dispose();

      const slowEd = dns.edit(hWire);
      void slowEd.message; // materialize to _message fallback path
      assert.throws(
        () => slowEd.ech(badInput),
        (err) => err instanceof ech.EchConfigError && err.code === expectedCode,
        `slow path ech() must throw EchConfigError(${expectedCode})`,
      );
      assert.throws(
        () => slowEd.https('ech-err.example', { ech: badInput }),
        (err) => err instanceof ech.EchConfigError && err.code === expectedCode,
        `slow path https() must throw EchConfigError(${expectedCode})`,
      );
      slowEd.dispose();

      // When both echConfig and alpn are invalid, EchConfigError takes precedence on both paths
      const fastBothEd = dns.edit(hWire);
      assert.throws(
        () => fastBothEd.ech(badInput, { alpn: [''] }),
        (err) => err instanceof ech.EchConfigError && err.code === expectedCode,
        `fast path ech() with invalid alpn must prioritize EchConfigError(${expectedCode})`,
      );
      fastBothEd.dispose();

      const slowBothEd = dns.edit(hWire);
      void slowBothEd.message;
      assert.throws(
        () => slowBothEd.ech(badInput, { alpn: [''] }),
        (err) => err instanceof ech.EchConfigError && err.code === expectedCode,
        `slow path ech() with invalid alpn must prioritize EchConfigError(${expectedCode})`,
      );
      slowBothEd.dispose();
    }

    // Empty ipv4Hint/ipv6Hint arrays on DnsEditor.https()/svcb() match rr.https()/svcb() rejection
    for (const method of ['https', 'svcb']) {
      for (const hintOpts of [{ ipv4Hint: [] }, { ipv6Hint: [] }]) {
        assert.throws(() => dns.rr[method]('hint-err.example', hintOpts), /invalid ipv[46]hint/);
        const fastHintEd = dns.edit(hWire);
        assert.throws(
          () => fastHintEd[method]('hint-err.example', hintOpts),
          /invalid ipv[46]hint/,
        );
        fastHintEd.dispose();
        const slowHintEd = dns.edit(hWire);
        void slowHintEd.message;
        assert.throws(
          () => slowHintEd[method]('hint-err.example', hintOpts),
          /invalid ipv[46]hint/,
        );
        slowHintEd.dispose();
      }
    }

    // DnsEditor reuse (in-place by default) and independent clone ({ clone: true }) on WASM path
    const aSig = makeRrsig(dns.TYPES.A);
    const httpsSig = makeRrsig(dns.TYPES.HTTPS);
    const signedWire = Uint8Array.from(
      wire({
        flags: 0x81a0,
        qname: 'clone.example',
        qtype: 65,
        answers: [
          wireRecord(65, [0, 1, 0], wireName('clone.example')),
          wireRecord(46, httpsSig, wireName('clone.example')),
          wireRecord(1, [1, 2, 3, 4], wireName('clone.example')),
          wireRecord(46, aSig, wireName('clone.example')),
        ],
      }),
    );

    const wasmEd = dns.edit(signedWire).ech(cfEch, { name: 'clone.example' }).pad(468);
    assert.equal(dns.edit(wasmEd), wasmEd);
    assert.equal(new dns.DnsEditor(wasmEd), wasmEd);

    const wasmClone = dns.edit(wasmEd, { clone: true });
    assert.notEqual(wasmClone, wasmEd);
    assert.deepEqual(wasmClone.invalidatedRrsets, wasmEd.invalidatedRrsets);
    wasmClone.a('extra.clone.example', '9.9.9.9', 60).rewriteQuery('other.clone.example');
    assert.equal(wasmClone.questionChanged, true);
    assert.equal(wasmEd.questionChanged, false);

    // Original WASM editor remains completely isolated from clone mutations and retains ECH invalidation + pad(468)
    const origOut = wasmEd.toWire();
    assert.equal(origOut.byteLength % 468, 0);
    const origParsed = dns.parse(origOut);
    assert.equal(origParsed.questions[0].name, 'clone.example');
    assert.equal(origParsed.answers.some((r) => r.name === 'extra.clone.example'), false);
    assert.equal(origParsed.answers.filter((r) => r.rtype === 46).length, 1);
    assert.equal(origParsed.answers.filter((r) => r.rtype === 46)[0].rdata.Rrsig.type_covered, 'A');

    // Clone retained its own ECH invalidation AND pad(468) AND stripped all RRSIGs after rewriteQuery
    const cloneOut = wasmClone.toWire();
    assert.equal(cloneOut.byteLength % 468, 0);
    const cloneParsed = dns.parse(cloneOut);
    assert.equal(cloneParsed.questions[0].name, 'other.clone.example');
    assert.equal(cloneParsed.flags & dns.FLAGS.AD, 0);
    assert.equal(cloneParsed.answers.filter((r) => r.rtype === 46).length, 0);
    assert.equal(cloneParsed.answers.some((r) => r.name === 'extra.clone.example'), true);

    wasmClone.dispose();
    assert.throws(() => dns.edit(wasmClone), /disposed/i);
    assert.throws(() => dns.edit(wasmClone, { clone: true }), /disposed/i);

    // Materialized DnsEditor clone isolates _message, _invalidated, _questionChanged, and _padBlockSize
    void wasmEd.message;
    const matClone = new dns.DnsEditor(wasmEd, { clone: true });
    assert.notEqual(matClone, wasmEd);
    assert.notEqual(matClone.message, wasmEd.message);
    assert.deepEqual(matClone.invalidatedRrsets, wasmEd.invalidatedRrsets);
    matClone.a('mat.clone.example', '8.8.4.4', 120);
    assert.equal(wasmEd.message.answers.some((r) => r.name === 'mat.clone.example'), false);
    assert.equal(matClone.toWire().byteLength % 468, 0);

    wasmEd.dispose();
    matClone.dispose();
  });
});
