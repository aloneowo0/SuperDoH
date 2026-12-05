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

const rr = (rtype, rdata, owner = 'example.com', ttl = 60, cls = 1) => ({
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
  const parsed = dns.parseMessage(raw);
  const httpsRec = parsed.answers.find((r) => r.rtype === dns.TYPES.HTTPS);
  assert.ok(httpsRec, 'expected HTTPS record in cloudflare-ech.com:65');
  const echBase64 = dns.getSvcParam(httpsRec, dns.SVC_PARAMS.ECH);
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
  it('all package.json conditional export targets exist in dist/', () => {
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
    // Ensure workerd runtime has zero node:* imports.
    const workerdRuntime = fs.readFileSync(path.join(pkgRoot, 'dist/runtime/workerd.js'), 'utf8');
    assert.ok(!workerdRuntime.includes('node:'), 'workerd runtime must not import node:*');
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
      try { core.buildQuery('example.com', 1, 1); } catch (e) { preInitError = e.message; }
      const bytes = fs.readFileSync(${JSON.stringify(wasmPath)});
      await Promise.all([init(bytes), init(bytes)]);
      const after = isInitialized();
      const parsed = core.parseMessage(core.buildQuery('example.com', 'HTTPS', 42));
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
      const parsed = core.parseMessage(core.buildQuery('sync.example', 28, 7));
      console.log(JSON.stringify({ before, after: isInitialized(), id: parsed.id, qtype: parsed.questions[0].rtype }));
    `);
    assert.equal(syncResult.before, false);
    assert.equal(syncResult.after, true);
    assert.equal(syncResult.id, 7);
    assert.equal(syncResult.qtype, 28);
  });

  it('standalone subpath imports initialize WASM for /doh and /ech, and keep /tcp zero-WASM', () => {
    const tcpResult = runIsolatedNode(`
      import { frameTcpMessage, unframeTcpMessage } from '@superdoh/dns/tcp';
      import { isInitialized } from '@superdoh/dns/init';
      const pkt = new Uint8Array(12);
      pkt[0] = 0x12; pkt[1] = 0x34;
      const out = unframeTcpMessage(frameTcpMessage(pkt));
      console.log(JSON.stringify({ initialized: isInitialized(), len: out.byteLength, b0: out[0] }));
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
      const decoded = dns.decodeRdata(row.rtype, row.bytes);
      const reEncoded = dns.encodeRdata(row.rtype, decoded);
      assert.deepEqual(Array.from(reEncoded), row.bytes);

      const inputWire = Uint8Array.from(
        wire({ qtype: row.rtype, answers: [wireRecord(row.rtype, row.bytes)] }),
      );
      const parsed = dns.parseMessage(inputWire);
      assert.equal('data' in parsed.answers[0], false, 'parseMessage must omit data by default');
      assert.equal(parsed.answers[0].data, undefined);

      const withDisplay = dns.parseMessage(inputWire, { includeDisplay: true });
      assert.equal(typeof withDisplay.answers[0].data, 'string');
      assert.ok(withDisplay.answers[0].data.length > 0);

      parsed.answers[0].name = 'longer-owner.example';
      parsed.answers[0].ttl = 123;
      const encoded = dns.encodeMessage(parsed);
      const reparsed = dns.parseMessage(encoded);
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
    it(`parses, validates, extracts IPs, converts DNS-JSON, and round-trips ${label}`, () => {
      const raw = new Uint8Array(Buffer.from(b64, 'base64'));
      const expectedType = Number(label.split(':').at(-1));

      const validation = dns.validateMessage(raw);
      assert.equal(validation.valid, true);
      assert.equal(validation.is_response, true);

      const parsedDefault = dns.parseMessage(raw);
      assert.equal(parsedDefault.is_response, true);
      assert.equal(parsedDefault.questions[0].rtype, expectedType);
      for (const sec of [parsedDefault.answers, parsedDefault.authority, parsedDefault.additional]) {
        for (const rec of sec) {
          assert.equal('data' in rec, false, `${label}: default parse must omit data`);
        }
      }

      const parsedDisplay = dns.parseMessage(raw, { includeDisplay: true });
      for (const sec of [parsedDisplay.answers, parsedDisplay.authority, parsedDisplay.additional]) {
        for (const rec of sec) {
          assert.equal(typeof rec.data, 'string', `${label}: includeDisplay must populate data`);
        }
      }

      const encoded = dns.encodeMessage(parsedDefault);
      assert.deepEqual(dns.parseMessage(encoded), parsedDefault);
      assert.deepEqual(dns.parseMessage(encoded, { includeDisplay: true }), parsedDisplay);

      const dnsJson = dns.toDnsJson(raw);
      assert.equal(dnsJson.Question[0].type, expectedType);
      assert.equal(dnsJson.Answer.length, parsedDefault.answers.length);

      const expectedIps = parsedDefault.answers.filter(
        (r) => r.rtype === dns.TYPES.A || r.rtype === dns.TYPES.AAAA,
      );
      const ipsAll = dns.extractIps(raw);
      assert.equal(ipsAll.length, expectedIps.length);
      const ipsV4 = dns.extractIps(raw, dns.TYPES.A);
      assert.equal(
        ipsV4.length,
        expectedIps.filter((r) => r.rtype === dns.TYPES.A).length,
      );
      const ipsV6 = dns.extractIps(raw, 'AAAA');
      assert.equal(
        ipsV6.length,
        expectedIps.filter((r) => r.rtype === dns.TYPES.AAAA).length,
      );
    });
  }
});

describe('core packet, wire fast-scan, RDATA, and validation ops', () => {
  it('supports buildQuery, buildResponse, matchResponse, validateMessage, extractIps, toDnsJson', () => {
    const query = dns.buildQuery('example.com', 'TXT', 0x4242, { class: 3, flags: dns.FLAGS.RD | dns.FLAGS.CD });
    const vQuery = dns.validateMessage(query);
    assert.deepEqual(vQuery, {
      valid: true,
      id: 0x4242,
      is_response: false,
      rcode: 0,
      question_count: 1,
      answer_count: 0,
    });

    const respWire = dns.buildResponse(query, { rcode: 3 });
    const parsedResp = dns.parseMessage(respWire);
    assert.equal(parsedResp.id, 0x4242);
    assert.equal(parsedResp.flags, 0x8113); // QR | RD | CD | NXDOMAIN, no RA invented
    assert.equal(parsedResp.additional.length, 0);

    const matched = dns.matchResponse(respWire, query);
    assert.equal(matched.valid, true);
    assert.equal(matched.rcode, 3);

    // Mismatching ID / class / qname / QR fails matchResponse
    parsedResp.id += 1;
    assert.throws(() => dns.matchResponse(dns.encodeMessage(parsedResp), query));
    parsedResp.id -= 1;
    parsedResp.questions[0].class = 1;
    assert.throws(() => dns.matchResponse(dns.encodeMessage(parsedResp), query));
    assert.throws(() => dns.matchResponse(query, query));

    // Extended RCODE in buildResponse
    const extResp = dns.parseMessage(dns.buildResponse(query, { rcode: 16, udp_payload_size: 1232 }));
    assert.equal(dns.getRcode(extResp), 16);

    // extractIps + toDnsJson
    const ipMsg = baseMsg({
      answers: [
        rr(1, { A: { addr: '8.8.8.8' } }),
        rr(28, { Aaaa: { addr: '2001:db8::1' } }),
        rr(16, { Txt: ['hello'] }),
      ],
    });
    const ipWire = dns.encodeMessage(ipMsg);
    const ips = dns.extractIps(ipWire);
    assert.equal(ips.length, 2);
    assert.deepEqual(ips[0], { name: 'example.com', rtype: 1, address: '8.8.8.8', bytes: [8, 8, 8, 8] });
    assert.equal(ips[1].address, '2001:db8::1');
    assert.equal(ips[1].bytes.length, 16);
    assert.equal(dns.extractIps(ipWire, 1).length, 1);
    assert.equal(dns.extractIps(ipWire, 28).length, 1);

    const dj = dns.toDnsJson(ipWire);
    assert.equal(dj.Status, 0);
    assert.equal(dj.RD, true);
    assert.equal(dj.RA, true);
    assert.equal(dj.Answer.length, 3);
  });

  it('handles byteOffset views, root names, compressed RDATA, non-IN class, and typeCode/typeName', () => {
    const q = dns.buildQuery('.', 2, 0);
    const storage = new Uint8Array(q.length + 16);
    storage.set(q, 5);
    const p1 = dns.parseMessage(storage.subarray(5, 5 + q.length));
    const p2 = dns.parseMessage(new DataView(storage.buffer, 5, q.length));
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
    const parsed = dns.parseMessage(compressed, { includeDisplay: true });
    const before = [...parsed.answers, ...parsed.authority, ...parsed.additional].map((r) => r.data);
    parsed.answers.unshift(rr(1, { A: { addr: '8.8.8.8' } }, 'added.example'));
    parsed.additional.push(parsed.authority.pop());
    const out = dns.parseMessage(dns.encodeMessage(parsed), { includeDisplay: true });
    assert.deepEqual(
      [out.answers[1].data, out.answers[2].data, out.additional[1].data, out.additional[0].data],
      before,
    );

    // typeCode / typeName / normalizeDomainName
    assert.equal(dns.typeCode('https'), 65);
    assert.equal(dns.typeName(65), 'HTTPS');
    assert.equal(dns.typeCode('TYPE65280'), 65280);
    assert.equal(dns.typeName(65280), 'TYPE65280');
    assert.throws(() => dns.typeName(65536));
    assert.equal(dns.normalizeDomainName('Example.COM.'), 'example.com');
    assert.equal(dns.normalizeDomainName('.'), '.');
    assert.equal(dns.normalizeDomainName(''), '.');
  });

  it('enforces single-pass validation, OPT placement, trailing bytes, Raw passthrough, and encodeResponse size/auth rules', () => {
    // Raw RDATA passes through directly (<= 65535 bytes) without re-validating known-type wire format
    assert.deepEqual(Array.from(dns.encodeRdata(1, { Raw: [1, 2] })), [1, 2]);
    assert.deepEqual(Array.from(dns.encodeRdata(1, { Raw: new Uint8Array([3, 4]) })), [3, 4]);
    assert.throws(() => dns.encodeRdata(1, { Raw: new Uint8Array(65536) }));

    // Structured RDATA still validates strictly
    assert.throws(() => dns.encodeRdata(28, { A: { addr: '1.2.3.4' } }));
    assert.throws(() => dns.decodeRdata(5, [192, 0]));
    assert.throws(() => dns.encodeMessage(baseMsg({ answers: [{ ...rr(1, { A: { addr: '1.2.3.4' } }), ttl: -1 }] })));

    // ParsedMessage (with extra read-only header fields) and Uint8Array views encode cleanly
    const viewMsg = dns.parseMessage(dns.encodeMessage(baseMsg({
      answers: [
        rr(65, { Https: { priority: 1, target: '.', params: [{ key: 65001, data: new Uint8Array([9, 8]) }] } }),
      ],
      additional: [
        { name: '.', rtype: 41, class: 1232, ttl: 0, rdata: { Opt: { options: [{ code: 65001, data: new Uint8Array([7, 6]) }] } } },
      ],
    })));
    assert.equal(viewMsg.is_response, true);
    const reEncodedParsed = dns.encodeMessage(viewMsg);
    assert.deepEqual(dns.parseMessage(reEncodedParsed), viewMsg);

    const opt = { name: '.', rtype: 41, class: 1232, ttl: 0, rdata: { Opt: { options: [] } } };
    assert.throws(() => dns.encodeMessage(baseMsg({ additional: [opt, opt] })));
    assert.throws(() => dns.encodeMessage(baseMsg({ answers: [opt] })));
    assert.throws(() => dns.encodeMessage(baseMsg({ additional: [{ ...opt, name: 'bad.example' }] })));
    assert.throws(() => dns.parseMessage(Uint8Array.from([...wire(), 0])));
    assert.throws(() => dns.validateMessage(Uint8Array.from([...wire(), 0])));
    assert.throws(() => dns.toDnsJson(Uint8Array.from([...wire(), 0])));

    // encodeResponse size cap and TSIG/SIG(0) default stripping vs explicit {}
    const q = dns.buildQuery('example.com', 1, 0x4242);
    const resp = baseMsg({ answers: [rr(1, { A: { addr: '1.2.3.4' } })] });
    const fullWire = dns.encodeMessage(resp);
    assert.deepEqual(dns.encodeResponse(resp, q, fullWire.length), fullWire);
    assert.equal(dns.encodeResponse(resp, q, fullWire.length - 1), null);
    assert.throws(() => dns.encodeResponse(baseMsg({ id: 7 }), q, 65535));
    assert.equal(dns.encodeResponse(baseMsg({ id: 7 }), q, 0), null);

    for (const [rtype, data, owner, cls] of [
      [250, makeTsig(), wireName('key.example'), 255],
      [24, makeSig0(), wireName('example.com'), 1],
    ]) {
      const signed = dns.parseMessage(
        Uint8Array.from(wire({ additional: [wireRecord(rtype, data, owner, cls, 0)] })),
      );
      assert.throws(() => dns.encodeMessage(signed));
      assert.throws(() => dns.encodeResponse(signed, q, 65535, {}));
      const stripped = dns.encodeMessage(signed, { strip_message_authentication: true });
      assert.deepEqual(dns.encodeResponse(signed, q, 65535), stripped);
      assert.equal(dns.parseMessage(stripped).additional.length, 0);
    }
  });

  it('enforces domain 0.13.1 protocol invariants (0-byte TXT, ZONEMD digest >= 12, DS/CDS SHA-512)', () => {
    // Empty 0-byte TXT record rejected on wire (RFC 1035 requires >= 1 character-string)
    assert.throws(() => dns.decodeRdata(dns.TYPES.TXT, []));
    assert.throws(() => dns.parseMessage(Uint8Array.from(wire({ qtype: 16, answers: [wireRecord(16, [])] }))));
    // A 1-byte zero-length TXT string ([0]) is still valid
    assert.deepEqual(dns.decodeRdata(dns.TYPES.TXT, [0]), { Txt: [''] });

    // ZONEMD digest < 12 bytes rejected on both wire decode and JSON encode (RFC 8976)
    const shortZonemdWire = [...u32(1), 1, 1, ...Array(11).fill(0xaa)];
    assert.throws(() => dns.decodeRdata(63, shortZonemdWire));
    assert.throws(() =>
      dns.encodeRdata(63, { Zonemd: { serial: 1, scheme: 1, algo: 1, digest: Array(11).fill(0xaa) } }),
    );
    const validZonemdWire = [...u32(1), 1, 1, ...Array(12).fill(0xaa)];
    const decodedZonemd = dns.decodeRdata(63, validZonemdWire);
    assert.deepEqual(Array.from(dns.encodeRdata(63, decodedZonemd)), validZonemdWire);

    // DS (43) & CDS (59) support DigestType::SHA512 (code 6, 64-byte digest)
    const sha512Digest = Array(64).fill(0x5a);
    const dsWire = [...u16(12345), 15, 6, ...sha512Digest];
    for (const rtype of [dns.TYPES.DS, 59]) {
      const decoded = dns.decodeRdata(rtype, dsWire);
      assert.deepEqual(Array.from(dns.encodeRdata(rtype, decoded)), dsWire);
    }
  });

  it('rejects Unknown RDATA bypass, oversized standalone decoders (>65535), and Unicode typeCode folding', () => {
    // Regression: ZoneRecordData::Unknown bypass must be rejected on both encodeRdata and encodeMessage
    const unknownCases = [
      [1, { Unknown: { rtype: 'A', data: '010203' } }],
      [16, { Unknown: { rtype: 'TXT', data: '' } }],
      [5, { Unknown: { rtype: 'CNAME', data: 'c000' } }],
      [41, { Unknown: { rtype: 'OPT', data: '000c00020001' } }],
      [65, { Unknown: { rtype: 'HTTPS', data: '00010000020000' } }],
    ];
    for (const [rtype, rdata] of unknownCases) {
      assert.throws(() => dns.encodeRdata(rtype, rdata), `encodeRdata(${rtype}) must reject Unknown`);
      const section = rtype === 41 ? 'additional' : 'answers';
      const owner = rtype === 41 ? '.' : 'example.com';
      assert.throws(
        () => dns.encodeMessage(baseMsg({ [section]: [rr(rtype, rdata, owner)] })),
        `encodeMessage(${rtype}) must reject Unknown`,
      );
    }

    // Regression: standalone EDNS/SVCB decoders must enforce 16-bit wire length cap (<= 65535)
    assert.throws(() => dns.decodeEde(new Uint8Array(70000)));
    assert.throws(() => dns.decodeSvcParam(4, new Uint8Array(65536)));
    assert.throws(() => dns.decodeSvcParam(10, new Uint8Array(70000)));
    assert.throws(() => dns.decodeSvcParam(1, new Uint8Array(70000)));
    assert.throws(() => dns.decodeSvcParam(6, new Uint8Array(65536)));

    // Regression: ASCII-only uppercasing in typeCode rejects Unicode dotless 'ı' (U+0131)
    assert.throws(() => dns.typeCode('s\u0131g'));
    assert.throws(() => dns.typeCode('ts\u0131g'));
  });
});

describe('new protocols: SVCB/HTTPS params (0..9) and EDNS options + RFC 8467 padding', () => {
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
    let rec = rr(dns.TYPES.HTTPS, { Https: { priority: 1, target: '.', params: [{ key: 65001, data: [0, 255] }] } });
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.ALPN, ['h2', 'h3']);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.NO_DEFAULT_ALPN, null);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.PORT, 8443);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.IPV4HINT, ['192.0.2.1', '192.0.2.2']);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.ECH, cfEch);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.IPV6HINT, ['2001:db8::1']);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.DOHPATH, '/dns-query{?dns}');
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.OHTTP, null);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, [29, 23, 24]);
    rec = dns.setSvcParam(rec, dns.SVC_PARAMS.MANDATORY, [7, 1, 8]);

    const encodedWire = dns.encodeMessage(baseMsg({ answers: [rec] }));
    const reparsed = dns.parseMessage(encodedWire).answers[0];
    assert.deepEqual(
      reparsed.rdata.Https.params.map((p) => p.key),
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 65001],
    );
    assert.deepEqual(dns.getSvcParam(reparsed, dns.SVC_PARAMS.MANDATORY), [1, 7, 8]);
    // ALPN decodes losslessly as byte arrays per protocol contract
    assert.deepEqual(
      dns.getSvcParam(reparsed, dns.SVC_PARAMS.ALPN).map((b) => Buffer.from(b).toString('utf8')),
      ['h2', 'h3'],
    );
    assert.equal(dns.getSvcParam(reparsed, dns.SVC_PARAMS.NO_DEFAULT_ALPN), null);
    assert.equal(dns.getSvcParam(reparsed, dns.SVC_PARAMS.PORT), 8443);
    assert.deepEqual(dns.getSvcParam(reparsed, dns.SVC_PARAMS.IPV4HINT), ['192.0.2.1', '192.0.2.2']);
    assert.equal(dns.getSvcParam(reparsed, dns.SVC_PARAMS.ECH), cfEch);
    assert.deepEqual(dns.getSvcParam(reparsed, dns.SVC_PARAMS.IPV6HINT), ['2001:db8::1']);
    assert.equal(dns.getSvcParam(reparsed, dns.SVC_PARAMS.DOHPATH), '/dns-query{?dns}');
    assert.equal(dns.getSvcParam(reparsed, dns.SVC_PARAMS.OHTTP), null);
    assert.deepEqual(dns.getSvcParam(reparsed, dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS), [29, 23, 24]);
    assert.deepEqual(dns.getSvcParam(reparsed, 65001), [0, 255]);

    // Malformed new SVCB params rejected
    assert.throws(() => dns.encodeSvcParam(dns.SVC_PARAMS.OHTTP, 'not-null'));
    assert.throws(() => dns.decodeSvcParam(dns.SVC_PARAMS.OHTTP, [1]));
    assert.throws(() => dns.encodeSvcParam(dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, []));
    assert.throws(() => dns.decodeSvcParam(dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, [0, 29, 1]));
    assert.throws(() => dns.decodeSvcParam(dns.SVC_PARAMS.DOHPATH, [0xff, 0xfe]));
    assert.throws(() => dns.encodeSvcParam(dns.SVC_PARAMS.ECH, 'AAE='));

    // Removing mandatory target fails ServiceMode encode until mandatory updated
    dns.removeSvcParam(reparsed, dns.SVC_PARAMS.DOHPATH);
    assert.throws(() => dns.encodeRdata(65, reparsed.rdata));
    dns.removeSvcParam(reparsed, dns.SVC_PARAMS.MANDATORY);
    assert.ok(dns.encodeRdata(65, reparsed.rdata).byteLength > 0);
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
    assert.throws(() => dns.setEdns(msg, { flags: 0x8000 })); // udp_payload_size required on create
    msg = dns.setEdns(msg, {
      udp_payload_size: 1232,
      version: 0,
      extended_rcode: 0,
      flags: 0x8000, // DO bit
      options: [{ code: 65001, data: [0, 255] }],
    });

    // ECS (8)
    dns.setEcs(msg, { address: '10.1.2.255', source_prefix: 25 });
    assert.deepEqual(dns.getEcs(msg), { address: '10.1.2.128', source_prefix: 25, scope_prefix: 0 });
    for (const [address, width] of [['192.168.1.255', 32], ['2001:db8::abcd', 128]]) {
      for (const prefix of [0, 1, 7, width - 1, width]) {
        const bytes = dns.encodeEcs({ address, source_prefix: prefix });
        assert.equal(bytes.length, 4 + Math.ceil(prefix / 8));
        const val = dns.decodeEcs(bytes);
        assert.equal(val.source_prefix, prefix);
        assert.deepEqual(dns.encodeEcs(val), bytes);
      }
    }
    assert.throws(() => dns.encodeEcs({ address: '1.2.3.4', source_prefix: 33 }));
    assert.throws(() => dns.decodeEcs([0, 1, 25, 0, 1, 2, 3, 255]));

    // Cookie (10)
    const clientCookie = [1, 2, 3, 4, 5, 6, 7, 8];
    const serverCookie = [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
    dns.setCookie(msg, { client: clientCookie });
    assert.deepEqual(dns.getCookie(msg), { client: clientCookie });
    dns.setCookie(msg, { client: clientCookie, server: serverCookie });
    assert.deepEqual(dns.getCookie(msg), { client: clientCookie, server: serverCookie });
    assert.throws(() => dns.encodeCookie({ client: [1, 2, 3] }));
    assert.throws(() => dns.encodeCookie({ client: clientCookie, server: [1, 2, 3, 4] }));
    assert.throws(() => dns.encodeCookie({ client: clientCookie, server: Array(33).fill(1) }));

    // TcpKeepalive (11)
    dns.setTcpKeepalive(msg, {});
    assert.deepEqual(dns.getTcpKeepalive(msg), {});
    assert.equal(dns.encodeKeepalive({}).byteLength, 0);
    dns.setTcpKeepalive(msg, { timeout: 300 });
    assert.deepEqual(dns.getTcpKeepalive(msg), { timeout: 300 });
    assert.deepEqual(Array.from(dns.encodeKeepalive({ timeout: 300 })), [1, 44]);
    assert.throws(() => dns.decodeKeepalive([1]));
    assert.throws(() => dns.decodeKeepalive([1, 2, 3]));

    // Padding (12)
    dns.setPadding(msg, 16);
    assert.equal(dns.getPadding(msg), 16);
    assert.deepEqual(Array.from(dns.encodePadding(4)), [0, 0, 0, 0]);
    assert.throws(() => dns.decodePadding([0, 1, 0]));

    // EDE (15)
    dns.setEde(msg, { code: 22, text: '测试 EDE' });
    assert.deepEqual(dns.getEde(msg), { code: 22, text: '测试 EDE' });
    assert.throws(() => dns.decodeEde([0]));

    // Roundtrip all EDNS options together
    const roundtripped = dns.parseMessage(dns.encodeMessage(msg));
    assert.deepEqual(dns.getEcs(roundtripped), { address: '10.1.2.128', source_prefix: 25, scope_prefix: 0 });
    assert.deepEqual(dns.getCookie(roundtripped), { client: clientCookie, server: serverCookie });
    assert.deepEqual(dns.getTcpKeepalive(roundtripped), { timeout: 300 });
    assert.equal(dns.getPadding(roundtripped), 16);
    assert.deepEqual(dns.getEde(roundtripped), { code: 22, text: '测试 EDE' });
    assert.deepEqual(Array.from(dns.getEdnsOption(roundtripped, 65001)), [0, 255]);

    // Extended RCODE
    dns.setRcode(roundtripped, 0xabc);
    const extWire = dns.encodeMessage(roundtripped);
    assert.equal(dns.getRcode(dns.parseMessage(extWire)), 0xabc);
    assert.equal(dns.toDnsJson(extWire).Status, 0xabc);

    // removeEdnsOption & removeEdns
    dns.removeEdnsOption(roundtripped, dns.EDNS_OPTIONS.ECS);
    assert.equal(dns.getEcs(roundtripped), null);
    assert.ok(dns.getCookie(roundtripped) !== null);
    dns.removeEdns(roundtripped);
    assert.equal(dns.getEdns(roundtripped), null);
  });

  it('padMessage applies RFC 8467 block multiples (128 for queries, 468 for responses, custom)', () => {
    // Query default: 128-byte multiple
    const qMsg = dns.parseMessage(dns.buildQuery('example.com', 'HTTPS', 0x1111));
    dns.padMessage(qMsg);
    const qWire = dns.encodeMessage(qMsg);
    assert.equal(qWire.byteLength % 128, 0, `expected multiple of 128, got ${qWire.byteLength}`);
    assert.ok(dns.getPadding(dns.parseMessage(qWire)) !== null);

    // Calling padMessage again is idempotent (same block size)
    dns.padMessage(qMsg);
    assert.equal(dns.encodeMessage(qMsg).byteLength, qWire.byteLength);

    // Response default: 468-byte multiple
    const rMsg = baseMsg({ answers: [rr(1, { A: { addr: '1.2.3.4' } })] });
    dns.padMessage(rMsg);
    const rWire = dns.encodeMessage(rMsg);
    assert.equal(rWire.byteLength % 468, 0, `expected multiple of 468, got ${rWire.byteLength}`);

    // Custom block size 64
    const customMsg = baseMsg({ answers: [rr(1, { A: { addr: '9.9.9.9' } })] });
    dns.padMessage(customMsg, 64, 1400);
    const cWire = dns.encodeMessage(customMsg);
    assert.equal(cWire.byteLength % 64, 0);
    assert.equal(dns.getEdns(dns.parseMessage(cWire)).udp_payload_size, 1400);

    // Single-pass Rust pad_block_size / pad_udp_payload_size matches padMessage byte-for-byte
    const spMsg = baseMsg({ answers: [rr(1, { A: { addr: '9.9.9.9' } })] });
    const spWire = dns.encodeMessage(spMsg, { pad_block_size: 64, pad_udp_payload_size: 1400 });
    assert.deepEqual(spWire, cWire);
    assert.equal(dns.getEdns(spMsg), null); // single-pass encode does not mutate input message

    // DnsEditor.pad() uses single-pass padding on toWire() and toResponseWire(), and removeEdns()/setPadding() cancel it
    const q = dns.buildQuery('example.com', 1, 0x4242);
    const edWire = dns.editMessage(spMsg, { clone: true }).pad(468, 1232).toWire();
    assert.equal(edWire.byteLength % 468, 0);
    const edRespWire = dns.editMessage(spMsg, { clone: true }).pad(468, 1232).toResponseWire(q, 4096);
    assert.deepEqual(edRespWire, edWire);
    const canceledWire = dns.editMessage(spMsg, { clone: true }).pad(468).removeEdns().toWire();
    assert.equal(dns.getEdns(dns.parseMessage(canceledWire)), null);
    assert.notEqual(canceledWire.byteLength % 468, 0);
  });
});

describe('DNSSEC-safe DnsEditor / editMessage and record helpers', () => {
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

    // Unmodified editMessage preserves AD and all 3 RRSIGs
    const untouched = dns.parseMessage(dns.editMessage(signedWire).encode());
    assert.equal(untouched.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    assert.equal(untouched.answers.filter((r) => r.rtype === 46).length, 3);

    // Replacing example.com A record clears AD and strips ONLY example.com A RRSIG (case-insensitive)
    const editedA = dns.parseMessage(
      dns
        .editMessage(signedWire)
        .replaceRecords(
          { section: 'answers', name: 'example.com', rtype: 'A' },
          rr(1, { A: { addr: '9.9.9.9' } }),
        )
        .encode(),
    );
    assert.equal(editedA.flags & dns.FLAGS.AD, 0);
    const remainingSigsA = editedA.answers.filter((r) => r.rtype === 46);
    assert.equal(remainingSigsA.length, 2);
    assert.ok(remainingSigsA.some((r) => r.rdata.Rrsig.type_covered === 'AAAA'));
    assert.ok(remainingSigsA.some((r) => r.name === 'other.example' && r.rdata.Rrsig.type_covered === 'A'));
    assert.equal(editedA.answers.find((r) => r.name === 'example.com' && r.rtype === 1).rdata.A.addr, '9.9.9.9');

    // setTtl on AAAA strips ONLY AAAA RRSIG
    const editedTtl = dns.parseMessage(
      dns.editMessage(signedWire).setTtl(300, { name: 'example.com', rtype: 'AAAA' }).encode(),
    );
    assert.equal(editedTtl.flags & dns.FLAGS.AD, 0);
    const remainingSigsTtl = editedTtl.answers.filter((r) => r.rtype === 46);
    assert.equal(remainingSigsTtl.length, 2);
    assert.ok(!remainingSigsTtl.some((r) => r.rdata.Rrsig.type_covered === 'AAAA'));

    // setRecordName on other.example strips ONLY other.example A RRSIG
    const editedOwner = dns.parseMessage(
      dns.editMessage(signedWire).setRecordName('renamed.example', { name: 'other.example', rtype: 1 }).encode(),
    );
    assert.equal(editedOwner.flags & dns.FLAGS.AD, 0);
    const remainingSigsOwner = editedOwner.answers.filter((r) => r.rtype === 46);
    assert.equal(remainingSigsOwner.length, 2);
    assert.ok(!remainingSigsOwner.some((r) => r.name === 'other.example'));

    // HTTPS mutation via editor.mutate(msg => applyHttpsEch(...)) strips ONLY HTTPS RRSIG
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
    const editedHttps = dns.parseMessage(
      dns
        .editMessage(httpsWire)
        .mutate((msg) => ech.applyHttpsEch(msg, cfEch, { name: 'example.com' }))
        .pad(468)
        .encode(),
    );
    assert.equal(editedHttps.flags & dns.FLAGS.AD, 0);
    const sigsAfterHttps = editedHttps.answers.filter((r) => r.rtype === 46);
    assert.equal(sigsAfterHttps.length, 1);
    assert.equal(sigsAfterHttps[0].rdata.Rrsig.type_covered, 'A');
    assert.equal(ech.getHttpsEch(editedHttps.answers[0]), cfEch);
    // And verify post-invalidation pad(468) produced exact 468-byte multiple!
    const paddedHttpsWire = dns
      .editMessage(httpsWire)
      .mutate((msg) => ech.applyHttpsEch(msg, cfEch, { name: 'example.com' }))
      .pad(468)
      .toWire();
    assert.equal(paddedHttpsWire.byteLength % 468, 0);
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

    const editor = dns.editMessage(signedWire).rewriteQuery({ name: 'rewritten.example', rtype: 'AAAA' });
    assert.equal(editor.questionChanged, true);
    const out = dns.parseMessage(editor.toWire());
    assert.equal(out.flags & dns.FLAGS.AD, 0);
    assert.equal(out.questions[0].name, 'rewritten.example');
    assert.equal(out.questions[0].rtype, 28);
    assert.equal(out.answers.filter((r) => r.rtype === 46).length, 0);
    assert.equal(out.authority.filter((r) => r.rtype === 46).length, 0);
  });

  it('enforces TSIG and SIG(0) guard in DnsEditor, mutates in-place by default, and clones when { clone: true }', () => {
    // Default: in-place zero-copy mutation
    const inPlaceOrig = baseMsg({ answers: [rr(1, { A: { addr: '1.1.1.1' } })] });
    const edInPlace = dns.editMessage(inPlaceOrig).setTtl(777).setRcode(3);
    assert.equal(edInPlace.message, inPlaceOrig);
    assert.equal(inPlaceOrig.answers[0].ttl, 777);
    assert.equal(dns.getRcode(inPlaceOrig), 3);

    // Opt-in { clone: true }: isolates caller's DnsMessage
    const orig = baseMsg({ answers: [rr(1, { A: { addr: '1.1.1.1' } })] });
    const edClone = dns.editMessage(orig, { clone: true }).setTtl(999).setRcode(3);
    assert.notEqual(edClone.message, orig);
    assert.equal(orig.answers[0].ttl, 60);
    assert.equal(dns.getRcode(orig), 0);
    assert.equal(edClone.message.answers[0].ttl, 999);
    assert.equal(dns.getRcode(edClone.message), 3);

    // Regression: DnsEditor.setEdns / removeEdns clear AD if 12-bit RCODE changes, preserve AD if unchanged
    const extAdMsg = baseMsg({ flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA | dns.FLAGS.AD });
    dns.setRcode(extAdMsg, 16, 1232); // extended_rcode = 1, header rcode = 0, AD = 1
    const extAdWire = dns.encodeMessage(extAdMsg);

    // Changing only udp_payload_size does NOT change RCODE -> preserves AD
    const sameRcode = dns.parseMessage(dns.editMessage(extAdWire).setEdns({ udp_payload_size: 1400 }).toWire());
    assert.equal(dns.getRcode(sameRcode), 16);
    assert.equal(sameRcode.flags & dns.FLAGS.AD, dns.FLAGS.AD);

    // Changing extended_rcode via setEdns changes RCODE (16 -> 0) -> clears AD
    const clearedViaSetEdns = dns.parseMessage(dns.editMessage(extAdWire).setEdns({ extended_rcode: 0 }).toWire());
    assert.equal(dns.getRcode(clearedViaSetEdns), 0);
    assert.equal(clearedViaSetEdns.flags & dns.FLAGS.AD, 0);

    // Removing OPT when extended_rcode != 0 changes RCODE (16 -> 0) -> clears AD
    const clearedViaRemoveEdns = dns.parseMessage(dns.editMessage(extAdWire).removeEdns().toWire());
    assert.equal(dns.getRcode(clearedViaRemoveEdns), 0);
    assert.equal(clearedViaRemoveEdns.flags & dns.FLAGS.AD, 0);

    // Removing OPT when extended_rcode === 0 does NOT change RCODE -> preserves AD
    const optZeroAdMsg = baseMsg({ flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.RA | dns.FLAGS.AD });
    dns.setEdns(optZeroAdMsg, { udp_payload_size: 1232, extended_rcode: 0 });
    const keptAfterRemoveEdns = dns.parseMessage(dns.editMessage(optZeroAdMsg).removeEdns().toWire());
    assert.equal(keptAfterRemoveEdns.flags & dns.FLAGS.AD, dns.FLAGS.AD);

    const q = dns.buildQuery('example.com', 1, 0x4242);
    for (const [rtype, data, owner, cls] of [
      [250, makeTsig(), wireName('key.example'), 255],
      [24, makeSig0(), wireName('example.com'), 1],
    ]) {
      const signed = Uint8Array.from(wire({ additional: [wireRecord(rtype, data, owner, cls, 0)] }));
      const ed = dns.editMessage(signed);
      assert.throws(() => ed.encode());
      const stripped = ed.encode({ strip_message_authentication: true });
      assert.equal(dns.parseMessage(stripped).additional.length, 0);
      // toResponseWire strips by default
      const checked = ed.toResponseWire(q, 65535);
      assert.ok(checked instanceof Uint8Array);
      assert.equal(dns.parseMessage(checked).additional.length, 0);
      assert.throws(() => ed.toResponseWire(q, 65535, {}));
    }
  });
});

describe('@superdoh/dns/doh (RFC 8484 + opt-in DNS-JSON)', () => {
  it('encodes and decodes strict canonical base64url', () => {
    const query = dns.buildQuery('example.com', 'HTTPS', 0x1234);
    const encoded = doh.encodeDnsBase64Url(query);
    assert.ok(!encoded.includes('='));
    assert.deepEqual(doh.decodeDnsBase64Url(encoded), query);

    // Rejects padding, invalid chars, empty, length % 4 === 1, non-canonical trailing bits (rem 2 & rem 3), oversize
    for (const bad of ['', 'AAAA=', 'A', 'AAAAA', 'A+B/', 'ab cd', 'AB', 'AP', 'AAB', 'AAD']) {
      assert.throws(
        () => doh.decodeDnsBase64Url(bad),
        (err) => err instanceof doh.DohHttpError && err.status === 400,
        `expected 400 for ${JSON.stringify(bad)}`,
      );
    }
    // Valid canonical unpadded base64url for rem===2 ('AQ' -> [1]) and rem===3 ('AAA' -> [0, 0], 'AAE' -> [0, 1])
    assert.deepEqual(Array.from(doh.decodeDnsBase64Url('AQ')), [1]);
    assert.deepEqual(Array.from(doh.decodeDnsBase64Url('AAA')), [0, 0]);
    assert.deepEqual(Array.from(doh.decodeDnsBase64Url('AAE')), [0, 1]);
    assert.throws(
      () => doh.decodeDnsBase64Url(encoded, query.byteLength - 1),
      (err) => err instanceof doh.DohHttpError && err.status === 414 && err.code === 'URI_TOO_LONG',
    );
  });

  it('createDohRequest & parseDohRequest round-trip POST wire, GET ?dns=, and opt-in DNS-JSON', async () => {
    const query = dns.buildQuery('example.com', 'HTTPS', 0x0000);

    // POST wire
    const postReq = doh.createDohRequest('https://doh.example/dns-query', query, {
      method: 'POST',
      headers: { 'X-Custom': '1' },
    });
    assert.equal(postReq.method, 'POST');
    assert.equal(postReq.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(postReq.headers.get('Accept'), doh.DNS_MEDIA_TYPE);
    assert.equal(postReq.headers.get('X-Custom'), '1');

    const parsedPost = await doh.parseDohRequest(postReq);
    assert.equal(parsedPost.format, 'wire');
    assert.deepEqual(parsedPost.wire, query);
    assert.equal(parsedPost.query.questions[0].name, 'example.com');
    assert.equal(parsedPost.query.questions[0].rtype, 65);

    // GET ?dns=
    const getReq = doh.createDohRequest('https://doh.example/dns-query', query, { method: 'GET' });
    assert.equal(getReq.method, 'GET');
    assert.equal(getReq.headers.get('Accept'), doh.DNS_MEDIA_TYPE);
    assert.ok(new URL(getReq.url).searchParams.get('dns'));

    const parsedGet = await doh.parseDohRequest(getReq);
    assert.equal(parsedGet.format, 'wire');
    assert.deepEqual(parsedGet.wire, query);

    // Opt-in DNS-JSON GET ?name=&type=&cd=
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

    // Numeric type & default type A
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
    const query = dns.buildQuery('example.com', 1, 0);
    const b64 = doh.encodeDnsBase64Url(query);

    const cases = [
      [new Request('https://doh.example/dns-query', { method: 'PUT' }), {}, 405, 'METHOD_NOT_ALLOWED'],
      [new Request(`https://doh.example/dns-query?dns=${b64}`, { headers: { Accept: 'text/html' } }), {}, 406, 'NOT_ACCEPTABLE'],
      [new Request(`https://doh.example/dns-query?dns=${b64}`, { headers: { Accept: 'application/dns-message;q=0' } }), {}, 406, 'NOT_ACCEPTABLE'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: query }), {}, 415, 'UNSUPPORTED_MEDIA_TYPE'],
      [new Request('https://doh.example/dns-query?extra=1', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: query }), {}, 400, 'INVALID_PARAMETER'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: query }), { maxQueryBytes: 10 }, 413, 'PAYLOAD_TOO_LARGE'],
      [new Request(`https://doh.example/dns-query?dns=${b64}`), { maxQueryBytes: 10 }, 414, 'URI_TOO_LONG'],
      [new Request('https://doh.example/dns-query'), {}, 400, 'INVALID_PARAMETER'],
      [new Request(`https://doh.example/dns-query?dns=${b64}&dns=${b64}`), {}, 400, 'DUPLICATE_PARAMETER'],
      [new Request(`https://doh.example/dns-query?dns=${b64}&foo=bar`), {}, 400, 'INVALID_PARAMETER'],
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: new Uint8Array(5) }), {}, 400, 'INVALID_DNS_QUERY'],
      // Response sent as query must fail query validation
      [new Request('https://doh.example/dns-query', { method: 'POST', headers: { 'Content-Type': doh.DNS_MEDIA_TYPE }, body: dns.buildResponse(query) }), {}, 400, 'INVALID_DNS_QUERY'],
      // JSON errors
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
    // Malformed / edge-case DoH requests: AbortSignal, streaming oversize body, media type params, root JSON query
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
      body: query,
    });
    assert.deepEqual((await doh.parseDohRequest(paramCtReq)).wire, query);

    // Regression: Unicode case-folding bypass in DNS-JSON name (U+212A Kelvin Sign) and type (U+0131 dotless ı)
    await assert.rejects(
      () => doh.parseDohRequest(new Request('https://doh.example/resolve?name=%E2%84%AA.example.com'), { allowJson: true }),
      (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_NAME',
    );
    await assert.rejects(
      () => doh.parseDohRequest(new Request('https://doh.example/resolve?name=example.com&type=s%C4%B1g'), { allowJson: true }),
      (err) => err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_TYPE',
    );

    // Regression: POST stream error must release body reader lock (both with and without AbortSignal)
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

  it('createDohResponse and finalizeResponse align envelope, handle DNSSEC on question rewrite, and enforce limits', async () => {
    const clientQueryWire = dns.buildQuery('client.example', 'A', 0x5555, { flags: dns.FLAGS.RD | dns.FLAGS.CD });
    const clientQuery = dns.parseMessage(clientQueryWire);

    const aSig = makeRrsig(dns.TYPES.A);
    const upstreamResp = dns.parseMessage(
      Uint8Array.from(
        wire({
          id: 0x9999,
          flags: 0x80a0, // QR | RA | AD (RD=0, CD=0)
          qname: 'upstream.example', // differed!
          qtype: 1,
          answers: [wireRecord(1, [203, 0, 113, 1], wireName('upstream.example')), wireRecord(46, aSig, wireName('upstream.example'))],
        }),
      ),
    );

    const finalized = doh.finalizeResponse(upstreamResp, clientQuery, clientQueryWire);
    const parsedFinal = dns.parseMessage(finalized);
    assert.equal(parsedFinal.id, 0x5555);
    assert.equal(parsedFinal.questions[0].name, 'client.example');
    assert.equal(parsedFinal.flags & dns.FLAGS.RD, dns.FLAGS.RD);
    assert.equal(parsedFinal.flags & dns.FLAGS.CD, dns.FLAGS.CD);
    // Question differed -> AD cleared and RRSIG stripped!
    assert.equal(parsedFinal.flags & dns.FLAGS.AD, 0);
    assert.equal(parsedFinal.answers.filter((r) => r.rtype === 46).length, 0);

    // Size limit enforcement
    assert.throws(
      () => doh.finalizeResponse(upstreamResp, clientQuery, clientQueryWire, { maxResponseBytes: finalized.byteLength - 1 }),
      RangeError,
    );

    // Wire response
    const wireRes = doh.createDohResponse(finalized, { cacheControl: 'max-age=60' });
    assert.equal(wireRes.status, 200);
    assert.equal(wireRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
    assert.equal(wireRes.headers.get('Cache-Control'), 'max-age=60');
    assert.deepEqual(new Uint8Array(await wireRes.arrayBuffer()), finalized);

    // JSON response
    const jsonRes = doh.createDohResponse(finalized, { format: 'json' });
    assert.equal(jsonRes.headers.get('Content-Type'), doh.DNS_JSON_MEDIA_TYPE);
    assert.equal(jsonRes.headers.get('Cache-Control'), 'no-store');
    const body = await jsonRes.json();
    assert.equal(body.Status, 0);
    assert.equal(body.Question[0].name, 'client.example');
    assert.equal(body.Answer[0].data, '203.0.113.1');

    // When question matches and no RRsets invalidated, finalizeResponse preserves AD and RRSIGs;
    // when invalidateRrsets is provided, it clears AD and strips only matching RRSIGs.
    const aaaaSig = makeRrsig(dns.TYPES.AAAA);
    const matchingUpstream = dns.parseMessage(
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
    const preserved = dns.parseMessage(doh.finalizeResponse(matchingUpstream, clientQuery, clientQueryWire));
    assert.equal(preserved.flags & dns.FLAGS.AD, dns.FLAGS.AD);
    assert.equal(preserved.answers.filter((r) => r.rtype === 46).length, 2);
    assert.equal(preserved.additional.length, 0); // TSIG stripped by default
    assert.throws(() =>
      doh.finalizeResponse(matchingUpstream, clientQuery, clientQueryWire, {
        stripMessageAuthentication: false,
      }),
    );

    const selective = dns.parseMessage(
      doh.finalizeResponse(matchingUpstream, clientQuery, clientQueryWire, {
        invalidateRrsets: [{ name: 'CLIENT.EXAMPLE.', rtype: 1, class: 1 }],
      }),
    );
    assert.equal(selective.flags & dns.FLAGS.AD, 0);
    const remaining = selective.answers.filter((r) => r.rtype === 46);
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].rdata.Rrsig.type_covered, 'AAAA');
    assert.equal(typeof doh.toDnsJson(finalized).Status, 'number');
  });
});

describe('@superdoh/dns/tcp (RFC 1035 framing)', () => {
  it('frames and unframes messages and rejects invalid lengths', () => {
    const q = dns.buildQuery('tcp.example', 'A', 0x2222);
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
    const m1 = dns.buildQuery('one.example', 1, 1);
    const m2 = dns.buildQuery('two.example', 28, 2);
    const m3 = dns.buildQuery('three.example', 65, 3);
    const f1 = tcp.frameTcpMessage(m1);
    const f2 = tcp.frameTcpMessage(m2);
    const f3 = tcp.frameTcpMessage(m3);

    // 1-byte chunks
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

    // Multi-frame coalescing + trailing partial + mutation isolation
    const partHead = f3.slice(0, 5);
    const coalesced = new Uint8Array(f1.length + f2.length + partHead.length);
    coalesced.set(f1, 0);
    coalesced.set(f2, f1.length);
    coalesced.set(partHead, f1.length + f2.length);

    const batch1 = framer.push(coalesced);
    assert.equal(batch1.length, 2);
    assert.equal(framer.bufferedBytes, 5);
    coalesced.fill(0xff); // mutate caller buffer; framer must not be affected
    const batch2 = framer.push(f3.slice(5));
    assert.equal(batch2.length, 1);
    assert.deepEqual(batch2[0], m3);
    assert.equal(framer.bufferedBytes, 0);

    // reset()
    framer.push(f1.slice(0, 4));
    assert.equal(framer.bufferedBytes, 4);
    framer.reset();
    assert.equal(framer.bufferedBytes, 0);

    // Limit rejection
    const limited = tcp.createTcpFramer({ maxMessageBytes: 20, maxBufferBytes: 32 });
    assert.throws(() => limited.push(f3), RangeError); // exceeds maxMessageBytes
    const limitedBuf = tcp.createTcpFramer({ maxMessageBytes: 64, maxBufferBytes: 70 });
    assert.throws(() => limitedBuf.push(new Uint8Array(71)), RangeError); // exceeds maxBufferBytes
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

    // Base64url and Uint8Array inputs produce identical result
    const cfEchUrl = cfEchB64.replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const fromUrl = ech.parseEchConfigList(cfEchUrl);
    const fromBytes = ech.parseEchConfigList(parsed.bytes);
    assert.equal(fromUrl.base64, cfEchB64);
    assert.equal(fromBytes.base64, cfEchB64);
    assert.deepEqual(fromBytes.configs[0].publicName, 'cloudflare-ech.com');
  });

  it('preserves unknown ECH versions losslessly and throws typed EchConfigError on invalid inputs', () => {
    // List length = 8: version 0xfe0e (unknown) + length 4 + contents [1,2,3,4]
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
    // Malformed draft-18 config: X25519 key of length 31 (must be 32)
    const badKeyContents = [
      1, // config_id
      0x00, 0x20, // kem_id X25519
      0x00, 31, ...Array(31).fill(0x11), // wrong key len
      0x00, 4, 0x00, 0x01, 0x00, 0x01, // cipher suite
      64, // max_name_len
      11, ...Buffer.from('example.com'),
      0x00, 0x00, // extensions
    ];
    const badKeyCfg = [...u16(0xfe0d), ...u16(badKeyContents.length), ...badKeyContents];
    assert.throws(
      () => ech.parseEchConfigList(new Uint8Array([...u16(badKeyCfg.length), ...badKeyCfg])),
      (err) => err instanceof ech.EchConfigError && err.code === 'MALFORMED',
    );

    // Malformed draft-18 config: IPv4 literal public_name and duplicate extensions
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
    // Valid draft-18 config with non-empty extension parses cleanly
    const validWithExt = ech.parseEchConfigList(makeCfg('ech.example', [0x00, 0x05, 0x00, 0x02, 0xaa, 0xbb]));
    assert.equal(validWithExt.configs[0].extensions.length, 1);
    assert.equal(validWithExt.configs[0].extensions[0].type, 5);
    assert.deepEqual(Array.from(validWithExt.configs[0].extensions[0].data), [0xaa, 0xbb]);
  });

  it('getHttpsEch, setHttpsEch, extractHttpsEch, and applyHttpsEch work with DNSSEC invalidation', () => {
    const cfRaw = Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64');
    const cfMsg = dns.parseMessage(cfRaw);
    const extractedStrings = ech.extractHttpsEch(cfMsg, { name: 'CLOUDFLARE-ECH.COM.' });
    assert.equal(extractedStrings.length, 1);
    const extractedParsed = ech.extractHttpsEch(cfMsg, { parse: true });
    assert.equal(extractedParsed.length, 1);
    assert.equal(extractedParsed[0].configs[0].publicName, 'cloudflare-ech.com');

    const cfEch = extractedStrings[0];

    // getHttpsEch / setHttpsEch on AliasMode vs ServiceMode
    const aliasRec = rr(65, { Https: { priority: 0, target: 'alias.example', params: [] } });
    assert.equal(ech.getHttpsEch(aliasRec), undefined);
    assert.throws(() => ech.setHttpsEch(aliasRec, cfEch), TypeError);

    const svcRec = rr(65, { Https: { priority: 1, target: '.', params: [] } }, 'app.example');
    ech.setHttpsEch(svcRec, cfEch);
    assert.equal(ech.getHttpsEch(svcRec), cfEch);

    // applyHttpsEch skips AliasMode and records matching name/predicate, and is idempotent
    const msg = baseMsg({
      answers: [
        aliasRec,
        rr(65, { Https: { priority: 1, target: '.', params: [] } }, 'app.example'),
        rr(65, { Https: { priority: 2, target: 'b.example', params: [] } }, 'other.example'),
      ],
    });
    const res1 = ech.applyHttpsEch(msg, cfEch, { name: 'APP.EXAMPLE.' });
    assert.equal(res1.changed, 1);
    assert.deepEqual(res1.invalidatedRrsets, [{ name: 'app.example', rtype: 65, class: 1 }]);
    assert.equal(ech.getHttpsEch(msg.answers[1]), cfEch);
    assert.equal(ech.getHttpsEch(msg.answers[2]), undefined);

    // Re-applying identical ECH causes 0 changes and 0 invalidations
    const res2 = ech.applyHttpsEch(msg, cfEch, { name: 'app.example' });
    assert.equal(res2.changed, 0);
    assert.deepEqual(res2.invalidatedRrsets, []);

    // Predicate filtering
    const res3 = ech.applyHttpsEch(msg, cfEch, {
      predicate: (r) => r.rdata.Https.priority === 2,
    });
    assert.equal(res3.changed, 1);
    assert.equal(ech.getHttpsEch(msg.answers[2]), cfEch);
  });

  it('supports native WASM wire-to-wire APIs (prepareQueryWire, StreamTarget, buildIpResponse, buildErrorResponse, inspectHttpsWire, rewriteHttpsEchWire)', async () => {
    // 1. parseIpBytes + isPublicIp (including IPv6 embedded IPv4)
    assert.deepEqual(Array.from(dns.parseIpBytes('8.8.8.8')), [8, 8, 8, 8]);
    assert.equal(dns.parseIpBytes('64:ff9b::8.8.8.8').byteLength, 16);
    assert.equal(dns.parseIpBytes('not-an-ip'), null);
    assert.equal(dns.isPublicIp('203.0.114.9'), true);
    assert.equal(dns.isPublicIp('100.64.0.1'), false);
    assert.equal(dns.isPublicIp('fe80::1'), false);

    // 2. prepareQueryWire + native domain::base::StreamTarget TCP framing
    const q = dns.buildQuery('stream.example.com', 'A', 0x3131);
    const prep = dns.prepareQueryWire(q, { clientIp: '203.0.114.99' });
    const prepTcp = dns.prepareQueryWire(q, { clientIp: '203.0.114.99', tcpFramed: true });
    assert.equal(prepTcp.byteLength, prep.byteLength + 2);
    assert.deepEqual(tcp.unframeTcpMessage(prepTcp), prep);
    assert.deepEqual(dns.getEcs(dns.parseMessage(prep)), {
      address: '203.0.114.0',
      source_prefix: 24,
      scope_prefix: 0,
    });

    // 3. buildIpResponse StaticCompressor owner-name pointer compression + buildErrorResponse + padMessageWire
    const ipResp = dns.buildIpResponse(q, ['1.1.1.1', new Uint8Array([8, 8, 8, 8])], { ttl: 120 });
    assert.deepEqual(
      dns.extractIps(ipResp).map((x) => x.address),
      ['1.1.1.1', '8.8.8.8'],
    );
    const padded = dns.padMessageWire(ipResp, 468);
    assert.equal(padded.byteLength % 468, 0);

    const errResp = dns.buildErrorResponse(prep, { rcode: 2, edeCode: 17, edeText: 'Filtered' });
    const parsedErr = dns.parseMessage(errResp);
    assert.equal(dns.getRcode(parsedErr), 2);
    assert.deepEqual(dns.getEde(parsedErr), { code: 17, text: 'Filtered' });

    // 4. parseDohRequest negotiateResponseFormat + randomizeJsonId + readDohResponse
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

    // 5. inspectHttpsWire + rewriteHttpsEchWire
    const cfEch = extractRealCloudflareEchBase64();
    const hQuery = dns.buildQuery('https.example.com', 'HTTPS', 0x6565);
    const emptyNoerror = dns.buildIpResponse(hQuery, [], { rtype: 'A', rcode: 0 });
    const rewritten = ech.rewriteHttpsEchWire(emptyNoerror, hQuery, cfEch, {
      alpn: ['h2', 'h3'],
    });
    assert.equal(rewritten.changed, true);
    assert.equal(rewritten.status, 'built');
    const summary = ech.inspectHttpsWire(rewritten.wire);
    assert.equal(summary.serviceModeCount, 1);
    assert.deepEqual(summary.alpn, ['h2', 'h3']);
    assert.deepEqual(summary.echConfigs, [cfEch]);
  });
});
