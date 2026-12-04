import * as dns from '../dist/entry/index.workerd.js';
import * as doh from '../dist/entry/doh.workerd.js';
import * as ech from '../dist/entry/ech.workerd.js';
import * as tcp from '../dist/tcp.js';

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assertion failed');
}

function makeRrsigRdata(typeCovered) {
  return {
    Rrsig: {
      type_covered: dns.typeName(typeCovered),
      algorithm: 15,
      labels: 2,
      original_ttl: 60,
      expiration: 1900000000,
      inception: 1700000000,
      key_tag: 1234,
      signer_name: 'example',
      signature: btoa('B'.repeat(64)),
    },
  };
}

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);

      // End-to-end DoH pipeline: parseDohRequest -> edit HTTPS/ECH + A record -> finalizeResponse -> createDohResponse
      if (url.pathname === '/dns-query' || url.pathname === '/resolve') {
        const allowJson = url.pathname === '/resolve';
        let parsedReq;
        try {
          parsedReq = await doh.parseDohRequest(request, { allowJson });
        } catch (err) {
          if (err instanceof doh.DohHttpError) {
            return Response.json(
              { error: err.message, code: err.code, format: err.format },
              { status: err.status },
            );
          }
          throw err;
        }

        const q = parsedReq.query.questions[0];
        const injectedEch = request.headers.get('X-Inject-Ech');

        // Build a synthetic signed upstream response (with AD=1 and two RRSIGs)
        const upstream = dns.createMessage({
          id: 0x9999,
          flags: dns.FLAGS.QR | dns.FLAGS.RA | dns.FLAGS.AD,
          questions: [{ ...q }],
          answers: [
            {
              name: q.name,
              rtype: dns.TYPES.A,
              class: 1,
              ttl: 300,
              rdata: { A: { addr: '198.51.100.1' } },
            },
            {
              name: q.name,
              rtype: dns.TYPES.RRSIG,
              class: 1,
              ttl: 300,
              rdata: makeRrsigRdata(dns.TYPES.A),
            },
            {
              name: q.name,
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
            },
            {
              name: q.name,
              rtype: dns.TYPES.RRSIG,
              class: 1,
              ttl: 300,
              rdata: makeRrsigRdata(dns.TYPES.HTTPS),
            },
            {
              name: 'unrelated.example',
              rtype: dns.TYPES.RRSIG,
              class: 1,
              ttl: 300,
              rdata: makeRrsigRdata(dns.TYPES.AAAA),
            },
          ],
        });

        const editor = dns
          .editMessage(upstream)
          .replaceRecords(
            { section: 'answers', name: q.name, rtype: 'A' },
            {
              name: q.name,
              rtype: dns.TYPES.A,
              class: 1,
              ttl: 120,
              rdata: { A: { addr: '203.0.113.42' } },
            },
          )
          .mutate((msg) => {
            const httpsRec = msg.answers.find((r) => r.rtype === dns.TYPES.HTTPS);
            dns.setSvcParam(httpsRec, dns.SVC_PARAMS.ALPN, ['h2', 'h3']);
            dns.setSvcParam(httpsRec, dns.SVC_PARAMS.DOHPATH, '/dns-query{?dns}');
            dns.setSvcParam(httpsRec, dns.SVC_PARAMS.OHTTP, null);
            dns.setSvcParam(httpsRec, dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS, [29, 23]);
            return injectedEch
              ? ech.applyHttpsEch(msg, injectedEch, { name: q.name })
              : [{ name: q.name, rtype: dns.TYPES.HTTPS, class: 1 }];
          })
          .setEdns({ udp_payload_size: 1232 })
          .setEcs({ address: '192.0.2.55', source_prefix: 24 })
          .setCookie({ client: [1, 2, 3, 4, 5, 6, 7, 8] })
          .setTcpKeepalive({ timeout: 300 })
          .setEde({ code: 0, text: 'workerd-ok' });

        // Materialize edited message with invalidation, then finalizeResponse against client query
        const editedWire = editor.toWire();
        const editedMsg = dns.parseMessage(editedWire);
        const finalWire = doh.finalizeResponse(editedMsg, parsedReq.query, parsedReq.wire, {
          maxResponseBytes: 4096,
        });

        return doh.createDohResponse(finalWire, {
          format: parsedReq.format,
          cacheControl: 'max-age=30',
        });
      }

      // Comprehensive offline suite executed natively inside workerd with zero Node.js compat
      if (url.pathname === '/suite' && request.method === 'POST') {
        const { realCaptures, recordFixtures } = await request.json();
        let checks = 0;

        // Verify zero Node.js compat environment
        assert(typeof process === 'undefined', 'process global should not exist under no_nodejs_compat');
        assert(typeof Buffer === 'undefined', 'Buffer global should not exist under no_nodejs_compat');
        checks++;

        // 1. All 38 native RR types
        assert(recordFixtures.length === 38, `expected 38 RR fixtures, got ${recordFixtures.length}`);
        for (const row of recordFixtures) {
          const decoded = dns.decodeRdata(row.rtype, row.bytes);
          const reEncoded = dns.encodeRdata(row.rtype, decoded);
          assert(bytesEqual(reEncoded, row.bytes), `RDATA mismatch for ${row.label}`);
          checks++;
        }

        // 2. All 21 real captures + parseMessage includeDisplay toggle + fast paths
        const captureEntries = Object.entries(realCaptures);
        assert(captureEntries.length === 21, `expected 21 captures, got ${captureEntries.length}`);
        for (const [label, b64] of captureEntries) {
          const raw = base64ToBytes(b64);
          const expectedType = Number(label.split(':').at(-1));

          const v = dns.validateMessage(raw);
          assert(v.valid && v.is_response, `validate failed for ${label}`);

          const parsed = dns.parseMessage(raw);
          assert(parsed.questions[0].rtype === expectedType, `qtype mismatch for ${label}`);
          for (const sec of [parsed.answers, parsed.authority, parsed.additional]) {
            for (const rec of sec) {
              assert(!('data' in rec), `${label}: data must be omitted by default`);
            }
          }

          const withDisplay = dns.parseMessage(raw, { includeDisplay: true });
          for (const sec of [withDisplay.answers, withDisplay.authority, withDisplay.additional]) {
            for (const rec of sec) {
              assert(typeof rec.data === 'string', `${label}: includeDisplay must populate data`);
            }
          }

          const roundtrip = dns.parseMessage(dns.encodeMessage(parsed));
          assert(JSON.stringify(roundtrip) === JSON.stringify(parsed), `roundtrip mismatch for ${label}`);

          const json = dns.toDnsJson(raw);
          assert(json.Question[0].type === expectedType, `toDnsJson mismatch for ${label}`);

          const ips = dns.extractIps(raw);
          const expectedIps = parsed.answers.filter((r) => r.rtype === 1 || r.rtype === 28).length;
          assert(ips.length === expectedIps, `extractIps mismatch for ${label}`);
          checks++;
        }

        // 3. Real Cloudflare ECH parse, extract, apply + DNSSEC invalidation + RFC 8467 padding
        const cfBytes = base64ToBytes(realCaptures['cloudflare-ech.com:65']);
        const cfMsg = dns.parseMessage(cfBytes);
        const extracted = ech.extractHttpsEch(cfMsg, { parse: true });
        assert(extracted.length === 1, 'expected 1 Cloudflare ECH config');
        assert(extracted[0].configs[0].version === 0xfe0d, 'expected draft-18 ECH version');
        assert(extracted[0].configs[0].publicName === 'cloudflare-ech.com', 'unexpected ECH publicName');
        assert(extracted[0].configs[0].publicKey.byteLength === 32, 'expected 32-byte X25519 key');

        const parsedDirect = ech.parseEchConfigList(extracted[0].base64);
        assert(parsedDirect.base64 === extracted[0].base64, 'ECH base64 roundtrip mismatch');

        // Apply ECH to another HTTPS record via DnsEditor and pad to 468-byte block
        const target = dns.createMessage({
          id: 0x3333,
          flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.AD,
          questions: [{ name: 'site.example', rtype: 65, class: 1 }],
          answers: [
            {
              name: 'site.example',
              rtype: 65,
              class: 1,
              ttl: 60,
              rdata: { Https: { priority: 1, target: '.', params: [] } },
            },
            {
              name: 'site.example',
              rtype: 46,
              class: 1,
              ttl: 60,
              rdata: makeRrsigRdata(65),
            },
            {
              name: 'keep.example',
              rtype: 46,
              class: 1,
              ttl: 60,
              rdata: makeRrsigRdata(1),
            },
          ],
        });
        const paddedWire = dns
          .editMessage(target)
          .mutate((m) => ech.applyHttpsEch(m, extracted[0].base64, { name: 'SITE.EXAMPLE.' }))
          .pad(468)
          .encode();
        assert(paddedWire.byteLength % 468 === 0, `expected multiple of 468, got ${paddedWire.byteLength}`);
        const reparsedTarget = dns.parseMessage(paddedWire);
        assert((reparsedTarget.flags & dns.FLAGS.AD) === 0, 'AD must be cleared');
        const sigs = reparsedTarget.answers.filter((r) => r.rtype === 46);
        assert(sigs.length === 1 && sigs[0].name === 'keep.example', 'only invalidated RRSIG should be stripped');
        assert(ech.getHttpsEch(reparsedTarget.answers[0]) === extracted[0].base64, 'ECH not applied');
        checks++;

        // 4. TCP framing / deframing (1-byte chunks + coalescing)
        const q1 = dns.buildQuery('tcp1.example', 'A', 1);
        const q2 = dns.buildQuery('tcp2.example', 'HTTPS', 2);
        const f1 = tcp.frameTcpMessage(q1);
        const f2 = tcp.frameTcpMessage(q2);
        assert(bytesEqual(tcp.unframeTcpMessage(f1), q1), 'unframeTcpMessage mismatch');
        const framer = tcp.createTcpFramer();
        const combined = new Uint8Array(f1.length + f2.length);
        combined.set(f1, 0);
        combined.set(f2, f1.length);
        const out = [];
        for (let i = 0; i < combined.length; i++) {
          out.push(...framer.push(combined.subarray(i, i + 1)));
        }
        assert(out.length === 2 && bytesEqual(out[0], q1) && bytesEqual(out[1], q2), '1-byte TCP deframe failed');
        const coalescedOut = framer.push(combined);
        assert(coalescedOut.length === 2 && bytesEqual(coalescedOut[1], q2), 'coalesced TCP deframe failed');
        checks++;

        // 5. createDohRequest (GET + POST) roundtrip
        const dohPost = doh.createDohRequest('https://workerd.test/dns-query', q2, { method: 'POST' });
        const parsedPost = await doh.parseDohRequest(dohPost);
        assert(bytesEqual(parsedPost.wire, q2), 'workerd POST DoH roundtrip failed');
        const dohGet = doh.createDohRequest('https://workerd.test/dns-query', q2, { method: 'GET' });
        const parsedGet = await doh.parseDohRequest(dohGet);
        assert(bytesEqual(parsedGet.wire, q2), 'workerd GET DoH roundtrip failed');
        checks++;

        // 6. domain 0.13.1 hardening (0-byte TXT, ZONEMD < 12-byte digest, DS SHA-512 code 6)
        let txtRejected = false;
        try { dns.decodeRdata(16, []); } catch { txtRejected = true; }
        assert(txtRejected, 'empty 0-byte TXT must be rejected');
        let zonemdRejected = false;
        try { dns.encodeRdata(63, { Zonemd: { serial: 1, scheme: 1, algo: 1, digest: [1, 2, 3] } }); } catch { zonemdRejected = true; }
        assert(zonemdRejected, 'short ZONEMD digest must be rejected');
        const dsSha512 = [0x30, 0x39, 15, 6, ...Array(64).fill(0x5a)];
        assert(bytesEqual(dns.encodeRdata(43, dns.decodeRdata(43, dsSha512)), dsSha512), 'DS SHA-512 roundtrip failed');
        checks++;

        // 7. Audit regression checks inside workerd (Unknown RDATA, >65535 decode cap, Unicode folding, AD clearing on setEdns/removeEdns)
        for (const [rtype, rdata] of [
          [1, { Unknown: { rtype: 'A', data: '010203' } }],
          [5, { Unknown: { rtype: 'CNAME', data: 'c000' } }],
        ]) {
          let rejected = false;
          try { dns.encodeRdata(rtype, rdata); } catch { rejected = true; }
          assert(rejected, `Unknown RDATA bypass must be rejected for rtype ${rtype}`);
        }
        let oversizedRejected = false;
        try { dns.decodeEde(new Uint8Array(70000)); } catch { oversizedRejected = true; }
        assert(oversizedRejected, 'decodeEde >65535 must be rejected');
        let svcOversizedRejected = false;
        try { dns.decodeSvcParam(4, new Uint8Array(65536)); } catch { svcOversizedRejected = true; }
        assert(svcOversizedRejected, 'decodeSvcParam >65535 must be rejected');
        let unicodeTypeRejected = false;
        try { dns.typeCode('s\u0131g'); } catch { unicodeTypeRejected = true; }
        assert(unicodeTypeRejected, 'Unicode dotless i typeCode must be rejected');
        let kelvinRejected = false;
        try {
          await doh.parseDohRequest(new Request('https://workerd.test/resolve?name=%E2%84%AA.example.com'), { allowJson: true });
        } catch (err) {
          kelvinRejected = err instanceof doh.DohHttpError && err.status === 400 && err.code === 'INVALID_NAME';
        }
        assert(kelvinRejected, 'Kelvin sign DNS-JSON name must be rejected with 400 INVALID_NAME');
        const extAd = dns.createMessage({ flags: dns.FLAGS.QR | dns.FLAGS.RD | dns.FLAGS.AD, questions: [{ name: 'a.example', rtype: 1, class: 1 }] });
        dns.setRcode(extAd, 16, 1232);
        const cleared1 = dns.parseMessage(dns.editMessage(extAd).setEdns({ extended_rcode: 0 }).toWire());
        assert((cleared1.flags & dns.FLAGS.AD) === 0, 'setEdns extended_rcode change must clear AD');
        const cleared2 = dns.parseMessage(dns.editMessage(extAd).removeEdns().toWire());
        assert((cleared2.flags & dns.FLAGS.AD) === 0, 'removeEdns changing rcode must clear AD');
        checks++;

        return Response.json({
          ok: true,
          checks,
          cfEchBase64: extracted[0].base64,
        });
      }

      return new Response('Not found', { status: 404 });
    } catch (error) {
      return Response.json(
        { ok: false, error: error instanceof Error ? `${error.name}: ${error.message}\n${error.stack}` : String(error) },
        { status: 500 },
      );
    }
  },
};
