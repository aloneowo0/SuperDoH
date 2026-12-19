import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';

import {
  ENTRANCE,
  MfResponse,
  PUBLIC_DIR,
  dnsWireResponse,
  getDohWire,
  makeARecords,
  makeDnsAnswerWire,
  postDohWire,
  setupWorkerSuite,
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite({ withProd: true });

describe('worker-entrance: Static Camouflage, Entrance Fail-Closed, Local NXDOMAIN & Protocol Errors', () => {
  it('serves static assets (/, /robots.txt, /style.css, /favicon.svg, /favicon.ico) directly with 0 Worker invocations', async () => {
    const mfProd = suite.getProdMf();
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
    await suite.withSpyMiniflare({ withAssets: true }, async (mf) => {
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

  it('defaults to /dns-query when ENTRANCE is unset or blank, hides /dns-query on custom ENTRANCE, and fails closed to 404.html on invalid ENTRANCE', async () => {
    const expected404 = new Uint8Array(fs.readFileSync(path.join(PUBLIC_DIR, '404.html')));
    const qWire = dns.query('entrance-check.example', 'A', { id: 0x1001 });
    let outboundCalls = 0;
    const okAnswerOutbound = async (req) => {
      outboundCalls++;
      const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
      return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'])));
    };
    const rejectOutbound = async () => {
      outboundCalls++;
      return new MfResponse('unexpected outbound', { status: 500 });
    };

    // 1. Unset / empty / whitespace-only ENTRANCE defaults to /dns-query; other paths return 404.html
    for (const defaultEntrance of [undefined, '', '   ']) {
      const bindings = defaultEntrance === undefined ? {} : { ENTRANCE: defaultEntrance };
      await suite.withProdMiniflare(bindings, okAnswerOutbound, async (mf) => {
        const okRes = await postDohWire(mf, qWire, { entrance: '/dns-query' });
        assert.equal(okRes.status, 200, `Expected 200 on /dns-query for ENTRANCE=${String(defaultEntrance)}`);
        const ans = dns.parse(new Uint8Array(await okRes.arrayBuffer()));
        assert.equal(ans.answers[0].rdata.A.addr, '93.184.216.34');

        for (const otherPath of ['/aloneowo', '/health', '/bad']) {
          const res = await mf.dispatchFetch(`https://superdoh.test${otherPath}`, {
            method: 'POST',
            headers: { 'Content-Type': doh.DNS_MEDIA_TYPE },
            body: qWire,
          });
          assert.equal(res.status, 404, `Expected 404 for ${otherPath} with ENTRANCE=${String(defaultEntrance)}`);
          assert.deepEqual(new Uint8Array(await res.arrayBuffer()), expected404);
        }
      });
    }

    // 2. Non-empty invalid ENTRANCE fails closed on ALL dynamic paths including /dns-query
    const outboundBeforeBad = outboundCalls;
    for (const badEntrance of ['/', '//foo', '../bad', '/../secret', '/secret/../doh', 'a/../b', '/./doh', './x', 'a?x=1', '/doh?x=1', 'a#b', 'a//b', 'bad path', '/bad path']) {
      await suite.withProdMiniflare({ ENTRANCE: badEntrance }, rejectOutbound, async (mf) => {
        for (const probePath of ['/dns-query', '/aloneowo', '/health', '/bad']) {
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
    assert.equal(outboundCalls, outboundBeforeBad);

    // 3. Valid custom ENTRANCE variants serve DoH at normalized path and hide /dns-query with 404.html
    for (const [rawEntrance, mountedPath] of [
      ['/custom-secret', '/custom-secret'],
      ['custom-path/v2', '/custom-path/v2'],
      ['s3cr3t', '/s3cr3t'],
      ['/s3cr3t/', '/s3cr3t'],
    ]) {
      await suite.withProdMiniflare({ ENTRANCE: rawEntrance }, okAnswerOutbound, async (mf) => {
        const missingBytes = new Uint8Array(
          await (await mf.dispatchFetch('https://superdoh.test/random-missing-xyz')).arrayBuffer(),
        );
        const okRes = await postDohWire(mf, qWire, { entrance: mountedPath });
        assert.equal(okRes.status, 200);
        const ans = dns.parse(new Uint8Array(await okRes.arrayBuffer()));
        assert.equal(ans.answers[0].rdata.A.addr, '93.184.216.34');

        const defaultHiddenRes = await postDohWire(mf, qWire, { entrance: '/dns-query' });
        assert.equal(defaultHiddenRes.status, 404);
        assert.deepEqual(new Uint8Array(await defaultHiddenRes.arrayBuffer()), missingBytes);

        if (rawEntrance.endsWith('/')) {
          const trailingRes = await postDohWire(mf, qWire, { entrance: rawEntrance });
          assert.equal(trailingRes.status, 404);
          assert.deepEqual(new Uint8Array(await trailingRes.arrayBuffer()), expected404);
        }
      });
    }
  });

  it('removes /health, /<ENTRANCE>/health, ?name= DNS-JSON, and OPTIONS CORS; invalid probes return 404.html byte-for-byte identical to /random-missing', async () => {
    const mfProd = suite.getProdMf();
    let outboundCalls = 0;
    suite.setProdOutbound(async (req) => {
      outboundCalls++;
      const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
      return dnsWireResponse(
        makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'], 240)),
      );
    });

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
    await suite.withSpyMiniflare({ withAssets: true }, async (mf) => {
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

  it('returns local NXDOMAIN (0ms, 0 upstream) for system-reserved, private, and reverse PTR domains, and passes public PTR upstream', async () => {
    const mfProd = suite.getProdMf();
    let outboundCalls = 0;
    suite.setProdOutbound(async (req) => {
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
    });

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
      ['1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa', 'PTR'],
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
    const mfProd = suite.getProdMf();
    let outboundCalls = 0;
    suite.setProdOutbound(async () => {
      outboundCalls++;
      return new MfResponse('unexpected', { status: 500 });
    });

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
});
