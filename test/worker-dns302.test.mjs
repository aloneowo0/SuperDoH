import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';

import {
  MfResponse,
  dnsWireResponse,
  getDohWire,
  makeARecords,
  makeDnsAnswerWire,
  postDohWire,
  setupWorkerSuite,
} from './helpers/worker-harness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const huffmanPadCode = esbuild.buildSync({
  entryPoints: [path.resolve(__dirname, '../src/dns/huffman-pad.ts')],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  write: false,
}).outputFiles[0].text;
const { huffmanByteLength } = await import(
  `data:text/javascript;base64,${Buffer.from(huffmanPadCode).toString('base64')}`,
);
const HUFFMAN_PAD_RE = /^[3456789Abdfghlmn]+$/;

const suite = setupWorkerSuite();

function assertRedirect302(
  res,
  expectedWire,
  label,
  expectedPrefix = 'https://223.5.5.5/dns-query?dns=',
) {
  assert.equal(res.status, 302, `${label}: expected HTTP 302`);
  assert.equal(res.headers.get('Cache-Control'), 'private, no-store', `${label}: Cache-Control`);
  assert.equal(res.headers.get('Referrer-Policy'), 'no-referrer', `${label}: Referrer-Policy`);
  assert.equal(res.headers.get('Content-Type'), null, `${label}: no Content-Type on 302`);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), null, `${label}: no CORS header`);
  assert.equal(res.headers.get('X-DoH-Request-ID'), null, `${label}: no debug request ID header`);
  assert.equal(res.headers.get('X-Upstream-Time'), null, `${label}: no timing header`);

  const location = res.headers.get('Location');
  assert.ok(location && location.startsWith(expectedPrefix), `${label}: bad Location ${location}`);
  const xPadding = res.headers.get('X-Padding');
  assert.ok(
    xPadding && xPadding.length >= 16 && HUFFMAN_PAD_RE.test(xPadding),
    `${label}: bad X-Padding ${xPadding}`,
  );
  const huffTotal = huffmanByteLength(location) + huffmanByteLength(xPadding);
  assert.equal(
    huffTotal % 468,
    0,
    `${label}: huffman(Location) (${huffmanByteLength(location)}) + huffman(X-Padding) (${huffmanByteLength(xPadding)}) must be multiple of 468`,
  );
  const dnsParam = new URL(location).searchParams.get('dns');
  assert.ok(dnsParam, `${label}: missing dns query parameter`);
  const decoded = doh.decodeDnsBase64Url(dnsParam);
  assert.deepEqual(decoded, expectedWire, `${label}: decoded wire must match original query byte-for-byte`);
}

describe('worker-dns302: Region-Neutral Extensible Zero-Subrequest HTTP 302 Redirection', () => {
  it('returns 302 to 223.5.5.5 for POST/GET/HEAD CN queries with 0 upstream calls and privacy-clean logs', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
      let outboundCalls = 0;
      ctrl.setOutbound(async () => {
        outboundCalls++;
        return new MfResponse('unexpected outbound', { status: 500 });
      });

      const clientIp = '114.80.10.20';
      const cnOpts = { cf: { country: 'CN' }, headers: { 'CF-Connecting-IP': clientIp } };

      // POST A / AAAA / HTTPS for baidu.com and A for gov.cn
      for (const [domain, qtype, id] of [
        ['www.baidu.com', 'A', 0x6101],
        ['www.baidu.com', 'AAAA', 0x6102],
        ['www.baidu.com', 'HTTPS', 0x6103],
        ['www.gov.cn', 'A', 0x6104],
      ]) {
        const qWire = dns.query(domain, qtype, { id, edns: true });
        const res = await postDohWire(mf, qWire, cnOpts);
        assertRedirect302(res, qWire, `POST ${domain} ${qtype}`);
        assert.equal((await res.arrayBuffer()).byteLength, 0);
      }

      // GET and HEAD ?dns=
      const getWire = dns.query('www.baidu.com', 'A', { id: 0x6105 });
      const getRes = await getDohWire(mf, getWire, cnOpts);
      assertRedirect302(getRes, getWire, 'GET www.baidu.com A');
      assert.equal((await getRes.arrayBuffer()).byteLength, 0);

      const headRes = await getDohWire(mf, getWire, { ...cnOpts, method: 'HEAD' });
      assertRedirect302(headRes, getWire, 'HEAD www.baidu.com A');
      assert.equal((await headRes.arrayBuffer()).byteLength, 0);

      // Short vs long domain Huffman length-hiding padding alignment check (both total 468)
      const shortWire = dns.query('g.cn', 'A', { id: 0x6106 });
      const shortRes = await postDohWire(mf, shortWire, cnOpts);
      assertRedirect302(shortRes, shortWire, 'POST g.cn A');
      assert.equal((await shortRes.arrayBuffer()).byteLength, 0);
      const shortTotal =
        huffmanByteLength(shortRes.headers.get('Location')) +
        huffmanByteLength(shortRes.headers.get('X-Padding'));

      const longWire = dns.query('very-long-subdomain-padding-check-1234567890.baidu.com', 'A', {
        id: 0x6107,
      });
      const longRes = await postDohWire(mf, longWire, cnOpts);
      assertRedirect302(longRes, longWire, 'POST long subdomain A');
      assert.equal((await longRes.arrayBuffer()).byteLength, 0);
      const longTotal =
        huffmanByteLength(longRes.headers.get('Location')) +
        huffmanByteLength(longRes.headers.get('X-Padding'));

      assert.equal(shortTotal, 468, 'short domain huffman(Location) + huffman(X-Padding) must equal 468');
      assert.equal(longTotal, 468, 'long domain huffman(Location) + huffman(X-Padding) must equal 468');
      assert.equal(shortTotal, longTotal, 'short and long domains must have identical Huffman-padded length');

      // Consecutive queries for the exact same domain must emit distinct random X-Padding values
      const dupWire = dns.query('www.baidu.com', 'A', { id: 0x6108 });
      const dupRes1 = await postDohWire(mf, dupWire, cnOpts);
      const dupRes2 = await postDohWire(mf, dupWire, cnOpts);
      assertRedirect302(dupRes1, dupWire, 'POST www.baidu.com repeat 1');
      assertRedirect302(dupRes2, dupWire, 'POST www.baidu.com repeat 2');
      assert.notEqual(
        dupRes1.headers.get('X-Padding'),
        dupRes2.headers.get('X-Padding'),
        'Consecutive 302 responses must emit different random X-Padding values',
      );

      assert.equal(outboundCalls, 0, 'DNS302 redirect must trigger 0 upstream subrequests');

      const { logs } = await (await mf.dispatchFetch('https://superdoh.test/__spy_logs__')).json();
      assert.ok(logs.length >= 6, `Expected structured logs, got ${logs.length}`);
      for (const line of logs) {
        const parsed = JSON.parse(line);
        assert.equal(parsed.region, 'CN');
        assert.equal(parsed.stage, 'redirect');
        assert.equal(parsed.group, 'none');
        assert.equal(parsed.upstream, 'none');
        assert.equal(parsed.rcode, 0);
        assert.equal(line.includes('baidu'), false, 'Log must not leak qname');
        assert.equal(line.includes('gov.cn'), false, 'Log must not leak qname');
        assert.equal(line.includes(clientIp), false, 'Log must not leak client IP');
      }
    });
  });

  it('disables redirection and forwards upstream when DISABLE_GROUPS includes dns302, 302, or all', async () => {
    for (const rawToggle of ['dns302', '302', 'all']) {
      await suite.withSpyMiniflare({ extraBindings: { DISABLE_GROUPS: rawToggle } }, async (mf, ctrl) => {
        let outboundCalls = 0;
        ctrl.setOutbound(async (req) => {
          outboundCalls++;
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['110.242.68.66'], 200)),
          );
        });

        const res = await postDohWire(mf, dns.query('www.baidu.com', 'A', { id: 0x6201 }), {
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200, `Expected 200 for DISABLE_GROUPS=${rawToggle}`);
        assert.equal(res.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
        assert.equal(
          dns.parse(new Uint8Array(await res.arrayBuffer())).answers[0].rdata.A.addr,
          '110.242.68.66',
        );
        assert.ok(outboundCalls >= 1);
      });
    }
  });

  it('never redirects non-CN clients, SPECIAL_DOMAINS (even when all 7 other groups disabled), passthrough, local-reserved, protocol errors, or >512B queries', async () => {
    await suite.withSpyMiniflare(
      { extraBindings: { DISABLE_GROUPS: 'cf,cft,vrc,fastly,meta,google,forced' } },
      async (mf, ctrl) => {
      let outboundCalls = 0;
      ctrl.setOutbound(async (req) => {
        outboundCalls++;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        return dnsWireResponse(
          makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['93.184.216.34'], 180)),
        );
      });

      // 0. Sanity check: dns302 is still enabled when only the other 7 groups are disabled
      const cnWire = dns.query('www.baidu.com', 'A', { id: 0x6300 });
      const cnRes = await postDohWire(mf, cnWire, { cf: { country: 'CN' } });
      assertRedirect302(cnRes, cnWire, 'CN www.baidu.com with other 7 groups disabled');
      assert.equal(outboundCalls, 0);

      // 1. Non-CN client (US) querying CN domains -> 200, never 302
      for (const dom of ['www.baidu.com', 'www.gov.cn']) {
        const res = await postDohWire(mf, dns.query(dom, 'A', { id: 0x6301 }), {
          cf: { country: 'US' },
        });
        assert.equal(res.status, 200, `US client must not get 302 for ${dom}`);
      }

      // 2. SPECIAL_DOMAINS never 302 even when all other 7 optimization groups are disabled (dns302 still active)
      for (const dom of ['dl.google.com', 'www.google.com', 'x.com']) {
        const res = await postDohWire(mf, dns.query(dom, 'A', { id: 0x6302 }), {
          cf: { country: 'CN' },
        });
        assert.equal(res.status, 200, `SPECIAL_DOMAINS entry ${dom} must never 302`);
      }

      // 3. CF_PASSTHROUGH_DOMAINS never 302
      const ptRes = await postDohWire(mf, dns.query('region1.v2.argotunnel.com', 'A', { id: 0x6303 }), {
        cf: { country: 'CN' },
      });
      assert.equal(ptRes.status, 200);

      // 4. Local-reserved never 302 (0 outbound)
      const callsBeforeLocal = outboundCalls;
      const localRes = await postDohWire(mf, dns.query('printer.local', 'A', { id: 0x6304 }), {
        cf: { country: 'CN' },
      });
      assert.equal(localRes.status, 200);
      assert.equal(dns.parse(new Uint8Array(await localRes.arrayBuffer())).rcode, 3);
      assert.equal(outboundCalls, callsBeforeLocal);

      // 5. DNS protocol errors (OPCODE=1, BADVERS) never 302 (0 outbound)
      const op1Wire = dns.query('www.baidu.com', 'A', {
        id: 0x6305,
        flags: (1 << 11) | dns.FLAGS.RD,
      });
      const op1Res = await postDohWire(mf, op1Wire, { cf: { country: 'CN' } });
      assert.equal(op1Res.status, 200);
      assert.equal(dns.parse(new Uint8Array(await op1Res.arrayBuffer())).rcode, 4);

      const bvMsg = dns.rr.createMessage({
        id: 0x6306,
        flags: dns.FLAGS.RD,
        questions: [{ name: 'www.baidu.com', rtype: dns.TYPES.A, class: 1 }],
      });
      dns.edns.set(bvMsg, { udpPayloadSize: 1232, version: 1 });
      const bvRes = await postDohWire(mf, dns.encode(bvMsg), { cf: { country: 'CN' } });
      assert.equal(bvRes.status, 200);
      assert.equal(dns.inspect(new Uint8Array(await bvRes.arrayBuffer())).rcode, 16);
      assert.equal(outboundCalls, callsBeforeLocal);

      // 6. Oversized query (>512B via EDNS padding) for www.baidu.com -> falls back to POST upstream 200
      const bigWire = dns.pad(dns.query('www.baidu.com', 'A', { id: 0x6307, edns: true }), 600);
      assert.ok(bigWire.byteLength > 512, `Expected >512B query, got ${bigWire.byteLength}`);
      const bigRes = await postDohWire(mf, bigWire, { cf: { country: 'CN' } });
      assert.equal(bigRes.status, 200, 'Oversized query must fall back to upstream POST instead of 302');
      assert.equal(bigRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
      assert.ok(outboundCalls > callsBeforeLocal);
    });
  });

  it('redirects non-CN visitors via custom Dns302Rule passed to createWorkerHandler while keeping safety exemptions', async () => {
    const customBundle = (await esbuild.build({
      stdin: {
        contents: `
          export { createWorkerHandler } from './src/index.ts';
          export { DEFAULT_CONFIG, DNS302_RULES } from './src/config.ts';
        `,
        resolveDir: path.resolve(__dirname, '..'),
        loader: 'ts',
      },
      bundle: true,
      format: 'esm',
      platform: 'node',
      write: false,
      plugins: [
        {
          name: 'resolve-runtime-deps',
          setup(build) {
            build.onResolve({ filter: /^cloudflare:sockets$/ }, () => ({
              path: 'cloudflare:sockets',
              namespace: 'stub-sockets',
            }));
            build.onLoad({ filter: /.*/, namespace: 'stub-sockets' }, () => ({
              contents: 'export function connect() { throw new Error("stubbed"); }',
              loader: 'js',
            }));
            build.onResolve({ filter: /^@superdoh\// }, (args) => ({
              path: import.meta.resolve(args.path),
              external: true,
            }));
          },
        },
      ],
    })).outputFiles[0].text;
    const { createWorkerHandler, DEFAULT_CONFIG, DNS302_RULES } = await import(
      `data:text/javascript;base64,${Buffer.from(customBundle).toString('base64')}`,
    );

    const jpTarget = 'https://jp-doh.example/dns-query';
    const handler = createWorkerHandler({
      ...DEFAULT_CONFIG,
      dns302Rules: [
        ...DNS302_RULES,
        {
          countries: ['JP'],
          targetUrl: jpTarget,
          domains: ['jp', '=exact.example.org', '=x.com', '=argotunnel.com'],
        },
      ],
    });

    const originalFetch = globalThis.fetch;
    let upstreamCalls = 0;
    globalThis.fetch = async (input) => {
      upstreamCalls++;
      const req = input instanceof Request ? input : new Request(input);
      const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
      return dnsWireResponse(
        makeDnsAnswerWire(qMsg, makeARecords(qMsg.questions[0].name, ['203.0.113.10'], 120)),
      );
    };

    const makeReq = (wire, country) => {
      const req = new Request('https://superdoh.test/dns-query', {
        method: 'POST',
        headers: {
          'Content-Type': doh.DNS_MEDIA_TYPE,
          Accept: doh.DNS_MEDIA_TYPE,
        },
        body: wire,
      });
      Object.defineProperty(req, 'cf', { value: { country }, configurable: true });
      return req;
    };

    try {
      const jpWire = dns.query('example.co.jp', 'A', { id: 0x6401 });
      const jpRes = await handler.fetch(makeReq(jpWire, 'JP'), {}, { waitUntil() {} });
      assertRedirect302(jpRes, jpWire, 'JP suffix match', `${jpTarget}?dns=`);
      assert.equal((await jpRes.arrayBuffer()).byteLength, 0);

      const exactWire = dns.query('exact.example.org', 'A', { id: 0x6402 });
      const exactRes = await handler.fetch(makeReq(exactWire, 'jp'), {}, { waitUntil() {} });
      assertRedirect302(exactRes, exactWire, 'JP exact match', `${jpTarget}?dns=`);
      assert.equal((await exactRes.arrayBuffer()).byteLength, 0);
      assert.equal(upstreamCalls, 0, 'Custom JP 302 redirects must trigger 0 upstream subrequests');

      // Different country (US) does not match JP rule
      const usRes = await handler.fetch(makeReq(jpWire, 'US'), {}, { waitUntil() {} });
      assert.equal(usRes.status, 200);
      assert.ok(upstreamCalls >= 1);

      // Default CN rule remains active alongside custom rules
      const cnWire = dns.query('www.baidu.com', 'A', { id: 0x6403 });
      const cnRes = await handler.fetch(makeReq(cnWire, 'CN'), {}, { waitUntil() {} });
      assertRedirect302(cnRes, cnWire, 'Default CN rule alongside custom JP rule');

      // Safety exemptions still hold even if a custom rule explicitly lists them
      const specialRes = await handler.fetch(
        makeReq(dns.query('x.com', 'A', { id: 0x6404 }), 'JP'),
        {},
        { waitUntil() {} },
      );
      assert.equal(specialRes.status, 200, 'SPECIAL_DOMAINS must not redirect even on custom JP rule');
      const ptRes = await handler.fetch(
        makeReq(dns.query('argotunnel.com', 'A', { id: 0x6405 }), 'JP'),
        {},
        { waitUntil() {} },
      );
      assert.equal(ptRes.status, 200, 'CF_PASSTHROUGH_DOMAINS must not redirect even on custom JP rule');

      // DISABLE_GROUPS=dns302 disables custom JP rules as well
      const disabledRes = await handler.fetch(
        makeReq(jpWire, 'JP'),
        { DISABLE_GROUPS: 'dns302' },
        { waitUntil() {} },
      );
      assert.equal(disabledRes.status, 200);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
