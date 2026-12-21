import assert from 'node:assert/strict';
import net from 'node:net';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

import * as dns from '@superdoh/dns';
import * as tcp from '@superdoh/dns/tcp';

import {
  MfResponse,
  closeTcpServer,
  dnsWireResponse,
  makeARecords,
  makeDnsAnswerWire,
  makeRrsigRdata,
  makeSoaRecord,
  postDohWire,
  setupWorkerSuite,
  sleep,
  trackTcpServer,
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

describe('worker-transport: Primary/Fallback Race, TCP/DoT Transports, EDNS/ECS, Hygiene & Logging', () => {
  it('enforces primary/fallback 10ms grace window, losing-path abort, and 0ms failover on HTTP 503 / TC=1 / bogon IP / SERVFAIL', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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

    const serverFast = trackTcpServer(
      net.createServer((sock) => {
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
        sock.on('error', () => {});
      }),
    );

    const serverSlow = trackTcpServer(
      net.createServer((sock) => {
        sock.resume();
        sock.on('close', () => {
          slowSocketClosed = true;
          resolveSlowClosed();
        });
        sock.on('error', () => {});
      }),
    );

    await Promise.all([
      new Promise((r) => serverFast.listen(0, '127.0.0.1', r)),
      new Promise((r) => serverSlow.listen(0, '127.0.0.1', r)),
    ]);

    try {
      const portFast = serverFast.address().port;
      const portSlow = serverSlow.address().port;

      await suite.withSpyMiniflare(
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
      await Promise.all([closeTcpServer(serverFast), closeTcpServer(serverSlow)]);
    }

    // Mocked tls:// + dot:// DoT inside workerd
    await suite.withSpyMiniflare({ configMode: 'dot' }, async (mf) => {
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
    await suite.withSpyMiniflare({ withAssets: true }, async (mf, ctrl) => {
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

      // 4. Client without OPT -> no OPT added on wire, anti-HPACK/QPACK Huffman X-Padding aligns to 468B
      const noOptWire = dns.query('no-opt.example', 'A', { id: 0x3404 });
      const resNoOpt = await postDohWire(mf, noOptWire);
      const wireNoOpt = new Uint8Array(await resNoOpt.arrayBuffer());
      assert.equal(dns.edns.get(dns.parse(wireNoOpt)), null);
      const xPad = resNoOpt.headers.get('X-Padding');
      assert.ok(xPad !== null && xPad.length >= 16 && HUFFMAN_PAD_RE.test(xPad));
      assert.equal((wireNoOpt.byteLength + huffmanByteLength(xPad)) % 468, 0);

      const resNoOpt2 = await postDohWire(mf, noOptWire);
      const xPad2 = resNoOpt2.headers.get('X-Padding');
      assert.ok(xPad2 !== null && xPad2.length >= 16 && HUFFMAN_PAD_RE.test(xPad2));
      assert.notEqual(xPad, xPad2, 'Consecutive no-OPT responses must emit distinct random X-Padding');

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
