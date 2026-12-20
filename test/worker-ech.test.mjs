import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';

import {
  ALT_CF_ECH_BASE64,
  ALT_META_ECH_BYTES,
  ALT_VRC_ECH_BASE64,
  CF_ECH_BASE64,
  ENTRANCE,
  MfResponse,
  RAW_META_ECH,
  VRC_ECH_BASE64,
  dnsWireResponse,
  makeARecords,
  makeAaaaRecords,
  makeCfEchHttpsWire,
  makeDnsAnswerWire,
  makeServiceHttpsRecord,
  postDohWire,
  setupWorkerSuite,
  sleep,
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite();

describe('worker-ech: Non-CN Passthrough, CN Classification, CF/Meta/Vercel ECH, SWR & Cold-Start Sync', () => {
  it('passes non-CN requests through with upstream TTLs, routes CN special domains without Stage-1, and classifies unlisted domains via Stage-1 + A fallback', async () => {
    await suite.withSpyMiniflare({ withAssets: true }, async (mf, ctrl) => {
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
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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

    await suite.withSpyMiniflare({ configMode: 'plaintext-fallback' }, async (mf, ctrl) => {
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
    await suite.withSpyMiniflare({ withPeer: true }, async (mf, ctrl) => {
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
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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
    await suite.withSpyMiniflare({ configMode: 'plaintext-fallback' }, async (mf, ctrl) => {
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
    await suite.withSpyMiniflare({ withPeer: true }, async (mf, ctrl) => {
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

  it('classifies cold-start HTTPS(65) directly from ech publicName (0 fallback A queries), falls back lazily if preferredDomain fails, and keeps CF_ALPN=[h3,h2]', async () => {
    const metaPublicEchBase64 = ech.filterEchConfigList(RAW_META_ECH, 'ech-public.atmeta.com').base64;

    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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

  it('negative-caches ECH fetch/probe failures for 20s and preserves stale positive values while throttling SWR retries', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
      let cfEchFetches = 0;
      let cfDown = true;

      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          cfEchFetches++;
          if (cfDown) return new MfResponse('cf ech down', { status: 503 });
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 300));
        }
        if (q.name === 'icook.tw' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 300)));
        }
        if (q.name === 'www.meta.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['157.240.1.35'], 300)));
        }
        if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'], 300)));
        }
        if (q.name === 'worker.vercel.182682.xyz' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.99'], 300)));
        }
        if (
          (q.name === 'star-mini.c10r.facebook.com' ||
            q.name === 'z-p42-instagram.c10r.instagram.com') &&
          q.rtype === dns.TYPES.A
        ) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.1'], 300)));
        }
        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      // 1. Cold-start CF ECH failure -> sets 20s negative cache
      const cfFail1 = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0xc101 }), {
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await cfFail1.arrayBuffer())).rcode, 2);
      const cfFetchesAfterFirst = cfEchFetches;
      assert.ok(cfFetchesAfterFirst >= 1);

      // Repeat within 20s cooldown -> 0 extra fetches, fast SERVFAIL
      const cfCooldownStart = performance.now();
      const cfFail2 = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0xc102 }), {
        cf: { country: 'CN' },
      });
      const cfCooldownElapsed = performance.now() - cfCooldownStart;
      assert.equal(dns.parse(new Uint8Array(await cfFail2.arrayBuffer())).rcode, 2);
      assert.equal(cfEchFetches, cfFetchesAfterFirst, 'CF ECH negative cache must skip upstream fetches during 20s cooldown');
      assert.ok(cfCooldownElapsed < 50, `Expected fast negative-cached SERVFAIL (${cfCooldownElapsed.toFixed(1)}ms)`);

      // 2. Cold-start Meta & Vercel probe failures -> 0 extra probe calls during 20s cooldown
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fail-all' }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fail-all' }),
      });
      const metaFail1 = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc103 }), {
        cf: { country: 'CN' },
      });
      const vrcFail1 = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0xc104 }), {
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await metaFail1.arrayBuffer())).rcode, 2);
      assert.equal(dns.parse(new Uint8Array(await vrcFail1.arrayBuffer())).rcode, 2);
      const statsAfterColdFail = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(statsAfterColdFail.echProbeCalls, 2);

      // Repeat both inside cooldown -> 0 extra probe calls
      const metaFail2 = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc105 }), {
        cf: { country: 'CN' },
      });
      const vrcFail2 = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0xc106 }), {
        cf: { country: 'CN' },
      });
      assert.equal(dns.parse(new Uint8Array(await metaFail2.arrayBuffer())).rcode, 2);
      assert.equal(dns.parse(new Uint8Array(await vrcFail2.arrayBuffer())).rcode, 2);
      const statsDuringCooldown = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(statsDuringCooldown.echProbeCalls, 2, 'Meta/VRC negative cache must block repeated probes inside 20s');

      // 3. Advance clock >20s with upstreams healthy -> recovers and caches positive ECH
      cfDown = false;
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'normal' }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_vrc_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'normal' }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 21_000 }),
      });

      const cfRecovered = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0xc107 }), {
        cf: { country: 'CN' },
      });
      const metaRecovered = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc108 }), {
        cf: { country: 'CN' },
      });
      const vrcRecovered = await postDohWire(mf, dns.query('app.vercel.app', 'HTTPS', { id: 0xc109 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await cfRecovered.arrayBuffer())), [CF_ECH_BASE64]);
      assert.equal(ech.extractHttpsEch(new Uint8Array(await metaRecovered.arrayBuffer())).length, 1);
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await vrcRecovered.arrayBuffer())), [VRC_ECH_BASE64]);

      // 4. Advance clock into SWR stale window (>1h, <12h) with Meta probe failing:
      //    serves stale positive ECH immediately, records negative cooldown, and throttles subsequent retries
      const statsBeforeSwr = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'fail-all' }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 3_700_000 }),
      });
      const metaSwr1 = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc10a }), {
        cf: { country: 'CN' },
      });
      assert.equal(ech.extractHttpsEch(new Uint8Array(await metaSwr1.arrayBuffer())).length, 1, 'SWR must preserve stale positive ECH');
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const statsAfterSwr1 = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(statsAfterSwr1.echProbeCalls, statsBeforeSwr.echProbeCalls + 1, 'First stale hit triggers one background retry');

      // Second stale hit inside 20s negative cooldown -> still serves stale positive, 0 extra background probes
      const metaSwr2 = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc10b }), {
        cf: { country: 'CN' },
      });
      assert.equal(ech.extractHttpsEch(new Uint8Array(await metaSwr2.arrayBuffer())).length, 1, 'SWR must keep serving stale positive ECH');
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const statsAfterSwr2 = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
      assert.equal(statsAfterSwr2.echProbeCalls, statsAfterSwr1.echProbeCalls, 'Failed SWR retry must be throttled for 20s');

      // Advance >20s more with probe healthy -> SWR retry fires again and succeeds
      await mf.dispatchFetch('https://superdoh.test/__spy_meta_mode__', {
        method: 'POST',
        body: JSON.stringify({ mode: 'alt' }),
      });
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 3_721_000 }),
      });
      const metaSwr3 = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc10c }), {
        cf: { country: 'CN' },
      });
      assert.equal(ech.extractHttpsEch(new Uint8Array(await metaSwr3.arrayBuffer())).length, 1);
      await mf.dispatchFetch('https://superdoh.test/__spy_flush__');
      const metaAfterRecover = await postDohWire(mf, dns.query('instagram.com', 'HTTPS', { id: 0xc10d }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        ech.extractHttpsEch(new Uint8Array(await metaAfterRecover.arrayBuffer())),
        [ech.parseEchConfigList(ALT_META_ECH_BYTES).base64],
      );
    });
  });
});
