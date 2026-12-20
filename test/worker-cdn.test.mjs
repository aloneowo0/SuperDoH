import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';

import {
  CF_ECH_BASE64,
  ENTRANCE,
  MfResponse,
  VRC_ECH_BASE64,
  dnsWireResponse,
  makeARecords,
  makeAaaaRecords,
  makeCfEchHttpsWire,
  makeDnsAnswerWire,
  makeRrsigRdata,
  makeServiceHttpsRecord,
  postDohWire,
  setupWorkerSuite,
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite();

describe('worker-cdn: Preferred Domains (cf/cft/vrc), Dual-Stack Preservation & Forced CF/VRC Rules', () => {
  it('optimizes cf/cft/vrc preferred domains (dual-stack vs v4Only, /0 opt-out, CompiledCidrs filter, 3m-30m TTL, Stage-1 fallback, L2 AddressSet roundtrip)', async () => {
    await suite.withSpyMiniflare({ withPeer: true }, async (mf, ctrl) => {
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

  it('preserves full dual-stack and default h3/h2 ALPN for public CN IPv4 CF-Connecting-IP clients without IPv4-based downgrades', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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
      assert.deepEqual(
        [...igEcsQueries].sort(),
        [
          `210.130.1.0:${dns.TYPES.A}`,
          `168.126.63.0:${dns.TYPES.A}`,
          `218.102.0.0:${dns.TYPES.A}`,
          `208.67.222.0:${dns.TYPES.A}`,
        ].sort(),
      );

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

  it('routes newly added forced CF/VRC domains with 0 Stage-1 queries & ECH while never capturing companion/blacklisted domains', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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

  it('passes through Cloudflare tunnel/WARP infra domains untouched while optimizing *.cfargotunnel.com, and deterministically rotates multi-IP preferred pools', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
      const poolV4 = ['104.18.33.1', '104.18.33.2', '104.18.33.3', '104.18.33.4'];
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'cloudflare.182682.xyz') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, poolV4, 300)));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        }

        // CF non-Web tunnel & WARP infra domains (return CF IPs to prove they are NOT rewritten!)
        if (
          q.name === 'argotunnel.com' ||
          q.name === 'region1.v2.argotunnel.com' ||
          q.name === 'cftunnel.com' ||
          q.name === 'engage.cloudflareclient.com'
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['198.41.192.7'], 123)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 234,
              alpn: ['h2'],
              ipv4hint: ['198.41.192.7'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        // Regular CF sites and *.cfargotunnel.com CNAME targets MUST still be optimized
        if (
          q.name === 'site.cfargotunnel.com' ||
          q.name.startsWith('rot-')
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.1.1'], 120)));
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord(q.name, {
              ttl: 120,
              alpn: ['h3', 'h2'],
              ipv4hint: ['104.16.1.1'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        return new MfResponse(`unexpected ${q.name}:${q.rtype}`, { status: 500 });
      });

      // 1. Passthrough infrastructure domains retain upstream CF IP & original TTL, zero ECH injection
      for (const host of [
        'argotunnel.com',
        'region1.v2.argotunnel.com',
        'cftunnel.com',
        'engage.cloudflareclient.com',
      ]) {
        const aRes = await postDohWire(mf, dns.query(host, 'A', { id: 0x9401 }), {
          cf: { country: 'CN' },
        });
        const aMsg = dns.parse(new Uint8Array(await aRes.arrayBuffer()));
        assert.deepEqual(
          aMsg.answers.map((a) => ({ addr: a.rdata.A.addr, ttl: a.ttl })),
          [{ addr: '198.41.192.7', ttl: 123 }],
          `${host} A must pass through untouched`,
        );

        const hRes = await postDohWire(mf, dns.query(host, 'HTTPS', { id: 0x9402 }), {
          cf: { country: 'CN' },
        });
        const hWire = new Uint8Array(await hRes.arrayBuffer());
        const hMsg = dns.parse(hWire);
        const hSummary = ech.inspectHttps(hWire);
        assert.equal(hMsg.answers[0].ttl, 234, `${host} HTTPS TTL must remain untouched`);
        assert.deepEqual(hSummary.echConfigs, [], `${host} HTTPS must not inject ECH`);
        assert.deepEqual(
          hSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
          ['198.41.192.7'],
        );
      }

      // 2. *.cfargotunnel.com is still optimized normally with preferred pool + CF ECH
      const cfaRes = await postDohWire(mf, dns.query('site.cfargotunnel.com', 'HTTPS', { id: 0x9403 }), {
        cf: { country: 'CN' },
      });
      const cfaSummary = ech.inspectHttps(new Uint8Array(await cfaRes.arrayBuffer()));
      assert.deepEqual(cfaSummary.echConfigs, [CF_ECH_BASE64]);
      const cfaHints = cfaSummary.ipv4Hints.map((b) => Array.from(b).join('.'));
      assert.equal(cfaHints.length, poolV4.length);
      assert.deepEqual(new Set(cfaHints), new Set(poolV4));

      // 3. Multi-IP preferred pool rotation:
      //    - Same domain concurrent A and HTTPS(65) receive identical IP ordering
      const [rotA, rotH] = await Promise.all([
        postDohWire(mf, dns.query('rot-alpha.example', 'A', { id: 0x9410 }), {
          cf: { country: 'CN' },
        }),
        postDohWire(mf, dns.query('rot-alpha.example', 'HTTPS', { id: 0x9411 }), {
          cf: { country: 'CN' },
        }),
      ]);
      const alphaA0 = dns.parse(new Uint8Array(await rotA.arrayBuffer())).answers.map((a) => a.rdata.A.addr);
      const alphaH0 = ech.inspectHttps(new Uint8Array(await rotH.arrayBuffer())).ipv4Hints.map((b) =>
        Array.from(b).join('.'),
      );
      assert.deepEqual(alphaA0, alphaH0, 'Concurrent A and HTTPS(65) for the same domain must share identical IP order');

      //    - Different subdomains distribute across pool IPs
      const firstIps = new Set();
      for (let i = 0; i < 16; i++) {
        const res = await postDohWire(mf, dns.query(`rot-${i}.example`, 'A', { id: 0x9420 + i }), {
          cf: { country: 'CN' },
        });
        const ips = dns.parse(new Uint8Array(await res.arrayBuffer())).answers.map((a) => a.rdata.A.addr);
        firstIps.add(ips[0]);
      }
      assert.ok(firstIps.size >= 2, `Different domains should spread across pool IPs (got ${[...firstIps].join(',')})`);

      //    - Advancing clock by +10s shifts the rotation left by 1 slot deterministically
      await mf.dispatchFetch('https://superdoh.test/__spy_clock__', {
        method: 'POST',
        body: JSON.stringify({ offsetMs: 10_000 }),
      });
      const rotAAfter = await postDohWire(mf, dns.query('rot-alpha.example', 'A', { id: 0x9440 }), {
        cf: { country: 'CN' },
      });
      const alphaA1 = dns.parse(new Uint8Array(await rotAAfter.arrayBuffer())).answers.map((a) => a.rdata.A.addr);
      assert.deepEqual(alphaA1, [...alphaA0.slice(1), alphaA0[0]], 'Pool order must rotate left by 1 after +10s');
    });
  });
});
