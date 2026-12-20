import assert from 'node:assert/strict';
import net from 'node:net';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as ech from '@superdoh/dns/ech';
import * as tcp from '@superdoh/dns/tcp';

import {
  MfResponse,
  closeTcpServer,
  dnsWireResponse,
  makeARecords,
  makeAaaaRecords,
  makeDnsAnswerWire,
  makeServiceHttpsRecord,
  postDohWire,
  setupWorkerSuite,
  sleep,
  trackTcpServer,
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite();

describe('worker-meta: Meta Multi-Region ECS, Sliding-Window Limit, Role Carriers, Pipeline & Custom Upstream', () => {
  it('optimizes Meta via JP-IIJ + KR-KT + HK-HKT + US-SJC v4Only role-carrier ECS (pure region-order deduplication without 57.144.0.0/14 reordering, >6 custom sliding-window concurrency & optional preferredDomains.meta)', async () => {
    // 1. Default Meta multi-region ECS
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
      const metaEcsCalls = [];
      let metaInFlight = 0;
      let maxMetaInFlight = 0;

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
      assert.deepEqual(
        metaEcsCalls.slice().sort(),
        [
          `168.126.63.0:${dns.TYPES.A}`,
          `208.67.222.0:${dns.TYPES.A}`,
          `210.130.1.0:${dns.TYPES.A}`,
          `218.102.0.0:${dns.TYPES.A}`,
        ],
      );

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
    });

    // 2. Optional config.preferredDomains.meta slot routes Meta IP optimization via preferred domain
    await suite.withSpyMiniflare({ configMode: 'meta-preferred' }, async (mf, ctrl) => {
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

    // 3. Custom metaEcsGroups > META_MAX_CONCURRENT (10 v4Only regions = 10 tasks) uses p-limit(6) sliding window
    await suite.withSpyMiniflare({ configMode: 'meta-many-ecs' }, async (mf, ctrl) => {
      const seenTasks = [];
      const completedAtQueuedTaskStart = [];
      let completedCount = 0;
      let inFlight = 0;
      let maxInFlight = 0;
      let releaseFirstTask;
      const firstTaskGate = new Promise((resolve) => {
        releaseFirstTask = resolve;
      });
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
              completedAtQueuedTaskStart.push(completedCount);
              releaseFirstTask();
            }
            if (ecsAddr === '210.130.1.0') {
              await Promise.race([firstTaskGate, sleep(500)]);
            } else {
              await sleep(5);
            }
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
      assert.equal(completedAtQueuedTaskStart.length, 4);
      assert.ok(
        completedAtQueuedTaskStart.every((c) => c >= 1 && c <= 6),
        `Queued tasks 7-10 must wait for a sliding-window slot (saw ${JSON.stringify(completedAtQueuedTaskStart)})`,
      );
      assert.ok(
        completedAtQueuedTaskStart[0] < 6,
        `p-limit sliding window should launch task 7 before all 6 initial tasks finish (saw ${JSON.stringify(completedAtQueuedTaskStart)})`,
      );
    });
  });

  it('routes Meta domains via 4 healthy role carriers + FNA with JP/KR-first v4Only ECS and defensive fallbacks', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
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

      const role1Upstream = upstreamQueries
        .filter((q) => q.startsWith('z-p42-instagram.c10r.instagram.com:'))
        .sort();
      assert.deepEqual(
        role1Upstream,
        [
          `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:210.130.1.0`,
          `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:168.126.63.0`,
          `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:218.102.0.0`,
          `z-p42-instagram.c10r.instagram.com:${dns.TYPES.A}:208.67.222.0`,
        ].sort(),
      );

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

      const role2Upstream = upstreamQueries
        .filter((q) => q.startsWith('star-mini.c10r.facebook.com:'))
        .sort();
      assert.deepEqual(
        role2Upstream,
        [
          `star-mini.c10r.facebook.com:${dns.TYPES.A}:210.130.1.0`,
          `star-mini.c10r.facebook.com:${dns.TYPES.A}:168.126.63.0`,
          `star-mini.c10r.facebook.com:${dns.TYPES.A}:218.102.0.0`,
          `star-mini.c10r.facebook.com:${dns.TYPES.A}:208.67.222.0`,
        ].sort(),
      );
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

      const role3Upstream = upstreamQueries
        .filter((q) => q.startsWith('video.xx.fbcdn.net:'))
        .sort();
      assert.deepEqual(
        role3Upstream,
        [
          `video.xx.fbcdn.net:${dns.TYPES.A}:210.130.1.0`,
          `video.xx.fbcdn.net:${dns.TYPES.A}:168.126.63.0`,
        ].sort(),
      );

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
      await suite.withSpyMiniflare({}, async (freshMf, freshCtrl) => {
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
      await suite.withSpyMiniflare({ configMode: 'meta-hk-us-only' }, async (defMf, defCtrl) => {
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
    await suite.withSpyMiniflare({ configMode: 'meta-pipeline' }, async (mf) => {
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

    const tcpServerClean = trackTcpServer(
      net.createServer((sock) => {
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
      }),
    );

    await new Promise((r) => tcpServerClean.listen(0, '127.0.0.1', r));
    try {
      const port = tcpServerClean.address().port;
      await suite.withSpyMiniflare(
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
      await suite.withSpyMiniflare(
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
      await closeTcpServer(tcpServerClean);
    }
  });

  it('respects custom HTTPS PRIMARY_UPSTREAM without bypassing it', async () => {
    // Custom HTTPS PRIMARY_UPSTREAM (without META_UPSTREAM) must NOT touch 8.8.8.8:853
    await suite.withSpyMiniflare(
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
});
