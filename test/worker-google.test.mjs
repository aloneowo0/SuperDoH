import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as ech from '@superdoh/dns/ech';

import {
  MfResponse,
  dnsWireResponse,
  makeARecords,
  makeAaaaRecords,
  makeDnsAnswerWire,
  makeServiceHttpsRecord,
  postDohWire,
  setupWorkerSuite,
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite();

describe('worker-google: Google Relay/Direct, YouTube Hybrid/GGC, CN_CIDRS & MX/TXT Passthrough', () => {
  it('routes Google Relay, Direct, YouTube Hybrid & GGC, domestic CN_CIDRS passthrough, and non-A/AAAA/HTTPS qtypes (MX/TXT)', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
      let googleHostLookups = 0;

      ctrl.setOutbound(async (req) => {
        const host = new URL(req.url).hostname;
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'instagram.com' && q.rtype === dns.TYPES.MX) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: 'instagram.com',
                rtype: dns.TYPES.MX,
                class: 1,
                ttl: 999,
                rdata: { Mx: { preference: 10, exchange: 'mail.instagram.com' } },
              },
            ]),
          );
        }

        if (q.name === 'x.com' && q.rtype === dns.TYPES.TXT) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, [
              {
                name: 'x.com',
                rtype: dns.TYPES.TXT,
                class: 1,
                ttl: 654,
                rdata: { Txt: ['v=spf1 -all'] },
              },
            ]),
          );
        }

        if (q.name === 'google.spacetime.cc.cd') {
          googleHostLookups++;
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a00:1450:4010:c0a::b5'], 300)),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.100'], 300)));
        }

        // Domestic CN_CIDRS Google nodes
        if (q.name === 'dl.google.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.151.161'], 210)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
        }
        if (q.name === 'www.gstatic.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.150.34'], 210)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
        }
        if (q.name === 'fonts.gstatic.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['202.101.48.98'], 240)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['240e:983:1a04:7::1002'], 240)),
            );
          }
        }
        // Domestic CN_CIDRS YouTube edge passthrough check
        if (q.name === 'cn-edge.youtube.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['180.163.151.161'], 222)));
        }

        // YouTube GGC domains (googlevideo.com, c.youtube.com): must query AAAA WITHOUT ECS
        if (
          q.name === 'rr4---sn-oguelnze.googlevideo.com' ||
          q.name === 'rr3---sn-oguesndl.c.youtube.com'
        ) {
          assert.equal(q.rtype, dns.TYPES.AAAA, `${q.name} must only query upstream AAAA`);
          assert.equal(dns.edns.ecs.get(qMsg), null, `${q.name} must query upstream WITHOUT ECS`);
          if (q.name === 'rr4---sn-oguelnze.googlevideo.com') {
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
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4004:29::9'], 180)),
          );
        }

        // Overseas YOUTUBE_HYBRID_DOMAINS (A -> ['8.137.102.117', '47.102.115.14'], AAAA -> spacetime v6, HTTPS -> h3/h2 ipv6hint)
        if (
          [
            'www.youtube.com',
            'youtube.com.hk',
            'youtube.com.tw',
            'youtube-nocookie.com',
            'youtubei.googleapis.com',
            'i.ytimg.com',
            'ytimg.l.google.com',
            'yt3.ggpht.com',
            'youtu.be',
            'yt.be',
            'g.co',
            'goo.gl',
            'gcr.io',
            'web.dev',
            'translate.goog',
            'usercontent.goog',
            'pki.goog',
          ].includes(q.name)
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.80.14'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4008:c13::8a'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            if (q.name === 'www.youtube.com') {
              const rec = makeServiceHttpsRecord(q.name, {
                alpn: ['h3', 'h2'],
                ipv4hint: ['142.250.80.14'],
              });
              return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
            }
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
        }

        // Overseas GOOGLE_RELAY_DOMAINS (SNI-blocked / AI geo-locked)
        if (
          [
            'gemini.google.com',
            'www.google.com',
            'google.com',
            'google.com.hk',
          ].includes(q.name)
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.80.14'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2404:6800:4008:c13::8a'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS && q.name === 'www.google.com') {
            const rec = makeServiceHttpsRecord('www.google.com', {
              alpn: ['h3', 'h2'],
              ipv4hint: ['142.250.80.14'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
        }

        // Overseas GOOGLE_DIRECT_DOMAINS (SNI-unblocked GFE)
        if (
          [
            'www.google.com.hk',
            'scholar.google.com',
            'encrypted-tbn0.gstatic.com',
            'ajax.googleapis.com',
            'youtube.googleapis.com',
            'i9.ytimg.com',
            's.ytimg.com',
            'yt4.ggpht.com',
          ].includes(q.name)
        ) {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['172.253.117.199'], 300)));
          }
          if (q.rtype === dns.TYPES.AAAA) {
            if (q.name === 'scholar.google.com') {
              return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
            }
            if (q.name === 'www.google.com.hk') {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2607:f8b0:400e:c0a::c7'], 300)),
              );
            }
          }
        }

        if (q.name === 'nxdomain.google.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 3 }));
        }

        if (q.name === 'g.cn' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['203.208.40.66'], 300)));
        }

        if (q.name === 'go.dev' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['216.239.32.21'], 300)));
        }

        return new MfResponse(`unexpected ${host} ${q.name}:${q.rtype}`, { status: 500 });
      });

      // Google domestic CN_CIDRS passthrough (query www.gstatic.com AAAA FIRST on cold cache before A!)
      const gstaticAaaa = await postDohWire(mf, dns.query('www.gstatic.com', 'AAAA', { id: 0x5103 }), {
        cf: { country: 'CN' },
      });
      const gstaticAaaaMsg = dns.parse(new Uint8Array(await gstaticAaaa.arrayBuffer()));
      assert.equal(gstaticAaaaMsg.rcode, 0);
      assert.equal(
        gstaticAaaaMsg.answers.length,
        0,
        'www.gstatic.com cold AAAA must fall back to A, detect CN_CIDRS, and stay empty NOERROR',
      );

      const gstaticA = await postDohWire(mf, dns.query('www.gstatic.com', 'A', { id: 0x5104 }), {
        cf: { country: 'CN' },
      });
      const gstaticAMsg = dns.parse(new Uint8Array(await gstaticA.arrayBuffer()));
      assert.deepEqual(gstaticAMsg.answers.map((a) => a.rdata.A.addr), ['180.163.150.34']);
      assert.equal(gstaticAMsg.answers[0].ttl, 210);

      const dlA = await postDohWire(mf, dns.query('dl.google.com', 'A', { id: 0x5105 }), {
        cf: { country: 'CN' },
      });
      const dlAMsg = dns.parse(new Uint8Array(await dlA.arrayBuffer()));
      assert.deepEqual(dlAMsg.answers.map((a) => a.rdata.A.addr), ['180.163.151.161']);
      assert.equal(dlAMsg.answers[0].ttl, 210);

      const dlAaaa = await postDohWire(mf, dns.query('dl.google.com', 'AAAA', { id: 0x5106 }), {
        cf: { country: 'CN' },
      });
      const dlAaaaMsg = dns.parse(new Uint8Array(await dlAaaa.arrayBuffer()));
      assert.equal(dlAaaaMsg.rcode, 0);
      assert.equal(dlAaaaMsg.answers.length, 0);

      const fontsA = await postDohWire(mf, dns.query('fonts.gstatic.com', 'A', { id: 0x5107 }), {
        cf: { country: 'CN' },
      });
      const fontsAMsg = dns.parse(new Uint8Array(await fontsA.arrayBuffer()));
      assert.deepEqual(fontsAMsg.answers.map((a) => a.rdata.A.addr), ['202.101.48.98']);
      assert.equal(fontsAMsg.answers[0].ttl, 240);

      const fontsAaaa = await postDohWire(mf, dns.query('fonts.gstatic.com', 'AAAA', { id: 0x5108 }), {
        cf: { country: 'CN' },
      });
      const fontsAaaaMsg = dns.parse(new Uint8Array(await fontsAaaa.arrayBuffer()));
      assert.deepEqual(fontsAaaaMsg.answers.map((a) => a.rdata.Aaaa.addr), ['240e:983:1a04:7::1002']);
      assert.equal(fontsAaaaMsg.answers[0].ttl, 240);

      // YouTube Hybrid (Overseas GFE -> A = ['8.137.102.117', '47.102.115.14'], AAAA = spacetime v6, HTTPS = h3/h2 + ipv6hint only)
      const cnYtEdgeA = await postDohWire(mf, dns.query('cn-edge.youtube.com', 'A', { id: 0x5109 }), {
        cf: { country: 'CN' },
      });
      const cnYtEdgeAMsg = dns.parse(new Uint8Array(await cnYtEdgeA.arrayBuffer()));
      assert.deepEqual(cnYtEdgeAMsg.answers.map((a) => a.rdata.A.addr), ['180.163.151.161']);
      assert.equal(cnYtEdgeAMsg.answers[0].ttl, 222);

      for (const hybridDomain of [
        'www.youtube.com',
        'youtube.com.hk',
        'youtube.com.tw',
        'youtube-nocookie.com',
        'youtubei.googleapis.com',
        'i.ytimg.com',
        'ytimg.l.google.com',
        'yt3.ggpht.com',
        'youtu.be',
        'yt.be',
        'g.co',
        'goo.gl',
        'gcr.io',
        'web.dev',
        'translate.goog',
        'usercontent.goog',
        'pki.goog',
      ]) {
        const hybA = await postDohWire(mf, dns.query(hybridDomain, 'A', { id: 0x5130 }), {
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await hybA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['8.137.102.117', '47.102.115.14'],
          `${hybridDomain} A must resolve to IPv4 relay pool ['8.137.102.117', '47.102.115.14']`,
        );

        const hybAaaa = await postDohWire(mf, dns.query(hybridDomain, 'AAAA', { id: 0x5131 }), {
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await hybAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
          ['2a00:1450:4010:c0a::b5'],
          `${hybridDomain} AAAA must resolve to google.spacetime.cc.cd IPv6`,
        );

        const hybHttps = await postDohWire(mf, dns.query(hybridDomain, 'HTTPS', { id: 0x5132 }), {
          cf: { country: 'CN' },
        });
        const hybHttpsWire = new Uint8Array(await hybHttps.arrayBuffer());
        const hybSummary = ech.inspectHttps(hybHttpsWire);
        assert.equal(hybSummary.serviceModeCount, 1, `${hybridDomain} HTTPS must synthesize 1 ServiceMode record`);
        assert.deepEqual(hybSummary.alpn, ['h3', 'h2']);
        assert.deepEqual(
          hybSummary.ipv6Hints.map((b) => Array.from(b)),
          [Array.from(dns.ip.parseBytes('2a00:1450:4010:c0a::b5'))],
        );
        assert.deepEqual(hybSummary.ipv4Hints, [], `${hybridDomain} HTTPS must omit ipv4hint`);
        assert.deepEqual(hybSummary.echConfigs, [], `${hybridDomain} HTTPS must omit echConfigs`);
        const hybHttpsMsg = dns.parse(hybHttpsWire);
        assert.deepEqual(
          dns.svcb.getParam(hybHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT),
          ['2a00:1450:4010:c0a::b5'],
        );
      }

      // YouTube GGC (googlevideo.com, c.youtube.com -> empty A, no-ECS flattened AAAA, h3/h2 ipv6hint HTTPS)
      for (const ggcDomain of [
        'rr4---sn-oguelnze.googlevideo.com',
        'rr3---sn-oguesndl.c.youtube.com',
      ]) {
        const ggcA = await postDohWire(mf, dns.query(ggcDomain, 'A', { id: 0x5133 }), {
          cf: { country: 'CN' },
        });
        const ggcAMsg = dns.parse(new Uint8Array(await ggcA.arrayBuffer()));
        assert.equal(ggcAMsg.rcode, 0);
        assert.equal(ggcAMsg.answers.length, 0, `${ggcDomain} A must return flat empty NOERROR`);

        const ggcAaaa = await postDohWire(mf, dns.query(ggcDomain, 'AAAA', { id: 0x5134 }), {
          cf: { country: 'CN' },
        });
        const ggcAaaaMsg = dns.parse(new Uint8Array(await ggcAaaa.arrayBuffer()));
        assert.equal(ggcAaaaMsg.rcode, 0);
        assert.deepEqual(
          ggcAaaaMsg.answers.map((a) => ({ name: a.name, rtype: a.rtype, addr: a.rdata.Aaaa.addr })),
          [{ name: ggcDomain, rtype: dns.TYPES.AAAA, addr: '2404:6800:4004:29::9' }],
          `${ggcDomain} AAAA must flatten CNAMEs and return no-ECS IPv6`,
        );

        const ggcHttps = await postDohWire(mf, dns.query(ggcDomain, 'HTTPS', { id: 0x5135 }), {
          cf: { country: 'CN' },
        });
        const ggcHttpsWire = new Uint8Array(await ggcHttps.arrayBuffer());
        const ggcSummary = ech.inspectHttps(ggcHttpsWire);
        assert.equal(ggcSummary.serviceModeCount, 1);
        assert.deepEqual(ggcSummary.alpn, ['h3', 'h2']);
        assert.deepEqual(
          ggcSummary.ipv6Hints.map((b) => Array.from(b)),
          [Array.from(dns.ip.parseBytes('2404:6800:4004:29::9'))],
        );
        assert.deepEqual(ggcSummary.ipv4Hints, []);
        assert.deepEqual(ggcSummary.echConfigs, []);
        const ggcHttpsMsg = dns.parse(ggcHttpsWire);
        assert.equal(ggcHttpsMsg.answers[0].name, ggcDomain);
        assert.deepEqual(
          dns.svcb.getParam(ggcHttpsMsg.answers[0], dns.SVC_PARAMS.IPV6HINT),
          ['2404:6800:4004:29::9'],
        );
      }

      // Google Tier 1 (Overseas SNI-blocked & AI geo-locked -> ['8.137.102.117', '47.102.115.14'], v4Only=true -> empty NOERROR on AAAA!)
      for (const relayDomain of [
        'gemini.google.com',
        'www.google.com',
        'google.com',
        'google.com.hk',
      ]) {
        const relA = await postDohWire(mf, dns.query(relayDomain, 'A', { id: 0x5110 }), {
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await relA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['8.137.102.117', '47.102.115.14'],
          `${relayDomain} A must resolve to jump-host pool ['8.137.102.117', '47.102.115.14']`,
        );

        const relAaaa = await postDohWire(mf, dns.query(relayDomain, 'AAAA', { id: 0x5115 }), {
          cf: { country: 'CN' },
        });
        const relAaaaMsg = dns.parse(new Uint8Array(await relAaaa.arrayBuffer()));
        assert.equal(relAaaaMsg.rcode, 0);
        assert.equal(
          relAaaaMsg.answers.length,
          0,
          `${relayDomain} AAAA must return empty NOERROR (v4Only=true) to prevent Happy Eyeballs IPv6 RST`,
        );
      }

      // Google Tier 2 (Overseas SNI-unblocked GFE -> google.spacetime.cc.cd dual-stack A + AAAA cached 10m)
      const googA1 = await postDohWire(mf, dns.query('www.google.com.hk', 'A', { id: 0x5111 }), {
        headers: { 'CF-Connecting-IP': '203.0.114.88' },
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await googA1.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['142.250.4.100'],
      );
      const googLookups1 = googleHostLookups;

      for (const directDomain of [
        'scholar.google.com',
        'encrypted-tbn0.gstatic.com',
        'ajax.googleapis.com',
        'youtube.googleapis.com',
        'i9.ytimg.com',
        's.ytimg.com',
        'yt4.ggpht.com',
      ]) {
        const googA2 = await postDohWire(mf, dns.query(directDomain, 'A', { id: 0x5112 }), {
          headers: { 'CF-Connecting-IP': '203.0.114.88' },
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await googA2.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
          ['142.250.4.100'],
          `${directDomain} A must resolve via google.spacetime.cc.cd`,
        );
      }
      assert.equal(googleHostLookups, googLookups1, 'Google proxy hostname cache must reuse 10m entry');

      for (const dualStackDomain of ['www.google.com.hk', 'scholar.google.com']) {
        const googAaaa = await postDohWire(mf, dns.query(dualStackDomain, 'AAAA', { id: 0x5113 }), {
          headers: { 'CF-Connecting-IP': '203.0.114.88' },
          cf: { country: 'CN' },
        });
        assert.deepEqual(
          dns.parse(new Uint8Array(await googAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
          ['2a00:1450:4010:c0a::b5'],
          `${dualStackDomain} AAAA must resolve via google.spacetime.cc.cd`,
        );
      }

      const googHttps = await postDohWire(mf, dns.query('www.google.com', 'HTTPS', { id: 0x5114 }), {
        cf: { country: 'CN' },
      });
      const googHttpsMsg = dns.parse(new Uint8Array(await googHttps.arrayBuffer()));
      assert.equal(googHttpsMsg.rcode, 0);
      assert.equal(googHttpsMsg.answers.length, 0);

      // Overseas NXDOMAIN preservation
      const nxGoogle = await postDohWire(mf, dns.query('nxdomain.google.com', 'A', { id: 0x5118 }), {
        cf: { country: 'CN' },
      });
      const nxGoogleMsg = dns.parse(new Uint8Array(await nxGoogle.arrayBuffer()));
      assert.equal(nxGoogleMsg.rcode, 3);
      assert.equal(nxGoogleMsg.answers.length, 0);

      // Google Tier 3: .cn domain (g.cn) redirects via DNS302 when default-on; non-CN-listed go.dev passes through untouched
      const gdns302Res = await postDohWire(mf, dns.query('g.cn', 'A', { id: 0x5116 }), {
        cf: { country: 'CN' },
      });
      assert.equal(gdns302Res.status, 302);
      assert.match(gdns302Res.headers.get('Location') ?? '', /^https:\/\/223\.5\.5\.5\/dns-query\?dns=/);
      const goDevRes = await postDohWire(mf, dns.query('go.dev', 'A', { id: 0x5117 }), {
        cf: { country: 'CN' },
      });
      assert.deepEqual(
        dns.parse(new Uint8Array(await goDevRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['216.239.32.21'],
      );

      // Non-A/AAAA/HTTPS qtypes (MX, TXT) pass through with original TTLs even for CN special domains
      const igMx = await postDohWire(mf, dns.query('instagram.com', 'MX', { id: 0x5120 }), {
        cf: { country: 'CN' },
      });
      const igMxMsg = dns.parse(new Uint8Array(await igMx.arrayBuffer()));
      assert.equal(igMxMsg.answers[0].ttl, 999);
      assert.equal(igMxMsg.answers[0].rdata.Mx.exchange, 'mail.instagram.com');

      const xTxt = await postDohWire(mf, dns.query('x.com', 'TXT', { id: 0x5121 }), {
        cf: { country: 'CN' },
      });
      const xTxtMsg = dns.parse(new Uint8Array(await xTxt.arrayBuffer()));
      assert.equal(xTxtMsg.answers[0].ttl, 654);
      assert.deepEqual(xTxtMsg.answers[0].rdata.Txt, ['v=spf1 -all']);
    });

    // When DISABLE_GROUPS includes dns302, g.cn passes through untouched without rewriting to Google proxy IPs
    await suite.withSpyMiniflare({ extraBindings: { DISABLE_GROUPS: 'dns302' } }, async (mf, ctrl) => {
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        if (qMsg.questions[0].name === 'g.cn' && qMsg.questions[0].rtype === dns.TYPES.A) {
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords('g.cn', ['203.208.40.66'], 300)));
        }
        return new MfResponse('unexpected', { status: 500 });
      });
      const gcnRes = await postDohWire(mf, dns.query('g.cn', 'A', { id: 0x5119 }), {
        cf: { country: 'CN' },
      });
      assert.equal(gcnRes.status, 200);
      assert.deepEqual(
        dns.parse(new Uint8Array(await gcnRes.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['203.208.40.66'],
      );
    });
  });
});
