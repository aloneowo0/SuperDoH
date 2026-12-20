import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as ech from '@superdoh/dns/ech';

import {
  CF_ECH_BASE64,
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
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite();

const META_ECH_BASE64 = ech.parseEchConfigList(RAW_META_ECH).base64;

describe('worker-env-config: DISABLE_GROUPS runtime policy toggles', () => {
  it('passes through disabled groups (meta,google) with original TTL and zero extra probes while keeping cf active', async () => {
    await suite.withSpyMiniflare(
      { extraBindings: { DISABLE_GROUPS: 'meta,google' } },
      async (mf, ctrl) => {
        const queries = [];
        ctrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          queries.push({
            name: q.name,
            rtype: q.rtype,
            ecs: dns.edns.ecs.get(qMsg),
          });

          if (q.name === 'cloudflare-ech.com') {
            return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
          }
          if (q.name === 'icook.tw' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'], 240)),
            );
          }

          if (q.name === 'www.facebook.com') {
            if (q.rtype === dns.TYPES.A) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.1'], 187)),
              );
            }
            if (q.rtype === dns.TYPES.HTTPS) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, [
                  makeServiceHttpsRecord(q.name, {
                    priority: 1,
                    target: '.',
                    alpn: ['h2'],
                    ech: META_ECH_BASE64,
                    ttl: 321,
                  }),
                ]),
              );
            }
          }

          if (q.name === 'meta-ech-only.example' && q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                makeServiceHttpsRecord(q.name, {
                  priority: 1,
                  target: '.',
                  alpn: ['h2'],
                  ech: META_ECH_BASE64,
                  ttl: 444,
                }),
              ]),
            );
          }

          if (q.name === 'rr1.googlevideo.com') {
            if (q.rtype === dns.TYPES.A) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.100'], 111)),
              );
            }
            if (q.rtype === dns.TYPES.AAAA) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a00:1450:4010:c0a::b5'], 222)),
              );
            }
            if (q.rtype === dns.TYPES.HTTPS) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, [
                  makeServiceHttpsRecord(q.name, {
                    priority: 1,
                    target: '.',
                    alpn: ['h2'],
                    ttl: 333,
                  }),
                ]),
              );
            }
          }

          if (q.name === 'www.youtube.com') {
            if (q.rtype === dns.TYPES.A) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, makeARecords(q.name, ['142.250.4.91'], 144)),
              );
            }
            if (q.rtype === dns.TYPES.HTTPS) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, [
                  makeServiceHttpsRecord(q.name, {
                    priority: 1,
                    target: '.',
                    alpn: ['h2'],
                    ttl: 255,
                  }),
                ]),
              );
            }
          }

          if (q.name === 'x.com' && q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                makeServiceHttpsRecord(q.name, {
                  priority: 1,
                  target: '.',
                  alpn: ['h2'],
                  ttl: 300,
                }),
              ]),
            );
          }

          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        });

        const cnOpts = { cf: { country: 'CN' } };

        // 1. Meta A & HTTPS (no hints, carries ech-public.atmeta.com) -> passthrough, 0 extra fallback A or Meta probes
        const fbARes = await postDohWire(mf, dns.query('www.facebook.com', 'A', { id: 0x4101 }), cnOpts);
        assert.equal(fbARes.status, 200);
        assert.equal(fbARes.headers.get('Cache-Control'), 'private, max-age=187');
        const fbAMsg = dns.parse(new Uint8Array(await fbARes.arrayBuffer()));
        assert.equal(fbAMsg.answers[0].rdata.A.addr, '57.144.44.1');
        assert.equal(fbAMsg.answers[0].ttl, 187);

        const queriesBeforeFbHttps = queries.length;
        const fbHttpsRes = await postDohWire(mf, dns.query('www.facebook.com', 'HTTPS', { id: 0x4102 }), cnOpts);
        assert.equal(fbHttpsRes.status, 200);
        assert.equal(fbHttpsRes.headers.get('Cache-Control'), 'private, max-age=321');
        const fbHttpsMsg = dns.parse(new Uint8Array(await fbHttpsRes.arrayBuffer()));
        assert.equal(fbHttpsMsg.answers[0].ttl, 321);
        const fbHttpsQueries = queries.slice(queriesBeforeFbHttps);
        assert.ok(fbHttpsQueries.length > 0);
        assert.ok(
          fbHttpsQueries.every((q) => q.name === 'www.facebook.com' && q.rtype === dns.TYPES.HTTPS),
          'Disabled meta HTTPS must trigger 0 fallback A queries',
        );

        // Uncached domain whose HTTPS(65) carries ech-public.atmeta.com with no hints:
        // must classify as meta (cached truthfully), clamp to passthrough, and issue 0 fallback A queries.
        const queriesBeforeEchOnly = queries.length;
        const echOnlyRes = await postDohWire(mf, dns.query('meta-ech-only.example', 'HTTPS', { id: 0x4110 }), cnOpts);
        assert.equal(echOnlyRes.status, 200);
        assert.equal(echOnlyRes.headers.get('Cache-Control'), 'private, max-age=444');
        const echOnlyQueries = queries.slice(queriesBeforeEchOnly);
        assert.ok(echOnlyQueries.length > 0);
        assert.ok(
          echOnlyQueries.every((q) => q.name === 'meta-ech-only.example' && q.rtype === dns.TYPES.HTTPS),
          'Uncached HTTPS carrying ech-public.atmeta.com for disabled meta group must trigger 0 fallback A queries',
        );

        // 2. YouTube GGC (rr1.googlevideo.com) A / AAAA / HTTPS -> Stage-1 passthrough (no GGC synthesis)
        const ggcARes = await postDohWire(mf, dns.query('rr1.googlevideo.com', 'A', { id: 0x4103 }), cnOpts);
        assert.equal(ggcARes.status, 200);
        assert.equal(ggcARes.headers.get('Cache-Control'), 'private, max-age=111');
        assert.equal(dns.parse(new Uint8Array(await ggcARes.arrayBuffer())).answers[0].rdata.A.addr, '142.250.4.100');

        const ggcAaaaRes = await postDohWire(mf, dns.query('rr1.googlevideo.com', 'AAAA', { id: 0x4104 }), cnOpts);
        assert.equal(ggcAaaaRes.status, 200);
        assert.equal(ggcAaaaRes.headers.get('Cache-Control'), 'private, max-age=222');
        assert.equal(
          dns.parse(new Uint8Array(await ggcAaaaRes.arrayBuffer())).answers[0].rdata.Aaaa.addr,
          '2a00:1450:4010:c0a::b5',
        );

        const ggcHttpsRes = await postDohWire(mf, dns.query('rr1.googlevideo.com', 'HTTPS', { id: 0x4105 }), cnOpts);
        assert.equal(ggcHttpsRes.status, 200);
        assert.equal(ggcHttpsRes.headers.get('Cache-Control'), 'private, max-age=333');
        const ggcHttpsSummary = ech.inspectHttps(new Uint8Array(await ggcHttpsRes.arrayBuffer()));
        assert.deepEqual(ggcHttpsSummary.alpn, ['h2']);
        assert.equal(ggcHttpsSummary.ipv6Hints.length, 0);

        // 3. YouTube Hybrid (www.youtube.com) A / HTTPS -> Stage-1 passthrough (no relay/hybrid rewrite)
        const ytARes = await postDohWire(mf, dns.query('www.youtube.com', 'A', { id: 0x4106 }), cnOpts);
        assert.equal(ytARes.status, 200);
        assert.equal(ytARes.headers.get('Cache-Control'), 'private, max-age=144');
        assert.equal(dns.parse(new Uint8Array(await ytARes.arrayBuffer())).answers[0].rdata.A.addr, '142.250.4.91');

        const ytHttpsRes = await postDohWire(mf, dns.query('www.youtube.com', 'HTTPS', { id: 0x4107 }), cnOpts);
        assert.equal(ytHttpsRes.status, 200);
        assert.equal(ytHttpsRes.headers.get('Cache-Control'), 'private, max-age=255');
        assert.deepEqual(ech.inspectHttps(new Uint8Array(await ytHttpsRes.arrayBuffer())).alpn, ['h2']);

        // Confirm zero Meta ECH / www.meta.com probes and zero Google proxy domain lookups
        assert.equal(
          queries.some((q) => q.name === 'www.meta.com' || q.name === 'google.spacetime.cc.cd'),
          false,
        );
        const echStats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
        assert.equal(echStats.echProbeCalls, 0, 'Disabled meta group must trigger 0 Meta ECH probes');

        // 4. Non-disabled group (cf: x.com) still injects CF ECH and preferred IP
        const xARes = await postDohWire(mf, dns.query('x.com', 'A', { id: 0x4108 }), cnOpts);
        assert.equal(xARes.status, 200);
        assert.equal(dns.parse(new Uint8Array(await xARes.arrayBuffer())).answers[0].rdata.A.addr, '104.20.28.74');

        const xHttpsRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4109 }), cnOpts);
        assert.equal(xHttpsRes.status, 200);
        const xHttpsSummary = ech.inspectHttps(new Uint8Array(await xHttpsRes.arrayBuffer()));
        assert.deepEqual(xHttpsSummary.echConfigs, [CF_ECH_BASE64]);
        assert.deepEqual(xHttpsSummary.ipv4Hints.map((b) => Array.from(b).join('.')), ['104.20.28.74']);
      },
    );
  });

  it('bypasses CN pipeline completely when DISABLE_GROUPS=all (single Stage-1 passthrough, 0 ECH / preferred / fallback A)', async () => {
    await suite.withSpyMiniflare(
      { extraBindings: { DISABLE_GROUPS: 'all' } },
      async (mf, ctrl) => {
        const queries = [];
        ctrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          queries.push({ name: q.name, rtype: q.rtype });

          if (q.name === 'x.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['172.66.0.227'], 123)));
          }
          if (q.name === 'x.com' && q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                makeServiceHttpsRecord(q.name, {
                  priority: 1,
                  target: '.',
                  alpn: ['h2'],
                  ttl: 234,
                }),
              ]),
            );
          }
          if (q.name === 'www.facebook.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['57.144.44.1'], 199)));
          }
          if (q.name === 'uncached.example' && q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                makeServiceHttpsRecord(q.name, {
                  priority: 1,
                  target: '.',
                  alpn: ['h2'],
                  ttl: 456,
                }),
              ]),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        });

        const cnOpts = { cf: { country: 'CN' } };

        const xARes = await postDohWire(mf, dns.query('x.com', 'A', { id: 0x4201 }), cnOpts);
        assert.equal(xARes.status, 200);
        assert.equal(xARes.headers.get('Cache-Control'), 'private, max-age=123');
        assert.equal(dns.parse(new Uint8Array(await xARes.arrayBuffer())).answers[0].rdata.A.addr, '172.66.0.227');

        const xHttpsRes = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0x4202 }), cnOpts);
        assert.equal(xHttpsRes.status, 200);
        assert.equal(xHttpsRes.headers.get('Cache-Control'), 'private, max-age=234');
        assert.equal(ech.inspectHttps(new Uint8Array(await xHttpsRes.arrayBuffer())).echConfigs.length, 0);

        const fbARes = await postDohWire(mf, dns.query('www.facebook.com', 'A', { id: 0x4203 }), cnOpts);
        assert.equal(fbARes.status, 200);
        assert.equal(fbARes.headers.get('Cache-Control'), 'private, max-age=199');
        assert.equal(dns.parse(new Uint8Array(await fbARes.arrayBuffer())).answers[0].rdata.A.addr, '57.144.44.1');

        const uncachedRes = await postDohWire(mf, dns.query('uncached.example', 'HTTPS', { id: 0x4204 }), cnOpts);
        assert.equal(uncachedRes.status, 200);
        assert.equal(uncachedRes.headers.get('Cache-Control'), 'private, max-age=456');

        // Each client query triggers exactly 1 Stage-1 race (2 outbound requests: primary + fallback),
        // with 0 ECH lookups, 0 preferred domain lookups, and 0 fallback A probes.
        const uniquePairs = new Set(queries.map((q) => `${q.name}:${q.rtype}`));
        assert.deepEqual(
          [...uniquePairs].sort(),
          [
            'uncached.example:65',
            'www.facebook.com:1',
            'x.com:1',
            'x.com:65',
          ],
        );
        const spyStats = await (await mf.dispatchFetch('https://superdoh.test/__spy_stats__')).json();
        assert.equal(spyStats.echProbeCalls, 0);
      },
    );
  });

  it('disables entire forced-ECH rescue table with DISABLE_GROUPS=forced (even if Stage-1 hits Fastly) while keeping native CF/VRC active', async () => {
    await suite.withSpyMiniflare(
      { extraBindings: { DISABLE_GROUPS: 'forced' } },
      async (mf, ctrl) => {
        const queries = [];
        ctrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          queries.push({ name: q.name, rtype: q.rtype });

          if (q.name === 'cloudflare-ech.com') {
            return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
          }
          if (q.name === 'cloudflare.182682.xyz' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 240)),
            );
          }
          if (q.name === 'vercel-ech.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['76.76.21.21'], 300)),
            );
          }
          if (q.name === 'worker.vercel.182682.xyz' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['64.29.17.1'], 240)),
            );
          }

          if (q.name === 'x.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['172.66.0.227'], 121)));
          }
          if (q.name === 'pbs.twimg.com' && q.rtype === dns.TYPES.A) {
            // Fastly Anycast IP: must STILL pass through untouched because rawSpecialHit is disabled
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.1.1'], 132)));
          }
          if (q.name === 'www.pixiv.net' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['210.140.131.199'], 143)));
          }
          if (q.name === 'www.yahoo.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['203.0.113.11'], 151)));
          }
          if (q.name === 'www.okx.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['203.0.113.22'], 152)));
          }
          if (q.name === 'www.notion.so' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['208.103.161.2'], 154)));
          }
          if (q.name === 'kards.com' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['203.0.113.5'], 165)));
          }
          if (q.name === 'native-cf.example') {
            if (q.rtype === dns.TYPES.A) {
              return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.21.10.8'], 180)));
            }
            if (q.rtype === dns.TYPES.HTTPS) {
              return dnsWireResponse(
                makeDnsAnswerWire(qMsg, [
                  makeServiceHttpsRecord(q.name, {
                    priority: 1,
                    target: '.',
                    alpn: ['h2'],
                    ipv4hint: ['104.21.10.8'],
                    ttl: 180,
                  }),
                ]),
              );
            }
          }
          if (q.name === 'demo.vercel.app' && q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [
                makeServiceHttpsRecord(q.name, {
                  priority: 1,
                  target: '.',
                  alpn: ['h2'],
                  ttl: 180,
                }),
              ]),
            );
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
        });

        const cnOpts = { cf: { country: 'CN' } };
        const forcedCases = [
          ['x.com', '172.66.0.227', 121],
          ['pbs.twimg.com', '151.101.1.1', 132],
          ['www.pixiv.net', '210.140.131.199', 143],
          ['www.yahoo.com', '203.0.113.11', 151],
          ['www.okx.com', '203.0.113.22', 152],
          ['www.notion.so', '208.103.161.2', 154],
          ['kards.com', '203.0.113.5', 165],
        ];
        for (const [host, expectedIp, expectedTtl] of forcedCases) {
          const res = await postDohWire(mf, dns.query(host, 'A', { id: 0x4301 }), cnOpts);
          assert.equal(res.status, 200);
          assert.equal(res.headers.get('Cache-Control'), `private, max-age=${expectedTtl}`);
          const msg = dns.parse(new Uint8Array(await res.arrayBuffer()));
          assert.equal(msg.answers[0].rdata.A.addr, expectedIp, `${host} must pass through untouched`);
          assert.equal(msg.answers[0].ttl, expectedTtl);
        }
        assert.equal(
          queries.some((q) => q.name === 'icook.tw'),
          false,
          'Disabled forced rules must not query icook.tw',
        );

        // Native CF domain (not in forced list) still optimizes via cf ECH + cloudflare.182682.xyz
        const nativeARes = await postDohWire(mf, dns.query('native-cf.example', 'A', { id: 0x4302 }), cnOpts);
        assert.equal(nativeARes.status, 200);
        assert.equal(dns.parse(new Uint8Array(await nativeARes.arrayBuffer())).answers[0].rdata.A.addr, '104.18.33.47');

        const nativeHttpsRes = await postDohWire(mf, dns.query('native-cf.example', 'HTTPS', { id: 0x4303 }), cnOpts);
        assert.equal(nativeHttpsRes.status, 200);
        assert.deepEqual(ech.inspectHttps(new Uint8Array(await nativeHttpsRes.arrayBuffer())).echConfigs, [CF_ECH_BASE64]);

        // Official Vercel platform domain (VERCEL_DOMAINS, forced undefined) still optimizes via vrc ECH + preferred domain
        const vrcARes = await postDohWire(mf, dns.query('demo.vercel.app', 'A', { id: 0x4304 }), cnOpts);
        assert.equal(vrcARes.status, 200);
        assert.equal(dns.parse(new Uint8Array(await vrcARes.arrayBuffer())).answers[0].rdata.A.addr, '64.29.17.1');

        const vrcHttpsRes = await postDohWire(mf, dns.query('demo.vercel.app', 'HTTPS', { id: 0x4305 }), cnOpts);
        assert.equal(vrcHttpsRes.status, 200);
        assert.deepEqual(ech.inspectHttps(new Uint8Array(await vrcHttpsRes.arrayBuffer())).echConfigs, [VRC_ECH_BASE64]);
      },
    );
  });
});

describe('worker-env-config: ECS_OVERRIDE privacy desensitization', () => {
  it('omits ECS completely when ECS_OVERRIDE=off or invalid (fail-closed) without leaking CF-Connecting-IP', async () => {
    for (const rawOverride of ['off', '100.64.0.1', 'not-valid']) {
      await suite.withSpyMiniflare(
        { extraBindings: { ECS_OVERRIDE: rawOverride } },
        async (mf, ctrl) => {
          const seenEcs = [];
          ctrl.setOutbound(async (req) => {
            const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
            const q = qMsg.questions[0];
            seenEcs.push({ name: q.name, ecs: dns.edns.ecs.get(qMsg) });
            if (q.name === 'cloudflare-ech.com') {
              return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
            }
            if (q.name === 'cloudflare.182682.xyz' && q.rtype === dns.TYPES.A) {
              return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
            }
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.1.1'], 120)));
          });

          const res = await postDohWire(mf, dns.query('plain-cf.example', 'A', { id: 0x4401 }), {
            headers: { 'CF-Connecting-IP': '114.80.10.20' },
            cf: { country: 'CN' },
          });
          assert.equal(res.status, 200);
          assert.ok(seenEcs.length > 0);
          assert.ok(
            seenEcs.every((entry) => entry.ecs === null),
            `ECS_OVERRIDE=${rawOverride} must never send any ECS option`,
          );
        },
      );
    }
  });

  it('uses static public IPv4 /24 when ECS_OVERRIDE is a public CIDR and respects client /0 opt-out', async () => {
    await suite.withSpyMiniflare(
      { extraBindings: { ECS_OVERRIDE: '221.12.1.0/24' } },
      async (mf, ctrl) => {
        const seenEcs = [];
        ctrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          seenEcs.push({ name: q.name, ecs: dns.edns.ecs.get(qMsg) });
          if (q.name === 'cloudflare.182682.xyz' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          if (q.name === 'cloudflare.182682.xyz' && q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.1.1'], 120)));
        });

        await postDohWire(mf, dns.query('static-ecs.example', 'A', { id: 0x4410 }), {
          headers: { 'CF-Connecting-IP': '114.80.10.20' },
          cf: { country: 'CN' },
        });
        assert.ok(seenEcs.some((e) => e.name === 'static-ecs.example'));
        assert.ok(
          seenEcs
            .filter((e) => e.name === 'static-ecs.example' || e.name === 'cloudflare.182682.xyz')
            .every((e) => e.ecs?.address === '221.12.1.0' && e.ecs?.sourcePrefix === 24),
          `Expected all ECS options to be 221.12.1.0/24, got ${JSON.stringify(seenEcs)}`,
        );

        // Client explicit /0 opt-out still wins over static ECS_OVERRIDE
        seenEcs.length = 0;
        const optOutMsg = dns.rr.createMessage({
          id: 0x4411,
          flags: dns.FLAGS.RD,
          questions: [{ name: 'static-optout.example', rtype: dns.TYPES.A, class: 1 }],
        });
        dns.edns.set(optOutMsg, { udpPayloadSize: 4096 });
        dns.edns.ecs.set(optOutMsg, { address: '0.0.0.0', sourcePrefix: 0, scopePrefix: 0 });
        await postDohWire(mf, dns.encode(optOutMsg), {
          headers: { 'CF-Connecting-IP': '114.80.10.20' },
          cf: { country: 'CN' },
        });
        assert.ok(
          seenEcs
            .filter((e) => e.name === 'static-optout.example')
            .every((e) => e.ecs === null || e.ecs?.sourcePrefix === 0),
          `Client /0 opt-out must suppress static ECS_OVERRIDE, got ${JSON.stringify(seenEcs)}`,
        );
      },
    );
  });

  it('replaces real IPv4/IPv6 client IPs with carrier/province Local DNS /24 surrogate in ECS_OVERRIDE=auto while respecting client /0 opt-out', async () => {
    await suite.withSpyMiniflare(
      { extraBindings: { ECS_OVERRIDE: 'auto' } },
      async (mf, ctrl) => {
        const seenEcs = [];
        ctrl.setOutbound(async (req) => {
          const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
          const q = qMsg.questions[0];
          seenEcs.push({ name: q.name, ecs: dns.edns.ecs.get(qMsg) });
          if (q.name === 'cloudflare.182682.xyz' && q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.18.33.47'], 300)));
          }
          if (q.name === 'cloudflare.182682.xyz' && q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.16.1.1'], 120)));
        });

        // Simulate Zhejiang Unicom client connecting via real IPv6 address (must NEVER leak real IPv6/IPv4)
        const res = await postDohWire(mf, dns.query('auto-ecs-v6.example', 'A', { id: 0x4420 }), {
          headers: {
            'CF-Connecting-IP': '2408:8207:1234:5678::abcd',
            'X-Test-Country': 'CN',
            'X-Test-Asn': '4837',
            'X-Test-Region': 'ZJ',
          },
        });
        assert.equal(res.status, 200);
        assert.ok(seenEcs.some((e) => e.name === 'auto-ecs-v6.example'));
        assert.ok(seenEcs.some((e) => e.name === 'cloudflare.182682.xyz'));
        assert.ok(
          seenEcs
            .filter((e) => e.name === 'auto-ecs-v6.example' || e.name === 'cloudflare.182682.xyz')
            .every((e) => e.ecs?.address === '221.12.1.0' && e.ecs?.sourcePrefix === 24),
          `Expected ZJ Unicom surrogate 221.12.1.0/24 on Stage-1 and preferred queries, got ${JSON.stringify(seenEcs)}`,
        );
        assert.ok(
          seenEcs
            .filter((e) => e.name === 'cloudflare-ech.com')
            .every((e) => e.ecs === null),
          `cloudflare-ech.com must omit ECS, got ${JSON.stringify(seenEcs)}`,
        );

        // Client explicit /0 opt-out still wins over ECS_OVERRIDE=auto
        seenEcs.length = 0;
        const optOutMsg = dns.rr.createMessage({
          id: 0x4421,
          flags: dns.FLAGS.RD,
          questions: [{ name: 'auto-optout.example', rtype: dns.TYPES.A, class: 1 }],
        });
        dns.edns.set(optOutMsg, { udpPayloadSize: 4096 });
        dns.edns.ecs.set(optOutMsg, { address: '0.0.0.0', sourcePrefix: 0, scopePrefix: 0 });
        await postDohWire(mf, dns.encode(optOutMsg), {
          headers: {
            'CF-Connecting-IP': '2408:8207:1234:5678::abcd',
            'X-Test-Country': 'CN',
            'X-Test-Asn': '4837',
            'X-Test-Region': 'ZJ',
          },
        });
        assert.ok(
          seenEcs
            .filter((e) => e.name === 'auto-optout.example')
            .every((e) => e.ecs === null || e.ecs?.sourcePrefix === 0),
          `Client /0 opt-out must suppress auto ECS_OVERRIDE, got ${JSON.stringify(seenEcs)}`,
        );
      },
    );
  });
});
