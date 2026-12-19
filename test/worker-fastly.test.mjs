import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import * as dns from '@superdoh/dns';
import * as ech from '@superdoh/dns/ech';

import {
  CF_ECH_BASE64,
  dnsWireResponse,
  makeARecords,
  makeAaaaRecords,
  makeCfEchHttpsWire,
  makeDnsAnswerWire,
  makeServiceHttpsRecord,
  makeSoaRecord,
  postDohWire,
  setupWorkerSuite,
} from './helpers/worker-harness.mjs';

const suite = setupWorkerSuite();

describe('worker-fastly: Fastly 10-bit /22 Slot Translation & Anti-Collateral', () => {
  it('translates Fastly Anycast IPv4 via 10-bit /22 slot preservation without ECH, drops AAAA, strips HTTPS CNAME/ipv6hint, and never captures GitHub or forced CF domains', async () => {
    await suite.withSpyMiniflare({}, async (mf, ctrl) => {
      const upstreamQueries = [];
      ctrl.setOutbound(async (req) => {
        const qMsg = dns.parse(new Uint8Array(await req.arrayBuffer()));
        const q = qMsg.questions[0];

        if (q.name === 'cloudflare-ech.com' && q.rtype === dns.TYPES.HTTPS) {
          return dnsWireResponse(makeCfEchHttpsWire(qMsg, CF_ECH_BASE64, 600));
        }
        if (q.name === 'icook.tw') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(makeDnsAnswerWire(qMsg, makeARecords(q.name, ['104.20.28.74'])));
          }
          return dnsWireResponse(makeDnsAnswerWire(qMsg, []));
        }

        if (req.url === 'https://dns.google/dns-query') {
          upstreamQueries.push(`${q.name}:${q.rtype}`);
        }

        if (q.name === 'pypi.org') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.64.223', '151.101.128.223'], 30)),
            );
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2a04:4e42::223'], 30)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(
                qMsg,
                [
                  {
                    name: 'pypi.org',
                    rtype: dns.TYPES.CNAME,
                    class: 1,
                    ttl: 300,
                    rdata: { Cname: { cname: 'dualstack.python.map.fastly.net' } },
                  },
                ],
                { authority: [makeSoaRecord('fastly.net', 60, 60)] },
              ),
            );
          }
        }

        if (q.name === 'rubygems.org') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.193.227'], 45)),
            );
          }
          if (q.rtype === dns.TYPES.HTTPS) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, [], { authority: [makeSoaRecord('rubygems.org', 60, 60)] }),
            );
          }
        }

        if (q.name === 'crates.io' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.194.137'], 30)),
          );
        }

        if (q.name === 'www.redditstatic.com' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['146.75.33.140'], 30)),
          );
        }

        if (q.name === 'fastly199.example' && q.rtype === dns.TYPES.A) {
          return dnsWireResponse(
            makeDnsAnswerWire(qMsg, makeARecords(q.name, ['199.232.0.223'], 60)),
          );
        }

        if (q.name === 'fastly-svc.example' && q.rtype === dns.TYPES.HTTPS) {
          const rec = makeServiceHttpsRecord('fastly-svc.example', {
            ttl: 120,
            alpn: ['h2'],
            ipv4hint: ['151.101.1.91'],
            ipv6hint: ['2a04:4e42::347'],
          });
          return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
        }

        if (q.name === 'fastly-v6hint.example') {
          if (q.rtype === dns.TYPES.HTTPS) {
            const rec = makeServiceHttpsRecord('fastly-v6hint.example', {
              ttl: 120,
              alpn: ['h2'],
              ipv6hint: ['2a04:4e42::347'],
            });
            return dnsWireResponse(makeDnsAnswerWire(qMsg, [rec]));
          }
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['151.101.3.77'], 90)),
            );
          }
        }

        if (q.name === 'raw.githubusercontent.com') {
          if (q.rtype === dns.TYPES.A) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeARecords(q.name, ['185.199.108.133'], 300)),
            );
          }
          if (q.rtype === dns.TYPES.AAAA) {
            return dnsWireResponse(
              makeDnsAnswerWire(qMsg, makeAaaaRecords(q.name, ['2606:50c0:8000::154'], 300)),
            );
          }
        }

        return dnsWireResponse(makeDnsAnswerWire(qMsg, [], { rcode: 0 }));
      });

      // 1. pypi.org: slot (s=0, y=223) deduplicated across 151.101.64.223 & 151.101.128.223
      const pypiA = await postDohWire(mf, dns.query('pypi.org', 'A', { id: 0xa101 }), { cf: { country: 'CN' } });
      const pypiAMsg = dns.parse(new Uint8Array(await pypiA.arrayBuffer()));
      assert.deepEqual(
        pypiAMsg.answers.map((a) => a.rdata.A.addr),
        ['167.82.0.223', '167.82.48.223', '167.82.80.223'],
      );
      assert.equal(pypiAMsg.answers[0].ttl, 30);

      const pypiAaaa = await postDohWire(mf, dns.query('pypi.org', 'AAAA', { id: 0xa102 }), { cf: { country: 'CN' } });
      const pypiAaaaMsg = dns.parse(new Uint8Array(await pypiAaaa.arrayBuffer()));
      assert.equal(pypiAaaaMsg.rcode, 0);
      assert.equal(pypiAaaaMsg.answers.length, 0);

      // pypi.org HTTPS with cached 'fastly' classification & CNAME+SOA: 0 extra A queries, strips CNAME, no fake ECH
      const queriesBeforePypiHttps = upstreamQueries.length;
      const pypiHttps = await postDohWire(mf, dns.query('pypi.org', 'HTTPS', { id: 0xa103 }), { cf: { country: 'CN' } });
      const pypiHttpsWire = new Uint8Array(await pypiHttps.arrayBuffer());
      const pypiHttpsMsg = dns.parse(pypiHttpsWire);
      assert.equal(pypiHttpsMsg.rcode, 0);
      assert.equal(pypiHttpsMsg.answers.length, 0);
      assert.deepEqual(ech.extractHttpsEch(pypiHttpsMsg), []);
      assert.deepEqual(
        upstreamQueries.slice(queriesBeforePypiHttps),
        [`pypi.org:${dns.TYPES.HTTPS}`],
        'HTTPS NODATA on cached fastly domain must make 0 extra A queries',
      );

      // 2. Cold-start HTTPS NODATA (rubygems.org): 1 fallback A for classification, 0 extra A for slot translation
      const queriesBeforeRubyHttps = upstreamQueries.length;
      const rubyHttps = await postDohWire(mf, dns.query('rubygems.org', 'HTTPS', { id: 0xa104 }), { cf: { country: 'CN' } });
      const rubyHttpsMsg = dns.parse(new Uint8Array(await rubyHttps.arrayBuffer()));
      assert.equal(rubyHttpsMsg.rcode, 0);
      assert.equal(rubyHttpsMsg.answers.length, 0);
      assert.deepEqual(ech.extractHttpsEch(rubyHttpsMsg), []);
      assert.deepEqual(upstreamQueries.slice(queriesBeforeRubyHttps), [
        `rubygems.org:${dns.TYPES.HTTPS}`,
        `rubygems.org:${dns.TYPES.A}`,
      ]);

      // 3. Non-zero slots: crates.io (s=2, y=137), www.redditstatic.com (s=1, y=140), 199.232.0.223 (s=0, y=223)
      const cratesA = await postDohWire(mf, dns.query('crates.io', 'A', { id: 0xa105 }), { cf: { country: 'CN' } });
      assert.deepEqual(
        dns.parse(new Uint8Array(await cratesA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['167.82.2.137', '167.82.50.137', '167.82.82.137'],
      );

      const redditStaticA = await postDohWire(
        mf,
        dns.query('www.redditstatic.com', 'A', { id: 0xa106 }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await redditStaticA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['167.82.1.140', '167.82.49.140', '167.82.81.140'],
      );

      const fastly199A = await postDohWire(
        mf,
        dns.query('fastly199.example', 'A', { id: 0xa107 }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await fastly199A.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['167.82.0.223', '167.82.48.223', '167.82.80.223'],
      );

      // 4. ServiceMode HTTPS(65) with ipv4hint + ipv6hint -> rewrites ipv4hint, removes ipv6hint, no ECH
      const svcHttps = await postDohWire(
        mf,
        dns.query('fastly-svc.example', 'HTTPS', { id: 0xa108 }),
        { cf: { country: 'CN' } },
      );
      const svcSummary = ech.inspectHttps(new Uint8Array(await svcHttps.arrayBuffer()));
      assert.equal(svcSummary.serviceModeCount, 1);
      assert.deepEqual(svcSummary.alpn, ['h2']);
      assert.deepEqual(
        svcSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['167.82.1.91', '167.82.49.91', '167.82.81.91'],
      );
      assert.deepEqual(svcSummary.ipv6Hints, []);
      assert.deepEqual(svcSummary.echConfigs, []);

      // 5. ServiceMode HTTPS(65) with ipv6hint only -> fetches A, translates slot (s=3, y=77), sets ipv4hint, clears ipv6hint
      const v6HintHttps = await postDohWire(
        mf,
        dns.query('fastly-v6hint.example', 'HTTPS', { id: 0xa109 }),
        { cf: { country: 'CN' } },
      );
      const v6HintSummary = ech.inspectHttps(new Uint8Array(await v6HintHttps.arrayBuffer()));
      assert.equal(v6HintSummary.serviceModeCount, 1);
      assert.deepEqual(v6HintSummary.alpn, ['h2']);
      assert.deepEqual(
        v6HintSummary.ipv4Hints.map((b) => Array.from(b).join('.')),
        ['167.82.3.77', '167.82.51.77', '167.82.83.77'],
      );
      assert.deepEqual(v6HintSummary.ipv6Hints, []);
      assert.deepEqual(v6HintSummary.echConfigs, []);

      // 6. Anti-collateral: GitHub 185.199.108.133 passes through untouched; x.com stays on cf + ECH
      const ghA = await postDohWire(
        mf,
        dns.query('raw.githubusercontent.com', 'A', { id: 0xa10a }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await ghA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['185.199.108.133'],
      );
      const ghAaaa = await postDohWire(
        mf,
        dns.query('raw.githubusercontent.com', 'AAAA', { id: 0xa10b }),
        { cf: { country: 'CN' } },
      );
      assert.deepEqual(
        dns.parse(new Uint8Array(await ghAaaa.arrayBuffer())).answers.map((a) => a.rdata.Aaaa.addr),
        ['2606:50c0:8000::154'],
      );

      const xA = await postDohWire(mf, dns.query('x.com', 'A', { id: 0xa10c }), { cf: { country: 'CN' } });
      assert.deepEqual(
        dns.parse(new Uint8Array(await xA.arrayBuffer())).answers.map((a) => a.rdata.A.addr),
        ['104.20.28.74'],
      );
      const xHttps = await postDohWire(mf, dns.query('x.com', 'HTTPS', { id: 0xa10d }), { cf: { country: 'CN' } });
      assert.deepEqual(ech.extractHttpsEch(new Uint8Array(await xHttps.arrayBuffer())), [CF_ECH_BASE64]);
    });
  });
});
