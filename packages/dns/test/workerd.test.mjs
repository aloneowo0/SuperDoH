import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as dns from '@superdoh/dns';
import * as doh from '@superdoh/dns/doh';
import * as ech from '@superdoh/dns/ech';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(testDir, '..');
const repoRoot = path.resolve(pkgRoot, '../..');
const fixturesDir = path.join(testDir, 'fixtures');

const require = createRequire(path.join(repoRoot, 'package.json'));
const { Miniflare } = require('miniflare');

const recordFixtures = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'records.json'), 'utf8'));
const realCaptures = JSON.parse(fs.readFileSync(path.join(fixturesDir, 'real-dns.json'), 'utf8'));

function getCloudflareEch() {
  const list = ech.extractHttpsEch(Buffer.from(realCaptures['cloudflare-ech.com:65'], 'base64'));
  assert.equal(list.length, 1);
  return list[0];
}

describe('Cloudflare workerd verification (no_nodejs_compat, no_nodejs_compat_v2)', () => {
  it('runs full workerd suite, serveDoh endpoint, and end-to-end DoH -> edit HTTPS/ECH + A -> finalizeResponse pipeline', async () => {
    const mf = new Miniflare({
      modules: true,
      scriptPath: path.join(pkgRoot, 'test/workerd-worker.js'),
      modulesRoot: pkgRoot,
      compatibilityDate: '2026-10-19',
      compatibilityFlags: ['no_nodejs_compat', 'no_nodejs_compat_v2'],
      modulesRules: [
        { type: 'ESModule', include: ['**/*.js'], fallthrough: true },
        { type: 'CompiledWasm', include: ['**/*.wasm'], fallthrough: true },
      ],
    });

    try {
      // 1. Run internal workerd suite (38 RR types + 21 real captures + real ECH + DNSSEC + TCP + DoH)
      const suiteRes = await mf.dispatchFetch('https://workerd.test/suite', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ realCaptures, recordFixtures }),
      });
      const suiteBody = await suiteRes.json();
      assert.equal(suiteRes.status, 200, JSON.stringify(suiteBody));
      assert.equal(suiteBody.ok, true);
      assert.equal(suiteBody.checks, 1 + 38 + 21 + 5);

      const cfEch = getCloudflareEch();
      assert.equal(suiteBody.cfEchBase64, cfEch);

      // 2. End-to-end DoH POST wire -> edit A + HTTPS(ECH/dohpath/ohttp/tls-supported-groups) + EDNS -> finalizeResponse
      const queryWire = dns.query('edge.example', 'HTTPS', {
        id: 0x4321,
        flags: dns.FLAGS.RD | dns.FLAGS.CD,
      });
      const postReq = doh.createDohRequest('https://workerd.test/dns-query', queryWire, {
        method: 'POST',
        headers: { 'X-Inject-Ech': cfEch },
      });
      const postRes = await mf.dispatchFetch(postReq.url, {
        method: postReq.method,
        headers: Object.fromEntries(postReq.headers),
        body: await postReq.arrayBuffer(),
      });
      assert.equal(postRes.status, 200);
      assert.equal(postRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
      assert.equal(postRes.headers.get('Cache-Control'), 'max-age=30');

      const respWire = new Uint8Array(await postRes.arrayBuffer());
      const pkt = dns.inspect(respWire, queryWire);
      assert.equal(pkt.valid, true);
      assert.equal(pkt.ok, true);
      assert.equal(pkt.id, 0x4321);
      assert.deepEqual(pkt.ipStrings, ['203.0.113.42']);
      assert.equal(pkt.ech, cfEch);

      const parsedResp = pkt.parse();
      assert.equal(parsedResp.flags & dns.FLAGS.RD, dns.FLAGS.RD);
      assert.equal(parsedResp.flags & dns.FLAGS.CD, dns.FLAGS.CD);
      assert.equal(parsedResp.flags & dns.FLAGS.AD, 0);

      // Verify A edited, HTTPS edited with ECH + new params, invalidated RRSIGs stripped, unrelated RRSIG preserved
      const aRec = parsedResp.answers.find((r) => r.rtype === dns.TYPES.A);
      assert.equal(aRec.rdata.A.addr, '203.0.113.42');
      assert.equal(aRec.ttl, 120);

      const httpsRec = parsedResp.answers.find((r) => r.rtype === dns.TYPES.HTTPS);
      assert.equal(ech.getHttpsEch(httpsRec), cfEch);
      assert.deepEqual(dns.svcb.getParam(httpsRec, dns.SVC_PARAMS.ALPN), ['h2', 'h3']);
      assert.equal(dns.svcb.getParam(httpsRec, dns.SVC_PARAMS.DOHPATH), '/dns-query{?dns}');
      assert.equal(dns.svcb.getParam(httpsRec, dns.SVC_PARAMS.OHTTP), null);
      assert.deepEqual(dns.svcb.getParam(httpsRec, dns.SVC_PARAMS.TLS_SUPPORTED_GROUPS), [29, 23]);

      const sigs = parsedResp.answers.filter((r) => r.rtype === dns.TYPES.RRSIG);
      assert.equal(sigs.length, 1);
      assert.equal(sigs[0].name, 'unrelated.example');

      // Verify camelCase EDNS options round-tripped out of workerd
      assert.deepEqual(dns.edns.ecs.get(parsedResp), {
        address: '192.0.2.0',
        sourcePrefix: 24,
        scopePrefix: 0,
      });
      assert.deepEqual(dns.edns.cookie.get(parsedResp), { client: [1, 2, 3, 4, 5, 6, 7, 8] });
      assert.deepEqual(dns.edns.keepalive.get(parsedResp), { timeout: 300 });
      assert.deepEqual(dns.edns.ede.get(parsedResp), { code: 0, text: 'workerd-ok' });

      // 3. End-to-end DoH GET ?dns= wire request
      const getReq = doh.createDohRequest('https://workerd.test/dns-query', queryWire, {
        method: 'GET',
        headers: { 'X-Inject-Ech': cfEch },
      });
      const getRes = await mf.dispatchFetch(getReq.url, {
        method: getReq.method,
        headers: Object.fromEntries(getReq.headers),
      });
      assert.equal(getRes.status, 200);
      assert.equal(getRes.headers.get('Content-Type'), doh.DNS_MEDIA_TYPE);
      assert.deepEqual(new Uint8Array(await getRes.arrayBuffer()), respWire);

      // 4. End-to-end DoH DNS-JSON GET ?name=&type=&cd= (opt-in on /resolve, disabled on /dns-query)
      const disabledJsonRes = await mf.dispatchFetch(
        'https://workerd.test/dns-query?name=edge.example&type=HTTPS',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      assert.equal(disabledJsonRes.status, 404);
      const disabledBody = await disabledJsonRes.json();
      assert.equal(disabledBody.code, 'JSON_DISABLED');

      const jsonRes = await mf.dispatchFetch(
        'https://workerd.test/resolve?name=edge.example&type=HTTPS&cd=true',
        { headers: { Accept: doh.DNS_JSON_MEDIA_TYPE, 'X-Inject-Ech': cfEch } },
      );
      assert.equal(jsonRes.status, 200);
      assert.equal(jsonRes.headers.get('Content-Type'), doh.DNS_JSON_MEDIA_TYPE);
      const jsonBody = await jsonRes.json();
      assert.equal(jsonBody.Status, 0);
      assert.equal(jsonBody.CD, true);
      assert.equal(jsonBody.AD, false);
      assert.equal(jsonBody.Question[0].name, 'edge.example');
      assert.equal(jsonBody.Question[0].type, 65);
      assert.ok(jsonBody.Answer.some((a) => a.type === 1 && a.data === '203.0.113.42'));

      // 5. High-level serveDoh endpoint inside workerd (DNS-JSON + wire + automatic RFC error status)
      const serveOkRes = await mf.dispatchFetch('https://workerd.test/serve?name=hello.example&type=A', {
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      });
      assert.equal(serveOkRes.status, 200);
      const serveOkJson = await serveOkRes.json();
      assert.equal(serveOkJson.Status, 0);
      assert.equal(serveOkJson.Answer[0].data, '198.51.100.77');

      const serveNxRes = await mf.dispatchFetch('https://workerd.test/serve?name=blocked.example&type=A', {
        headers: { Accept: doh.DNS_JSON_MEDIA_TYPE },
      });
      const serveNxJson = await serveNxRes.json();
      assert.equal(serveNxJson.Status, 3);

      const servePutRes = await mf.dispatchFetch('https://workerd.test/serve', { method: 'PUT' });
      assert.equal(servePutRes.status, 405);
      assert.equal(servePutRes.headers.get('Allow'), 'GET, HEAD, POST');

      // HEAD request on serveDoh inside workerd preserves Content-Length with empty body
      const serveHeadRes = await mf.dispatchFetch(
        'https://workerd.test/serve?name=hello.example&type=A',
        { method: 'HEAD', headers: { Accept: doh.DNS_JSON_MEDIA_TYPE } },
      );
      assert.equal(serveHeadRes.status, 200);
      assert.equal(serveHeadRes.headers.get('Content-Type'), doh.DNS_JSON_MEDIA_TYPE);
      assert.ok(Number(serveHeadRes.headers.get('Content-Length')) > 0);
      assert.equal((await serveHeadRes.arrayBuffer()).byteLength, 0);

      // 6. Malformed request returns RFC status inside workerd
      const badMethodRes = await mf.dispatchFetch('https://workerd.test/dns-query', { method: 'PUT' });
      assert.equal(badMethodRes.status, 405);
      const badMediaRes = await mf.dispatchFetch('https://workerd.test/dns-query', {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain' },
        body: queryWire,
      });
      assert.equal(badMediaRes.status, 415);
    } finally {
      await mf.dispose();
    }
  });
});
