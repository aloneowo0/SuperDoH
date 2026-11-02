import padding from '../padding-cache/main.js';
import google from '../google-tcp/main.js';
import { authorized, check } from '../padding-cache/common.js';
import { runCases } from '../../../lib/ip-list/test/cases.mjs';
import { buildSnapshots, sourceDefinitions } from '../../../scripts/lib/build-ip-lists.js';
import { buildQuery, parseMessage, matchResponse, getRcode } from '../../../lib/dns-wasm/index.js';
import { readBody } from '../../../src/doh/body.js';
import { compileList } from '../../../lib/ip-list/index.js';
import { executeDnsPlan } from '../../../src/native/application.js';
import { createIsolatedPorts } from '../../../src/platform/ports.js';
import embeddedData from '../../../src/generated/ip-lists.js';

function embeddedHarness() {
  const calls = { fetch: 0, get: 0, put: 0 };
  const isolated = createIsolatedPorts();
  const ports = Object.freeze({
    ...isolated,
    network: Object.freeze({ ...isolated.network, async fetch() { calls.fetch++; throw Error('unexpected Native embedded-list fetch'); } }),
    cache: Object.freeze({ ...isolated.cache, async get() { calls.get++; throw Error('unexpected Native embedded-list cache read'); }, async put() { calls.put++; throw Error('unexpected Native embedded-list cache write'); } }),
  });
  const run = (ipLists, steps, limits = {}) => executeDnsPlan(buildQuery('embedded.example', 1), {
    version: 1,
    resources: { native: { ipLists } },
    steps,
  }, { ports, embedded: { ipLists: embeddedData }, limits });
  return { calls, run };
}

const embeddedAnswer = { library: 'dns', operation: 'answer', input: { records: [{ name: 'embedded.example', type: 'A', ttl: 45, rdata: { A: { addr: '192.0.2.45' } } }] } };
const responseHasEmbeddedAnswer = wire => parseMessage(wire).answers.some(record => record.rtype === 1 && record.ttl === 45 && record.rdata.A.addr === '192.0.2.45');

export default { async fetch(request, env) {
  if (request.method !== 'POST' || !await authorized(request, env)) return new Response('', { status: 404 });
  const url = new URL(request.url), path = url.pathname.split('/').slice(2).join('/');
  for (const [prefix, handler] of [['padding/', padding], ['google/', google]]) if (path.startsWith(prefix)) {
    url.pathname = `/${env.KEY}/${path.slice(prefix.length)}`;
    return handler.fetch(new Request(url, request), env);
  }
  if (['live/a', 'live/x', 'live/facebook'].includes(path)) {
    const domain = path === 'live/a' ? 'example.com' : path === 'live/x' ? 'x.com' : 'www.facebook.com';
    const type = path === 'live/facebook' ? 65 : 1, query = buildQuery(domain, type, 2345);
    const start = Date.now(); let stage = "fetch";
    try {
      const response = await fetch(env.LIVE_ENDPOINT, { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/dns-message', Accept: 'application/dns-message' }, body: query, signal: AbortSignal.timeout(20000) });
      check(response.ok, 'production HTTP ' + response.status);
      stage = 'body';
      const wire = await readBody(response.body, 16384, new AbortController().signal);
      stage = 'match';
      matchResponse(wire, query);
      const packet = parseMessage(wire);
      check(getRcode(packet) === 0 && packet.answers.some(r => r.rtype === type), 'production DNS answer');
      return Response.json({ passed: true, results: [{ name: path, passed: true }], ms: Date.now() - start, answerTypes: packet.answers.map(r => r.rtype), colo: request.cf?.colo ?? null });
    } catch (e) { return Response.json({ passed: false, results: [{ name: path, passed: false, error: String(e.code ?? e.name), stage, detail: String(e.message).replaceAll(env.LIVE_ENDPOINT ?? '', '[endpoint]').slice(0, 160) }] }); }
  }
  if (path === 'library') return Response.json(await runCases());
  const results = [];
  const test = async (name, fn) => { try { await fn(); results.push({ name, passed: true }); } catch (e) { results.push({ name, passed: false, error: String(e.code ?? e.message).slice(0, 160) }); } };
  const reject = async fn => { let failed = false; try { await fn(); } catch { failed = true; } check(failed, 'invalid input accepted'); };
  if (path === 'builder') {
    const config = JSON.stringify({ list: { url: 'https://fixture.invalid/list', format: 'text' } });
    await test('valid-build', async () => {
      let calls = 0;
      const result = await buildSnapshots(config, async (url, opts) => { calls++; check(opts.redirect === 'manual' && opts.signal, 'missing safety controls'); return new Response('192.0.2.0/24\n2001:db8::/32', { headers: { 'content-type': 'text/plain' } }); });
      check(calls === 1 && result.list.snapshot.entries === 2 && /^[a-f0-9]{64}$/.test(result.list.sha256), 'build metadata');
    });
    for (const [name, response] of [
      ['redirect', () => new Response('', { status: 302 })],
      ['failed-origin', () => new Response('', { status: 503 })],
      ['html', () => new Response('192.0.2.1', { headers: { 'content-type': 'text/html' } })],
      ['declared-size', () => new Response('', { headers: { 'content-length': '262145' } })],
      ['stream-size', () => new Response(new Uint8Array(262145))],
      ['empty', () => new Response('')],
      ['utf8', () => new Response(new Uint8Array([255]))],
      ['bad-cidr', () => new Response('192.0.2.0/99')],
    ]) await test('reject-' + name, () => reject(() => buildSnapshots(config, async () => response())));
    for (const [name, value] of [['missing', undefined], ['empty', '{}'], ['http', '{"list":{"url":"http://example.com","format":"text"}}'], ['format', '{"list":{"url":"https://example.com","format":"csv"}}'], ['unknown', '{"list":{"url":"https://example.com","format":"text","extra":true}}']]) await test('reject-config-' + name, () => reject(() => sourceDefinitions(value)));
    await test('partial-build-not-returned', () => reject(() => buildSnapshots(JSON.stringify({ one: { url: 'https://fixture.invalid/one', format: 'text' }, two: { url: 'https://fixture.invalid/two', format: 'text' } }), async url => new Response(url.endsWith('/one') ? '192.0.2.0/24' : 'BAD'))));
  } else if (path === 'embedded') {
    const harness = embeddedHarness();
    const checkEmbedded = async (ipLists, listName, address, expected, limits = {}) => {
      const wire = await harness.run(ipLists, [
        { data: 'loadList', input: { type: 'ip', name: listName }, as: 'loaded' },
        { data: 'matchIp', input: { name: listName, address }, as: 'matched' },
        { if: `input.results.loaded.entries > 0 && input.results.matched == ${expected}`, then: [embeddedAnswer] },
      ], limits);
      check(responseHasEmbeddedAnswer(wire), `Native embedded membership mismatch for ${listName}:${address}`);
    };
    await test('generated-snapshots-match-through-native-entry-without-io', async () => {
      const ipLists = { cloudflare: { kind: 'embedded', id: 'cloudflare' }, meta: { kind: 'embedded', id: 'meta' } };
      const wire = await harness.run(ipLists, [
        { data: 'loadList', input: { type: 'ip', name: 'cloudflare' }, as: 'cf' },
        { data: 'loadList', input: { type: 'ip', name: 'meta' }, as: 'meta' },
        { data: 'matchIp', input: { name: 'cloudflare', address: '104.26.10.221' }, as: 'cfMatch' },
        { data: 'matchIp', input: { name: 'meta', address: '57.144.44.1' }, as: 'metaMatch' },
        { data: 'matchIp', input: { name: 'cloudflare', address: '192.0.2.1' }, as: 'cfMiss' },
        { data: 'matchIp', input: { name: 'meta', address: '192.0.2.1' }, as: 'metaMiss' },
        { if: 'input.results.cf.entries > 0 && input.results.meta.entries > 0 && input.results.cfMatch == true && input.results.metaMatch == true && input.results.cfMiss == false && input.results.metaMiss == false', then: [embeddedAnswer] },
      ]);
      check(responseHasEmbeddedAnswer(wire), 'generated Native embedded snapshot membership');
    });
    await test('repeated-native-use-retains-embedded-membership', async () => {
      const ipLists = { list: { kind: 'embedded', id: 'cloudflare' } };
      await checkEmbedded(ipLists, 'list', '104.26.10.221', true);
      await checkEmbedded(ipLists, 'list', '104.26.10.221', true);
    });
    await test('unknown-embedded-fails', () => reject(() => harness.run({ list: { kind: 'embedded', id: 'missing' } }, [embeddedAnswer])));
    await test('mixed-source-fails', () => reject(() => harness.run({ list: { kind: 'embedded', id: 'meta', url: 'https://example.com/list', format: 'text' } }, [embeddedAnswer])));
    await test('entry-limit-fails', () => reject(() => harness.run({ list: { kind: 'embedded', id: 'meta' } }, [embeddedAnswer], { maxIpListEntries: 1 })));
    await test('byte-limit-fails', () => reject(() => harness.run({ list: { kind: 'embedded', id: 'meta' } }, [embeddedAnswer], { maxIpListBytes: 1 })));
    await test('state-limit-fails', () => reject(() => harness.run({ list: { kind: 'embedded', id: 'meta' } }, [embeddedAnswer], { maxIpListStateBytes: 1 })));
    await test('zero-native-network-and-cache-operations', () => check(harness.calls.fetch === 0 && harness.calls.get === 0 && harness.calls.put === 0, 'Native embedded path performed network/cache I/O'));
  } else if (path === 'equivalence/cloudflare' || path === 'equivalence/meta') {
    const name = path.split('/')[1];
    await test('all-source-boundaries-' + name, async () => {
      const parts = Number(env[name === 'cloudflare' ? 'CF_PARTS' : 'META_PARTS']);
      const encoded = Array.from({ length: parts }, (_, i) => env[(name === 'cloudflare' ? 'CF_' : 'META_') + i]).join('');
      const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
      const reference = compileList(bytes, 'text', 4096, 262144), ranges = embeddedData[name].snapshot.ranges;
      const harness = embeddedHarness(), ipLists = { list: { kind: 'embedded', id: name } };
      const samples = [];
      for (const [familyIndex, familyRanges] of ranges.entries()) for (const [start, end] of familyRanges) {
        const family = familyIndex ? 128 : 32;
        for (const bits of [BigInt('0x' + start) - 1n, BigInt('0x' + start), BigInt('0x' + end), BigInt('0x' + end) + 1n]) {
          if (bits < 0n || bits >= 1n << BigInt(family)) continue;
          const address = family === 32
            ? [24n, 16n, 8n, 0n].map(shift => Number((bits >> shift) & 255n)).join('.')
            : Array.from({ length: 8 }, (_, index) => Number((bits >> BigInt((7 - index) * 16)) & 65535n).toString(16)).join(':');
          samples.push({ address, expected: reference.containsKey(`${family}:${bits.toString(16)}`) });
        }
      }
      check(samples.length > 0, 'no source boundaries checked');
      for (let start = 0; start < samples.length; start += 64) {
        const batch = samples.slice(start, start + 64);
        const steps = [{ data: 'loadList', input: { type: 'ip', name: 'list' }, as: 'loaded' }];
        for (let index = 0; index < batch.length; index++) steps.push({ data: 'matchIp', input: { name: 'list', address: batch[index].address }, as: `probe${index}` });
        const checks = batch.map((sample, index) => `input.results.probe${index} == ${sample.expected}`).join(' && ');
        steps.push({ if: `input.results.loaded.entries == ${reference.entries} && ${checks}`, then: [embeddedAnswer] });
        const wire = await harness.run(ipLists, steps);
        check(responseHasEmbeddedAnswer(wire), `Native snapshot boundary mismatch for batch ${start / 64}`);
      }
      check(harness.calls.fetch === 0 && harness.calls.get === 0 && harness.calls.put === 0, 'Native embedded equivalence performed network/cache I/O');
    });
  } else return new Response('', { status: 404 });
  return Response.json({ passed: results.length > 0 && results.every(r => r.passed), results });
} };
