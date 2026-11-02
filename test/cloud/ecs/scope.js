import { executeDnsPlan } from '../../../src/native/application.js';
import { createIsolatedPorts } from '../../../src/platform/ports.js';
import { reusable, reusableResponse } from '../../../lib/dns/cache.js';
import { validateIncomingEcs, validateEcsResponse, finalizeEcsResponse } from '../../../lib/dns/ecs.js';
import { buildQuery, buildResponse, parseMessage, encodeMessage, setEdns, setEcs, getEcs, getRcode } from '../../../lib/dns-wasm/index.js';
import { check, pad } from '../padding-cache/common.js';

export async function scope(test) {
  const message = (address, source, scope = 0) => setEcs(setEdns(parseMessage(buildQuery('ecs-scope.example')), { udp_payload_size: 1232, options: [pad()] }), { address, source_prefix: source, scope_prefix: scope });
  for (const [family, address, source, scopes] of [
    ['ipv4', '198.51.100.0', 24, [0, 24, 25, 32]],
    ['ipv6', '2001:db8:abcd:1200::', 56, [0, 56, 64, 128]],
    ['nonbyte', '198.51.128.0', 17, [24]],
  ]) for (const value of scopes) await test(`${family}-source${source}-scope${value}`, () => {
    const query = message(address, source), response = message(address, source, value), incoming = validateIncomingEcs(query);
    check(validateEcsResponse(response, query) === response, 'valid response rejected');
    check(reusable(response) === (value <= source), 'cache scope boundary');
    check(reusableResponse(query, response) === (value <= source), 'response cache boundary');
    check(!getEcs(finalizeEcsResponse(response, null)), 'internal ECS leaked');
    const restored = getEcs(finalizeEcsResponse(response, incoming));
    check(restored.source_prefix === source && restored.scope_prefix === value, 'client scope changed');
  });
  for (const [name, response] of [
    ['family', message('198.51.100.0', 24, 32)],
    ['source', message('2001:db8:abcd:1200::', 48, 64)],
    ['subnet', message('2001:db8:abcd:1300::', 56, 64)],
  ]) await test(`reject-wrong-${name}`, () => {
    try { validateEcsResponse(response, message('2001:db8:abcd:1200::', 56)); }
    catch { return; }
    throw Error('wrong identity accepted');
  });
  await test('reject-scope-outside-family', () => {
    const query = message('2001:db8:abcd:1200::', 56), response = structuredClone(query);
    response.additional[0].rdata.Opt.options.find(option => option.code === 8).data[3] = 129;
    try { validateEcsResponse(response, query); }
    catch { return; }
    throw Error('invalid scope accepted');
  });
  for (const value of [56, 64]) await test(`pipeline-scope${value}-cache-and-sanitization`, async () => {
    const target = 'https://ecs-scope-fixture.invalid/dns-query', stored = new Map(); let calls = 0, writes = 0;
    const isolated = createIsolatedPorts();
    const cache = Object.freeze({
      async get(key, maximum, signal) { if (signal.aborted) throw signal.reason; const entry = stored.get(key); if (!entry || entry.until <= Date.now()) return undefined; if (entry.wire.length > maximum) throw Error('oversized test cache entry'); return entry.wire.slice(); },
      async put(key, wire, ttl, signal) { if (signal.aborted) throw signal.reason; if (ttl > 0) { writes++; stored.set(key, { wire: wire.slice(), until: Date.now() + ttl * 1000 }); } },
    });
    const network = Object.freeze({
      async fetch(request) {
        check(request instanceof Request && request.url === target, 'unexpected network request');
        const query = parseMessage(new Uint8Array(await request.arrayBuffer())), ecs = getEcs(query);
        check(ecs?.source_prefix === 56, 'client prefix changed');
        const response = parseMessage(buildResponse(query, { answers: [{ name: query.questions[0].name, rtype: 1, class: 1, ttl: 60, rdata: { A: { addr: `192.0.2.${++calls}` } } }] }));
        response.additional = structuredClone(query.additional);
        setEcs(response, { ...ecs, scope_prefix: value });
        return new Response(encodeMessage(response), { headers: { 'Content-Type': 'application/dns-message' } });
      },
      async queryTcp() { throw Error('unexpected TCP query'); },
    });
    const ports = Object.freeze({ ...isolated, cache, network });
    const query = setEdns(parseMessage(buildQuery(`${crypto.randomUUID()}.scope.example`)), { udp_payload_size: 1232, options: [pad()] });
    const configuration = { version: 1, resources: { dns: {
      upstreams: { resolver: { transport: 'https', url: target } },
      ecs: { mode: 'client', upstreams: ['resolver'] },
      cache: { read: true, write: true, maxTtl: 300 },
    } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }] };
    const answers = [];
    for (const address of ['2001:db8:abcd:1200::1', '2001:db8:abcd:12ff::2', '2001:db8:abcd:1200::1']) {
      const wire = await executeDnsPlan(encodeMessage(query), configuration, { ports, context: { client: { ip: address } }, onEvent() {} });
      const packet = parseMessage(wire);
      check(getRcode(packet) === 0 && packet.answers.length === 1, 'pipeline resolution failed');
      check(!getEcs(packet), 'internal ECS leaked');
      answers.push(packet.answers[0].rdata.A.addr);
    }
    check(calls === (value === 64 ? 3 : 1), 'unsafe cache reuse or safe cache miss');
    check(writes === (value === 64 ? 0 : 1), 'cache write boundary');
    check(answers.join(',') === (value === 64 ? '192.0.2.1,192.0.2.2,192.0.2.3' : '192.0.2.1,192.0.2.1,192.0.2.1'), 'wrong client answer');
  });
}
