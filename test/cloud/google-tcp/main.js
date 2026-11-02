import { executeDnsPlan } from '../../../src/native/application.js';
import { createWorkerPorts } from '../../../src/platform/ports.js';
import { buildQuery, parseMessage, encodeMessage, setEdns, getRcode, matchResponse } from '../../../lib/dns-wasm/index.js';
import { authorized, check, pad } from '../padding-cache/common.js';

export const cases = ['a', 'aaaa', 'https', 'padding', 'ecs', 'echPrimary', 'echSecondary', 'production-a', 'production-facebook', 'production-instagram', 'production-x'];
const target = { transport: 'tcp', address: '8.8.8.8', port: 53 };
const productionConfiguration = value => {
  const config = typeof value.DNS_CONFIG === 'string' ? JSON.parse(value.DNS_CONFIG) : value.DNS_CONFIG ?? value;
  if (!config || config.version !== 1 || !Array.isArray(config.steps)) throw new TypeError('Native production DNS_CONFIG is required.');
  const copy = structuredClone(config); copy.resources ??= {}; copy.resources.dns ??= {}; copy.resources.dns.upstreams ??= {};
  copy.resources.dns.upstreams.resolver = target;
  return copy;
};
export default { async fetch(request, env) {
  if (request.method !== 'POST' || !await authorized(request, env)) return new Response('', { status: 404 });
  const name = new URL(request.url).pathname.split('/')[2];
  if (!cases.includes(name)) return new Response('', { status: 404 });
  const start = Date.now(), stages = [], basePorts = createWorkerPorts();
  const network = Object.freeze({
    ...basePorts.network,
    async fetch(outgoing, signal) { const began = Date.now(); try { return await basePorts.network.fetch(outgoing, signal); } finally { stages.push({ source: 'https', ms: Date.now() - began }); } },
    async queryTcp(upstream, query, maximum, budget) { const began = Date.now(); try { return await basePorts.network.queryTcp(upstream, query, maximum, budget); } finally { stages.push({ source: 'tcp', queryType: parseMessage(query).questions[0].rtype, ms: Date.now() - began }); } },
  });
  const ports = Object.freeze({ ...basePorts, network });
  const run = (query, config, context) => executeDnsPlan(encodeMessage(query), config, { ports, ...(context ? { context } : {}), onEvent() {} });
  try {
    const production = JSON.parse(Array.from({ length: Number(env.PRODUCTION_PARTS) }, (_, i) => env['PRODUCTION_' + i]).join(''));
    let answerTypes = [], rcode, echBytes;
    if (name === 'echPrimary' || name === 'echSecondary') {
      const upstreamName = name, url = name === 'echPrimary' ? 'https://cloudflare-dns.com/dns-query' : 'https://dns.google/dns-query';
      const config = { version: 1, resources: { dns: { upstreams: { [upstreamName]: { transport: 'https', url } }, cache: { read: false, write: false, maxTtl: 0 } } }, steps: [
        { library: 'dns', operation: 'answer', input: { records: [{ name: { from: 'query.name' }, type: 'HTTPS', ttl: 60, rdata: { Https: { priority: 1, target: '.', params: [] } } }] } },
        { library: 'ech', operation: 'queryEch', input: { upstream: upstreamName, name: 'cloudflare-ech.com' }, as: 'ech' },
        { library: 'ech', operation: 'applyEch', input: { config: { ref: 'results.ech' } } },
      ] };
      const response = parseMessage(await run(parseMessage(buildQuery('cloudflare-ech.com', 65, 1234)), config));
      const echValue = response.answers.find(rr => rr.rtype === 65) && getSvcParam(response.answers.find(rr => rr.rtype === 65), 5);
      check(typeof echValue === 'string' && echValue.length > 0, 'missing ECH config');
      echBytes = Math.floor(echValue.length * 3 / 4);
    } else {
      const domain = name === 'production-facebook' ? 'www.facebook.com' : name === 'production-instagram' ? 'www.instagram.com' : name === 'production-x' ? 'x.com' : name === 'https' ? 'cloudflare-ech.com' : 'example.com';
      const type = name === 'aaaa' ? 28 : name === 'https' || ['production-facebook', 'production-instagram', 'production-x'].includes(name) ? 65 : 1;
      let query = parseMessage(buildQuery(domain, type, 1234));
      if (name === 'padding' || name === 'ecs' || name.startsWith('production-')) query = setEdns(query, { udp_payload_size: 1232, options: [pad(), ...(name === 'ecs' ? [{ code: 8, data: [0, 1, 24, 0, 1, 1, 1] }] : [])] });
      const config = name.startsWith('production-') ? productionConfiguration(production) : {
        version: 1, resources: { dns: { upstreams: { resolver: target }, cache: { read: false, write: false, maxTtl: 0 }, ...(name === 'ecs' ? { ecs: { mode: 'client', upstreams: ['resolver'] } } : {}) } },
        steps: [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }],
      };
      const began = Date.now(), result = await run(query, config, name === 'ecs' || name.startsWith('production-') ? { client: { ip: '1.1.1.1' } } : undefined);
      if (name.startsWith('production-') || name === 'ecs') stages.push({ source: 'full-native-plan', ms: Date.now() - began });
      matchResponse(result, encodeMessage(query));
      const response = parseMessage(result);
      rcode = getRcode(response);
      check(rcode === 0, 'nonzero DNS rcode: ' + rcode);
      check(response.id === query.id, 'query ID mismatch');
      check(response.answers.some(rr => rr.rtype === type), 'missing requested answer type');
      answerTypes = response.answers.map(rr => rr.rtype);
      if (['production-facebook', 'production-instagram', 'production-x'].includes(name)) check(response.answers.some(rr => rr.rtype === 65 && rr.rdata.Https.params.some(p => p.key === 5)), 'missing rewritten ECH');
    }
    return Response.json({ name, passed: true, ms: Date.now() - start, stages, rcode, answerTypes, echBytes, colo: request.cf?.colo ?? null });
  } catch (error) {
    return Response.json({ name, passed: false, ms: Date.now() - start, stages, error: String(error.code ?? error.message).replace(/https?:\/\/[^\s]+/g, '[url]').slice(0, 180), colo: request.cf?.colo ?? null });
  }
} };
