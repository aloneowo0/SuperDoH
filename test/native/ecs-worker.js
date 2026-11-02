import { buildQuery, parseMessage, matchResponse, getRcode, encodeMessage, setEdns, getEdns, setEcs, getEcs, buildResponse, TYPES } from '../../lib/dns-wasm/index.js';
import { executeDnsPlan } from '../../src/native/application.js';
import { createIsolatedPorts } from '../../src/platform/ports.js';
import { applyOutgoingEcs, finalizeEcsResponse, validateEcsResponse, validateIncomingEcs } from '../../lib/dns/ecs.js';
import { configureDnsResources } from '../../lib/dns/upstreams.js';

const limits = { maxUpstreams: 8 };
const query = () => parseMessage(buildQuery('ecs.example', TYPES.A));
const upstreams = { resolver: { transport: 'https', url: 'https://resolver.example/dns-query' } };
const policy = ecs => configureDnsResources({ upstreams, ecs }, limits).ecs;
const rejected = callback => { try { callback(); return false; } catch { return true; } };
export default { async fetch(request) {
  let nativeNetworkFailure;
  try {
    const { action } = await request.json();
    if (action === 'absent') return Response.json({ absent: policy(undefined), disabled: policy(false), legacyTextFalse: policy('false') });
    if (action === 'mask') {
      const source = query(), before = encodeMessage(source);
      const withOpt = setEdns(query(), { udp_payload_size: 4096, flags: 0x8000, options: [{ code: 65001, data: [7] }] });
      const p = policy({ mode: 'client', upstreams: ['resolver'] });
      return Response.json({
        preservedEdns: getEdns(applyOutgoingEcs(p, withOpt, null, '198.51.100.129')),
        ipv4: getEcs(applyOutgoingEcs(p, source, null, '198.51.100.129')),
        ipv6: getEcs(applyOutgoingEcs(p, source, null, '2001:db8:abcd:1234::9')),
        unchanged: Array.from(encodeMessage(source)).join(',') === Array.from(before).join(','),
      });
    }
    if (action === 'fixed-and-zero') {
      const fixed = policy({ mode: 'fixed', upstreams: ['resolver'], subnet: '203.0.113.129/24' });
      const inbound = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '0.0.0.0', source_prefix: 0 });
      const identity = validateIncomingEcs(inbound);
      return Response.json({
        fixed: fixed.ecs,
        incomingPrefix: identity?.source_prefix,
        preservedZero: getEcs(applyOutgoingEcs(fixed, inbound, identity, '198.51.100.1')),
        clientZero: getEcs(applyOutgoingEcs(policy({ mode: 'client', upstreams: ['resolver'], ipv4Prefix: 0 }), query(), null, '198.51.100.1')),
      });
    }
    if (action === 'fixed-cap') {
      const fixed = policy({ mode: 'fixed', upstreams: ['resolver'], subnet: '203.0.113.129/24' });
      const ipv4 = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '198.51.100.129', source_prefix: 32 });
      const ipv6 = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '2001:db8:abcd:1234::1', source_prefix: 128 });
      const ipv4Identity = validateIncomingEcs(ipv4), ipv6Identity = validateIncomingEcs(ipv6);
      return Response.json({
        ipv4: getEcs(applyOutgoingEcs(fixed, ipv4, ipv4Identity, '192.0.2.1')),
        ipv6: getEcs(applyOutgoingEcs(fixed, ipv6, ipv6Identity, '2001:db8::1')),
      });
    }
    if (action === 'native-application') {
      const incoming = setEcs(setEdns(query(), { udp_payload_size: 1232, options: [{ code: 65001, data: [7] }] }), { address: '198.51.100.129', source_prefix: 32 });
      const requestWire = encodeMessage(incoming);
      let sent;
      const isolated = createIsolatedPorts();
      const network = Object.freeze({ ...isolated.network, async fetch(request) {
        try {
          const queryWire = new Uint8Array(await request.arrayBuffer());
          const queryMessage = parseMessage(queryWire);
          sent = parseMessage(queryWire);
          const response = parseMessage(buildResponse(queryMessage, { answers: [{ name: 'ecs.example', rtype: TYPES.A, class: 1, ttl: 45, rdata: { A: { addr: '192.0.2.45' } } }] }));
          const sentEcs = getEcs(queryMessage);
          setEdns(response, { udp_payload_size: 1232 });
          setEcs(response, { ...sentEcs, scope_prefix: 16 });
          return new Response(encodeMessage(response), { headers: { 'content-type': 'application/dns-message' } });
        } catch (error) { nativeNetworkFailure = String(error?.stack ?? error); throw error; }
      } });
      const ports = Object.freeze({ ...isolated, network });
      const config = { version: 1, resources: { dns: {
        upstreams: { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } },
        ecs: { mode: 'fixed', upstreams: ['resolver'], subnet: '203.0.113.9/24' },
        cache: { read: false, write: false, maxTtl: 0 },
      } }, steps: [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }] };
      const responseWire = await executeDnsPlan(requestWire, config, { ports });
      const clientResponse = parseMessage(responseWire);
      return Response.json({ sent: getEcs(sent), sentEdns: getEdns(sent), client: getEcs(clientResponse), answer: clientResponse.answers.map(record => [record.rtype, record.ttl, record.rdata.A.addr]) });
    }
    if (action === 'cap') {
      const incoming = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '198.51.100.129', source_prefix: 24 });
      const identity = validateIncomingEcs(incoming);
      return Response.json({
        capped: getEcs(applyOutgoingEcs(policy({ mode: 'client', upstreams: ['resolver'], ipv4Prefix: 16 }), incoming, identity, undefined)),
        anonymized: getEcs(applyOutgoingEcs(policy({ mode: 'client', upstreams: ['resolver'], ipv4Prefix: 0 }), incoming, identity, undefined)),
      });
    }
    if (action === 'invalid') {
      const duplicate = setEdns(query(), { udp_payload_size: 1232, options: [
        { code: 8, data: [0, 1, 24, 0, 198, 51, 100] }, { code: 8, data: [0, 1, 24, 0, 198, 51, 100] },
      ] });
      const scoped = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '198.51.100.129', source_prefix: 24, scope_prefix: 8 });
      const malformed = [
        [0, 1, 33, 0, 198, 51, 100, 129],
        [0, 2, 129, 0, ...Array(17).fill(0)],
        [0, 1, 17, 0, 198, 51, 129],
      ].map(data => setEdns(query(), { udp_payload_size: 1232, options: [{ code: 8, data }] }));
      return Response.json({
        duplicate: rejected(() => validateIncomingEcs(duplicate)),
        scoped: rejected(() => validateIncomingEcs(scoped)),
        malformed: malformed.map(value => rejected(() => validateIncomingEcs(value))),
        v4Prefix: rejected(() => policy({ mode: 'client', upstreams: ['resolver'], ipv4Prefix: 25 })),
        v6Prefix: rejected(() => policy({ mode: 'client', upstreams: ['resolver'], ipv6Prefix: 57 })),
        fixedPrefix: rejected(() => policy({ mode: 'fixed', upstreams: ['resolver'], subnet: '203.0.113.1/25' })),
        unknownUpstream: rejected(() => configureDnsResources({ upstreams, ecs: { mode: 'client', upstreams: ['missing'] } }, limits)),
      });
    }
    if (action === 'response') {
      const incoming = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '198.51.100.129', source_prefix: 32 });
      const identity = validateIncomingEcs(incoming);
      const sent = applyOutgoingEcs(policy({ mode: 'client', upstreams: ['resolver'] }), incoming, identity, undefined);
      const validResponse = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '198.51.100.0', source_prefix: 24, scope_prefix: 16 });
      const wrongIdentity = setEcs(setEdns(query(), { udp_payload_size: 1232 }), { address: '192.0.2.0', source_prefix: 24 });
      const excessiveScope = setEdns(query(), { udp_payload_size: 1232, options: [{ code: 8, data: [0, 1, 24, 33, 198, 51, 100] }] });
      return Response.json({
        validResponseAccepted: validateEcsResponse(validResponse, sent) === validResponse,
        restored: getEcs(finalizeEcsResponse(validResponse, identity)),
        wrongIdentityRejected: rejected(() => validateEcsResponse(wrongIdentity, sent)),
        excessiveScopeRejected: rejected(() => validateEcsResponse(excessiveScope, sent)),
      });
    }
    return Response.json({ error: 'unknown action' }, { status: 400 });
  } catch (error) { return Response.json({ error: String(error?.message ?? error), nativeNetworkFailure }, { status: 400 }); }
} };
