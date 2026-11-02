import { executeDnsPlan } from '../../../src/native/application.js';
import { nameValue, resolveName } from '../../../src/rules/values.js';
import { buildQuery, parseMessage, encodeMessage, decodeRdata } from '../../../lib/dns-wasm/index.js';

const check = (condition, label) => { if (!condition) throw Error(label); };
const fails = async (fn, code) => {
  try { await fn(); }
  catch (error) { check(!code || error.code === code, `unexpected error ${error.code}`); return; }
  throw Error('accepted invalid input');
};
const record = (name, addr = '192.0.2.1') => ({ name, type: 'A', ttl: 60, rdata: { A: { addr } } });
const answer = records => ({ library: 'dns', operation: 'answer', input: { records } });
const invoke = (steps, options = {}) => {
  const queryName = options.queryName ?? 'source.example';
  const queryWire = buildQuery(queryName);
  const config = {
    version: 1,
    ...(options.upstreamRecords ? { resources: { dns: { upstreams: { resolver: { transport: 'https', url: 'https://resolver.fixture.invalid/dns-query' } }, cache: { read: false, write: false } } } } : {}),
    steps: [...steps, { end: 'return' }],
  };
  const calls = { network: 0 };
  const ports = Object.freeze({
    clock: Object.freeze({ now: () => Date.now(), setTimeout: (fn, ms) => setTimeout(fn, ms), clearTimeout: handle => clearTimeout(handle) }),
    network: Object.freeze({
      async fetch(request) {
        calls.network++;
        const wire = new Uint8Array(await request.arrayBuffer());
        const query = parseMessage(wire);
        const message = { ...query, flags: (options.flags ?? 0x81b0) & ~15 | (options.rcode ?? 0), answers: [], authority: [], additional: [] };
        for (const raw of options.upstreamRecords ?? []) {
          const row = { name: raw.name, rtype: raw.type, class: raw.class ?? 1, ttl: raw.ttl, rdata: raw.type === 41 ? { Opt: { options: [] } } : decodeRdata(raw.type, Uint8Array.from(raw.data)) };
          message[raw.section === 1 ? 'authority' : raw.section === 2 ? 'additional' : 'answers'].push(row);
        }
        return new Response(encodeMessage(message), { headers: { 'Content-Type': 'application/dns-message' } });
      },
      async queryTcp() { throw new Error('Unexpected TCP query in name-value vector'); },
    }),
    cache: Object.freeze({ async get() { return undefined; }, async put() {} }),
  });
  const events = [];
  return executeDnsPlan(queryWire, config, { ports, limits: options.limits, onEvent: event => events.push(event) }).then(response => ({ response, calls, events, config }));
};
const read = wire => {
  const packet = parseMessage(wire);
  return { ...packet, records: [
    ...packet.answers.map(row => ({ name: row.name, type: row.rtype, ttl: row.ttl, data: 'A' in row.rdata ? row.rdata.A.addr.split('.').map(Number) : [] })),
    ...packet.authority.map(row => ({ name: row.name, type: row.rtype, ttl: row.ttl, data: [] })),
    ...packet.additional.map(row => ({ name: row.name, type: row.rtype, ttl: row.ttl, data: [] })),
  ] };
};

export async function runCore() {
  const results = [];
  const test = async (name, fn) => {
    try { await fn(); results.push({ name, passed: true }); }
    catch (error) { results.push({ name, passed: false, error: String(error.code ?? error.message).slice(0, 128) }); }
  };

  await test('bounded-name-values', async () => {
    check(nameValue('Example.COM.') === 'example.com', 'literal normalization');
    check(resolveName(nameValue({ from: 'original.name' }), { current: { name: 'current.example' }, original: { name: 'source.example' } }) === 'source.example', 'original reference');
    for (const value of [null, {}, { from: 'client.ip' }, { from: 'original.name', extra: true }, [], '$original.name']) await fails(() => nameValue(value));
    await fails(() => invoke([answer([record({ from: 'response.name' })])]), 'INVALID_CONFIG');
  });

  await test('answer-and-query-references', async () => {
    const { response } = await invoke([
      { library: 'dns', operation: 'rewriteQuery', input: { name: 'current.example' } },
      answer([record({ from: 'original.name' }), record({ from: 'query.name' }, '192.0.2.2')]),
    ]);
    const packet = read(response);
    check(packet.questions[0].name === 'source.example' && packet.records[0].name === 'source.example' && packet.records[1].name === 'current.example', 'question or owners changed');
  });

  await test('add-replace-materialization', async () => {
    const { response } = await invoke([
      answer([record('old.example')]),
      { library: 'dns', operation: 'replaceRecords', input: { where: 'input.item.type == 1', records: [record({ from: 'original.name' })] } },
      { library: 'dns', operation: 'addRecords', input: { records: [record({ from: 'query.name' }, '192.0.2.2')] } },
    ]);
    check(read(response).records.every(row => row.name === 'source.example'), 'record materialization');
  });

  await test('rename-and-original-query-restore', async () => {
    const { response } = await invoke([
      answer([record('old.example')]),
      { library: 'dns', operation: 'rewriteQuery', input: { name: 'preferred.example' } },
      { library: 'dns', operation: 'setRecordName', input: { name: { from: 'original.name' }, where: 'input.item.type == 1' } },
      { library: 'dns', operation: 'rewriteQuery', input: { name: 'source.example' } },
    ]);
    const packet = read(response);
    check(packet.questions[0].name === 'source.example' && packet.records[0].name === 'source.example', 'original query or owner restore');
  });

  await test('unreachable-invalid-reference-preflight', async () => {
    await fails(() => invoke([{
      if: 'false',
      then: [answer([record({ from: 'response.name' })])],
      else: [answer([record('source.example')])],
    }]), 'INVALID_CONFIG');
    await fails(() => invoke([{ library: 'dns', operation: 'setRecordName', input: { name: { from: 'original.name' } } }]), 'INVALID_CONFIG');
  });

  await test('optional-size-rollback', async () => {
    const { response, events } = await invoke([
      answer([record({ from: 'original.name' })]),
      { library: 'dns', operation: 'addRecords', onError: 'continue', input: { records: [{ name: { from: 'original.name' }, type: 'TXT', ttl: 60, rdata: { Txt: ['x'.repeat(200)] } }] } },
    ], { limits: { maxResponseBytes: 100 } });
    check(read(response).records.length === 1, 'failed candidate was committed');
    check(events.some(event => event.disposition === 'rolled_back_continue'), 'rollback event missing');
  });

  await test('response-size-and-config-immutability', async () => {
    const longName = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(50)].join('.');
    const config = { version: 1, steps: [...[answer([record({ from: 'query.name' })])], { end: 'return' }] };
    const before = JSON.stringify(config);
    await fails(() => executeDnsPlan(buildQuery(longName), config, { limits: { maxResponseBytes: 100 } }), 'RESOURCE_LIMIT');
    const result = await executeDnsPlan(buildQuery('source.example'), config);
    check(read(result).records[0].name === 'source.example', 'valid config failed after previous call');
    check(JSON.stringify(config) === before, 'config mutated');
  });

  await test('rename-invalidates-old-and-new-signatures', async () => {
    const signer = [7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0];
    const signature = [0, 1, 8, 2, 0, 0, 0, 60, 119, 53, 148, 0, 59, 154, 202, 0, 0, 1, ...signer, 1];
    const upstreamRecords = [
      { name: 'old.example', type: 1, ttl: 60, data: [192, 0, 2, 1] },
      ...['old.example', 'source.example', 'unrelated.example'].map(name => ({ name, type: 46, ttl: 60, data: signature })),
      { name: '.', type: 41, class: 1232, ttl: 0x01008000, section: 2, data: [] },
    ];
    const { response } = await invoke([
      { library: 'dns', operation: 'query', input: { upstream: 'resolver' } },
      { library: 'dns', operation: 'setRecordName', input: { name: { from: 'original.name' }, where: 'input.item.type == 1' } },
    ], { upstreamRecords, flags: 0x81b0 });
    const packet = read(response);
    check(!(packet.flags & 0x20), 'AD not cleared');
    check(packet.records.filter(row => row.type === 46).map(row => row.name).join(',') === 'unrelated.example', 'changed RRset signatures retained');
    check(packet.records.find(row => row.type === 41).ttl === 0x01008000, 'EDNS TTL changed');
  });

  await test('protected-records-and-noop', async () => {
    const upstreamRecords = [
      { name: 'source.example', type: 1, ttl: 60, data: [192, 0, 2, 1] },
      { name: '.', type: 41, class: 1232, ttl: 0, section: 2, data: [] },
    ];
    const base = [{ library: 'dns', operation: 'query', input: { upstream: 'resolver' } }];
    await fails(() => invoke([...base, { library: 'dns', operation: 'removeRecords', input: { where: 'input.item.type == 41' } }], { upstreamRecords }), 'INVALID_STATE');
    const { response } = await invoke([...base, { library: 'dns', operation: 'setRecordName', input: { name: 'alias.example', where: 'input.item.type == 28' } }], { upstreamRecords, flags: 0x81b0 });
    const packet = read(response);
    check(packet.flags & 0x20, 'no-op cleared AD');
    check(packet.records.some(row => row.type === 41), 'no-op lost EDNS');
  });

  return { passed: results.every(result => result.passed), results };
}
