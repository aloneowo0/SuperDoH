export const cases = Object.freeze([
  Object.freeze({
    id: 'fixed-a-answer',
    sampleCount: 10,
    queryHex: '9abc01100001000000000000067265636f7264076578616d706c650000010001',
    expectedWireHex: '9abc81100001000100000000067265636f7264076578616d706c650000010001067265636f7264076578616d706c6500000100010000003c0004c0000207',
    expectedWireSha256: '680274158c02ec570c8fef5d6f420410575a569756baf68c6bd37c8d76f10c62',
    record: { name: 'record.example', type: 'A', class: 1, ttl: 60, rdata: { A: { addr: '192.0.2.7' } } },
  }),
  Object.freeze({
    id: 'fixed-aaaa-answer',
    sampleCount: 10,
    queryHex: '5678011000010000000000000162076578616d706c6500001c0001',
    expectedWireHex: '5678811000010001000000000162076578616d706c6500001c00010162076578616d706c6500001c000100000078001020010db8000000000000000000000007',
    expectedWireSha256: '6b2f4bdde46b9805816fe278a28602ace70c51e079777334be20d71220b3898f',
    record: { name: 'b.example', type: 'AAAA', class: 1, ttl: 120, rdata: { Aaaa: { addr: '2001:db8::7' } } },
  }),
]);

export const limits = Object.freeze({
  maxExecutionTimeMs: 3000,
  maxWork: 65536,
  maxQueryBytes: 4096,
  maxResponseBytes: 16384,
});

export const nativeConfiguration = testCase => ({
  version: 1,
  steps: [
    { library: 'dns', operation: 'answer', input: { records: [testCase.record] } },
    { end: 'return' },
  ],
});

export const legacyEnvironment = testCase => ({
  DNS_LIMITS: JSON.stringify(limits),
  DNS_RULE_CPU_BENCH: JSON.stringify({
    order: 0,
    rules: [{ actions: [{ type: 'answer', records: [testCase.record] }] }],
  }),
});

export const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
