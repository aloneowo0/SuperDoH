import { executeDnsPlan, RuleError } from '../src/index.js';
import type { FailureEvent } from '../src/rules/types.js';
import type { RequestContext } from '../lib/library-protocol.js';

const config = { version: 1, steps: [
  { library: 'dns', operation: 'answer', input: { records: [
    { name: 'example.com', type: 'A', ttl: 60, rdata: { A: { addr: '192.0.2.1' } } },
  ] } },
  { end: 'return' },
] };
const context: RequestContext = {
  client: { ip: '203.0.113.9', asn: 64512, country: 'DE' },
  edge: { colo: 'FRA' },
};
const response: Promise<Uint8Array> = executeDnsPlan(new Uint8Array(), config, {
  requestId: 'typed-request',
  signal: new AbortController().signal,
  context,
  onEvent(event: FailureEvent) {
    const code: string = event.code;
    const disposition: 'terminated' | 'rolled_back_continue' = event.disposition;
    // @ts-expect-error Failure event identity is immutable.
    event.requestId = 'changed';
    // @ts-expect-error Nested step locations are immutable.
    event.location.steps.push(2);
    void [code, disposition];
  },
  embedded: { domainLists: {}, ipLists: {} },
  bindings: { LIST_URL: 'https://lists.example/selected.txt' },
});

// @ts-expect-error Cancellation must be an AbortSignal.
executeDnsPlan(new Uint8Array(), config, { signal: 'cancel' });
// @ts-expect-error Request context accepts only validated client/edge metadata.
executeDnsPlan(new Uint8Array(), config, { context: { headers: { authorization: 'secret' } } });
// @ts-expect-error A registry must provide the full trusted static registry shape.
executeDnsPlan(new Uint8Array(), config, { registry: new Map() });

try { await response; } catch (error) { if (!(error instanceof RuleError)) throw error; }
