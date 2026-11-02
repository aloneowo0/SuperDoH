import { operations } from '../../lib/dns/records.js';
import { createDnsSession } from '../../lib/dns/session.js';
import { encodeMessage, parseMessage } from '../../lib/dns-wasm/index.js';
import { compileCondition } from '../../src/native/conditions.js';

export default { async fetch(request) {
  try {
    const body = await request.json();
    const { operation, input, queryWire, responseWire, limits, preRewrite } = body;
    const configLimits = { maxQueryBytes: 4096, maxResponseBytes: 16384, maxRecords: 16, ...limits };
    const signal = new AbortController().signal, platform = {}, session = createDnsSession();
    let work = 0;
    const budget = { spendWork(amount = 1) { work += amount; } };
    let state = session.initialize(Uint8Array.from(queryWire), { limits: configLimits, signal, platform });
    if (responseWire) state = session.commit(state, { candidate: { response: parseMessage(Uint8Array.from(responseWire)) } }, {}, { limits: configLimits, signal, platform });
    const predicate = {
      compile(source) { return compileCondition(source, configLimits); },
      evaluate(plan, bindings) { return plan.evaluate(bindings, { spendWork: amount => budget.spendWork(amount) }); },
    };
    const contextFor = view => ({ view, libraryConfig: {}, transaction: session.begin(state), platform, signal, limits: configLimits, budget, predicate, services: {} });
    if (preRewrite) {
      const view = session.view(state), validateContext = { view, libraryConfig: {}, limits: configLimits, predicate, resolveResource() { throw new TypeError('No external resources are configured.'); } };
      const result = await operations.rewriteQuery.execute(operations.rewriteQuery.validate(preRewrite, validateContext), contextFor(view));
      state = session.commit(state, result, session.begin(state), { limits: configLimits, signal, platform });
    }
    const view = session.view(state), op = operations[operation];
    const validated = op.validate(input, { view, libraryConfig: {}, limits: configLimits, predicate });
    const result = await op.execute(validated, contextFor(view));
    const sameResponse = !result.candidate?.response || result.candidate.response === view.response;
    state = session.commit(state, result, session.begin(state), { limits: configLimits, signal, platform });
    const current = session.view(state);
    return Response.json({ query: Array.from(encodeMessage(current.query)), response: current.response ? Array.from(session.finish(state)) : null,
      records: current.response ? [...current.response.answers, ...current.response.authority, ...current.response.additional].map(rr => ({ name: rr.name, rtype: rr.rtype, ttl: rr.ttl })) : null,
      flags: current.response?.flags, queryIdentity: current.original.questions[0], work, sameResponse });
  } catch (error) { return Response.json({ error: error.message }, { status: 400 }); }
} };
