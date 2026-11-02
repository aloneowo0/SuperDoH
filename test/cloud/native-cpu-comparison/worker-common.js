import { cases } from './fixtures.mjs';

const suite = 'native-cpu-comparison-v1';
const maxRequestBytes = 4096;
const routePattern = /^\/run\/(fixed-a-answer|fixed-aaaa-answer)\/(0[1-9]|10)$/;

function json(status, value) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'access-control-allow-origin': '*',
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
    },
  });
}

async function readBoundedText(request) {
  const declared = request.headers.get('content-length');
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > maxRequestBytes)) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > maxRequestBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { return null; }
}

async function tokenMatches(actual, expected) {
  if (typeof actual !== 'string' || typeof expected !== 'string') return false;
  const encoder = new TextEncoder();
  const actualBytes = encoder.encode(actual);
  const expectedBytes = encoder.encode(expected);
  if (actualBytes.byteLength !== expectedBytes.byteLength || expectedBytes.byteLength < 32 || expectedBytes.byteLength > 256) return false;
  return crypto.subtle.timingSafeEqual(actualBytes, expectedBytes);
}

export function createCpuComparisonWorker({ variant, execute }) {
  if (variant !== 'baseline' && variant !== 'candidate') throw new TypeError('Invalid CPU comparison variant.');
  if (typeof execute !== 'function') throw new TypeError('CPU comparison executor is required.');

  return {
    async fetch(request, env) {
      const cors = request.headers.get('origin') === 'null';
      const url = new URL(request.url);
      const route = routePattern.exec(url.pathname);
      if (!cors) return json(403, { suite, error: 'origin-denied' });
      if (url.search || url.hash || !route) return json(404, { suite, error: 'not-found' });
      if (request.method !== 'POST') return json(404, { suite, error: 'not-found' });
      if (request.headers.has('authorization') || request.headers.has('cookie')) return json(400, { suite, error: 'unexpected-header' });
      if (request.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'text/plain') {
        return json(415, { suite, error: 'unsupported-content-type' });
      }
      const expiry = Number(env.CPU_BENCH_EXPIRES_AT);
      if (!Number.isFinite(expiry) || expiry < Date.now()) return json(410, { suite, error: 'expired' });
      const bodyText = await readBoundedText(request);
      if (bodyText === null) return json(413, { suite, error: 'body-too-large' });
      let body;
      try { body = JSON.parse(bodyText); }
      catch { return json(400, { suite, error: 'invalid-body' }); }
      if (!body || typeof body !== 'object' || Array.isArray(body) ||
          Object.keys(body).sort().join(',') !== 'caseId,sample,token') {
        return json(400, { suite, error: 'invalid-body' });
      }
      if (!await tokenMatches(body.token, env.CPU_BENCH_TOKEN)) return json(401, { suite, error: 'unauthorized' });
      const testCase = cases.find(item => item.id === route[1]);
      const sample = Number(route[2]);
      if (!testCase || body.caseId !== testCase.id || body.sample !== sample) return json(400, { suite, error: 'case-mismatch' });

      try {
        const queryWire = Uint8Array.from(testCase.queryHex.match(/../g), byte => Number.parseInt(byte, 16));
        const resultWire = await execute(queryWire, testCase, env);
        if (!ArrayBuffer.isView(resultWire) || resultWire.BYTES_PER_ELEMENT !== 1) return json(500, { suite, error: 'invalid-result' });
        const responseBytes = new Uint8Array(resultWire.buffer, resultWire.byteOffset, resultWire.byteLength);
        const digest = await crypto.subtle.digest('SHA-256', responseBytes);
        const wireSha256 = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
        return json(200, { suite, variant, caseId: testCase.id, sample, wireSha256 });
      } catch {
        return json(500, { suite, error: 'execution-failed' });
      }
    },
  };
}
