import { EchProbeError, parseEchConfigList, probeEch } from '../dist/entry/index.workerd.js';
import {
  parseTrustAnchors,
  probeEch as probeEchPolymorphic,
  probeEchVerified,
} from '../dist/entry/verified.workerd.js';
import { parseEchConfigList as parseConfigOnly } from '../dist/config.js';
import { runSuite } from './suite.mjs';

export default {
  async fetch(request) {
    if (request.method !== 'POST') return new Response('POST fixture JSON', { status: 405 });
    try {
      if (typeof process !== 'undefined') throw new Error('process global leaked into no_nodejs_compat workerd');
      if (typeof Buffer !== 'undefined') throw new Error('Buffer global leaked into no_nodejs_compat workerd');

      const fixture = await request.json();
      const result = await runSuite(fixture);

      // Verify pre-cancelled signals abort cleanly without touching cloudflare:sockets across all entrypoints
      for (const [label, fn] of [
        ['main.probeEch', (signal) => probeEch({ hostname: 'example.test', signal })],
        ['verified.probeEchVerified', (signal) => probeEchVerified({ hostname: 'example.test', signal })],
        ['verified.probeEch', (signal) => probeEchPolymorphic({ hostname: 'example.test', verifyCertificate: true, signal })],
      ]) {
        const controller = new AbortController();
        controller.abort();
        let caught;
        try {
          await fn(controller.signal);
        } catch (err) {
          caught = err;
        }
        if (!(caught instanceof EchProbeError) || caught.code !== 'ABORTED') {
          throw new Error(`${label} did not abort on pre-aborted signal: ${caught}`);
        }
      }

      // Verify main probeEch throws clear TypeError when passed verifyCertificate: true
      let guardThrown = false;
      try {
        await probeEch({ hostname: 'example.test', verifyCertificate: true });
      } catch (err) {
        guardThrown = err instanceof TypeError && /verified/i.test(err.message);
      }
      if (!guardThrown) throw new Error('main workerd probeEch did not reject verifyCertificate: true');

      // Verify ./config and parseTrustAnchors inside workerd
      const raw = Uint8Array.from(atob(fixture.meta.base64), (c) => c.charCodeAt(0));
      if (parseEchConfigList(raw).base64 !== fixture.meta.base64) throw new Error('main parseEchConfigList mismatch');
      if (parseConfigOnly(raw).base64 !== fixture.meta.base64) throw new Error('config subpath mismatch');
      const roots = parseTrustAnchors();
      if (roots.length < 100) throw new Error(`expected >=100 default roots, got ${roots.length}`);

      return Response.json({
        ...result,
        preCancelledOk: true,
        guardOk: true,
        defaultRoots: roots.length,
      });
    } catch (error) {
      return Response.json({ error: error?.stack || String(error) }, { status: 500 });
    }
  },
};
