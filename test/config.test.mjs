import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import esbuild from 'esbuild';

import {
  DEFAULT_DNS302_DOMAINS_URL,
  DNS302_DIRECT_TLDS,
  FASTLY_SOURCE_CIDRS,
  GOOGLE_RELAY_SUPPLEMENT_IPS,
  VERCEL_CIDRS,
  YOUTUBE_GGC_DOMAINS,
  YOUTUBE_HYBRID_DOMAINS,
  compileCidrIntervals,
  extractCealingGoogleRules,
  extractDns302Domains,
  fetchRemoteText,
  generateCidrsTs,
  generateDns302DomainsTs,
  generateGoogleProxyTs,
  syncData,
} from '../scripts/sync-data.mjs';
import { compileTestCidrs, matchTestIp } from './helpers/cidr-test-utils.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function withTempDir(fn) {
  return async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-cfg-test-'));
    try {
      await fn(tmpDir);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

const STUB_RUNTIME_OPTS = {
  platform: 'neutral',
  conditions: ['browser'],
  mainFields: ['browser', 'module', 'main'],
  plugins: [
    {
      name: 'stub-network-deps',
      setup(build) {
        build.onResolve({ filter: /^(cloudflare:sockets|@superdoh\/ech-probe)$/ }, (args) => ({
          path: args.path,
          namespace: 'stub-net',
        }));
        build.onLoad({ filter: /.*/, namespace: 'stub-net' }, () => ({
          contents:
            'export function probeEch() {} export function probeWithConnect() {} export function connect() {}',
          loader: 'js',
        }));
      },
    },
  ],
};

async function bundleAndImportTs(relPath, opts = {}) {
  const result = await esbuild.build({
    entryPoints: [path.join(REPO_ROOT, relPath)],
    bundle: true,
    format: 'esm',
    platform: opts.platform ?? 'neutral',
    mainFields: opts.mainFields ?? ['module', 'main'],
    ...(opts.conditions ? { conditions: opts.conditions } : {}),
    ...(opts.external ? { external: opts.external } : {}),
    ...(opts.plugins ? { plugins: opts.plugins } : {}),
    write: false,
  });
  const code = result.outputFiles[0].text;
  const dataUrl = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
  return import(dataUrl);
}

function assertCompiledCidrsInvariants(name, compiled) {
  assert.ok(compiled && typeof compiled === 'object', `${name} must be an object`);
  assert.ok(compiled.v4 instanceof Uint32Array, `${name}.v4 must be a Uint32Array`);
  assert.equal(compiled.v4.length % 2, 0, `${name}.v4 length must be even`);

  for (let i = 0; i < compiled.v4.length; i += 2) {
    const start = compiled.v4[i];
    const end = compiled.v4[i + 1];
    assert.ok(start <= end, `${name}.v4[${i / 2}] start (${start}) <= end (${end})`);
    if (i > 0) {
      const prevEnd = compiled.v4[i - 1];
      assert.ok(
        prevEnd + 1 < start,
        `${name}.v4[${i / 2}] must be strictly ascending and non-adjacent (prevEnd=${prevEnd}, start=${start})`,
      );
    }
  }

  assert.ok(Array.isArray(compiled.v6), `${name}.v6 must be an array`);
  const maxV6 = (1n << 128n) - 1n;
  for (let i = 0; i < compiled.v6.length; i++) {
    const pair = compiled.v6[i];
    assert.ok(Array.isArray(pair) && pair.length === 2, `${name}.v6[${i}] must be a 2-tuple`);
    const [start, end] = pair;
    assert.equal(typeof start, 'bigint', `${name}.v6[${i}][0] must be bigint`);
    assert.equal(typeof end, 'bigint', `${name}.v6[${i}][1] must be bigint`);
    assert.ok(start >= 0n && end <= maxV6 && start <= end, `${name}.v6[${i}] range invalid`);
    if (i > 0) {
      const prevEnd = compiled.v6[i - 1][1];
      assert.ok(
        prevEnd + 1n < start,
        `${name}.v6[${i}] must be strictly ascending and non-adjacent`,
      );
    }
  }
}

function uint32ToBytes(n) {
  return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}

function bigIntToV6Bytes(bn) {
  const bytes = new Uint8Array(16);
  let v = bn;
  for (let i = 15; i >= 0; i--) {
    bytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return bytes;
}

function collectFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

describe('scripts/sync-data.mjs (offline pure transforms & sync)', () => {
  it('compileCidrIntervals sorts, deduplicates, and merges overlapping/adjacent IPv4 & IPv6 CIDRs', () => {
    const compiled = compileCidrIntervals([
      '10.0.1.0/24',
      '10.0.0.0/24',
      '10.0.0.0/23',
      '192.168.1.5/32',
      '192.168.1.6/32',
      '192.168.1.5/32',
      '2001:db8:0:1::/64',
      '2001:db8::/64',
      '2001:db8::/32',
      '::1/128',
      '::/128',
      '::ffff:192.0.2.0/120',
    ]);

    assert.deepEqual(compiled.v4Pairs, [
      0x0a000000, 0x0a0001ff,
      0xc0a80105, 0xc0a80106,
    ]);

    assert.deepEqual(compiled.v6Pairs, [
      [0n, 1n],
      [0x0000ffffc0000200n, 0x0000ffffc00002ffn],
      [0x20010db8000000000000000000000000n, 0x20010db8ffffffffffffffffffffffffn],
    ]);
  });

  it('compileCidrIntervals ignores comments, blanks, non-strings, and malformed CIDRs', () => {
    const compiled = compileCidrIntervals([
      '',
      '   ',
      '# 1.1.1.0/24',
      null,
      123,
      '10.0.0.0',
      '10.0.0.0/1/2',
      '999.0.0.1/24',
      '010.0.0.0/8',
      '10.0.0.0/33',
      '10.0.0.0/08',
      '2001:db8/32',
      '2001:db8:::1/64',
      '2001:db8::/129',
      '2001:db8::/064',
      '127.0.0.0/8',
      '0.0.0.0/32',
    ]);

    assert.deepEqual(compiled.v4Pairs, [
      0x00000000, 0x00000000,
      0x7f000000, 0x7fffffff,
    ]);
    assert.deepEqual(compiled.v6Pairs, []);

    const fullRange = compileCidrIntervals(['0.0.0.0/0', '::/0']);
    assert.deepEqual(fullRange.v4Pairs, [0, 0xffffffff]);
    assert.deepEqual(fullRange.v6Pairs, [[0n, (1n << 128n) - 1n]]);
  });

  it('generateCidrsTs emits valid TypeScript with CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS, FASTLY_CIDRS, and CN_CIDRS', async () => {
    const ts = generateCidrsTs({
      CF: ['1.1.1.0/24', '2606:4700::/32'],
      CFT: ['13.32.0.0/15'],
      META: ['57.144.44.0/24'],
      VRC: ['76.76.21.0/24'],
      FASTLY: ['146.75.0.0/16', '151.101.0.0/16', '199.232.0.0/16', '2a04:4e42::/32'],
      CN: ['180.163.150.0/23', '240e:983::/32'],
    });

    assert.match(ts, /import type \{ CompiledCidrs \} from '\.\.\/types\.js';/);
    assert.match(ts, /export const CF_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const CFT_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const META_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const VRC_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const FASTLY_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const CN_CIDRS: CompiledCidrs =/);
    assert.match(ts, /0x1010100, 0x10101ff/);
    assert.match(ts, /0x26064700000000000000000000000000n/);
    assert.match(ts, /0x2a044e42000000000000000000000000n/);

    const transformed = esbuild.transformSync(ts, { loader: 'ts', format: 'esm' });
    assert.match(transformed.code, /CF_CIDRS/);
    assert.match(transformed.code, /FASTLY_CIDRS/);
    assert.match(transformed.code, /CN_CIDRS/);

    const minimalTs = generateCidrsTs({ CF: ['1.1.1.0/24'] });
    assert.match(minimalTs, /export const FASTLY_CIDRS: CompiledCidrs =/);
    assert.match(minimalTs, /export const CN_CIDRS: CompiledCidrs =/);
    const minimalTransformed = esbuild.transformSync(minimalTs, { loader: 'ts', format: 'esm' });
    const minimalMod = await import(
      `data:text/javascript;base64,${Buffer.from(minimalTransformed.code).toString('base64')}`,
    );
    assert.ok(minimalMod.CN_CIDRS.v4 instanceof Uint32Array);
    assert.equal(minimalMod.CN_CIDRS.v4.length, 0);
    assert.deepEqual(minimalMod.CN_CIDRS.v6, []);
    assert.ok(minimalMod.FASTLY_CIDRS.v4 instanceof Uint32Array);
    assert.equal(minimalMod.FASTLY_CIDRS.v4.length, 6);
    assert.equal(minimalMod.FASTLY_CIDRS.v6.length, 1);
  });

  it('extractCealingGoogleRules separates YouTube hybrid H3 rule (top), SNI-blocked relay rules (v4Only=true), and SNI-unblocked GFE direct rules (v4Only=false) while excluding GGC domains', () => {
    assert.deepEqual(extractCealingGoogleRules(null), []);
    assert.deepEqual(extractCealingGoogleRules('not-an-array'), []);

    const rules = extractCealingGoogleRules([
      [['*example.org'], 'ex.org', '192.0.2.1'],
      [['*google.com'], 'g.cn', '[2001:db8::1]'],
      [['*google.com'], 'g.cn', ''],
      [
        ['#*google*', '*google.com#$', '^excluded.google.com', '*youtube.com', '*youtu.be', '*googlevideo.com', '*c.youtube.com', '*.ggpht.com'],
        'g.cn',
        '142.250.4.100',
      ],
      [['*gstatic.com', '*youtube.com'], 'g.cn', '142.250.4.100'],
      [['*gemini.google.com', '*googlevideo.com'], '', '47.102.115.14'],
    ]);

    assert.equal(rules.length, 3);

    // Rule 0 MUST be the YouTube hybrid H3 rule (v4 -> relay, v6 -> google.spacetime.cc.cd)
    const hybridRule = rules[0];
    assert.deepEqual(GOOGLE_RELAY_SUPPLEMENT_IPS, ['8.137.102.117']);
    assert.deepEqual(hybridRule.domains, [...YOUTUBE_HYBRID_DOMAINS]);
    assert.deepEqual(hybridRule.ips, ['8.137.102.117', '47.102.115.14']);
    assert.deepEqual(hybridRule.v6Ips, ['google.spacetime.cc.cd']);
    assert.equal(hybridRule.v4Only, false);
    assert.equal(hybridRule.h3Ipv6OnlyHint, true);

    // Rule 1 MUST be the v4Only relay rule without YouTube hybrid or GGC domains
    const relayRule = rules[1];
    assert.deepEqual(relayRule.ips, ['8.137.102.117', '47.102.115.14']);
    assert.equal(relayRule.v4Only, true);
    assert.ok(relayRule.domains.includes('gemini.google.com'));
    assert.ok(relayRule.domains.includes('=google.com'));
    assert.ok(relayRule.domains.includes('=google.com.hk'));
    assert.ok(relayRule.domains.includes('www.google.com'));
    for (const ytDomain of [...YOUTUBE_GGC_DOMAINS, ...YOUTUBE_HYBRID_DOMAINS]) {
      assert.ok(!relayRule.domains.includes(ytDomain), `relayRule must exclude ${ytDomain}`);
    }
    assert.equal(new Set(relayRule.domains).size, relayRule.domains.length);

    // Rule 2 MUST be the dual-stack direct GFE rule without bare 'google' TLD, relay, hybrid, or GGC domains
    const gcnRule = rules[2];
    assert.deepEqual(gcnRule.ips, ['142.250.4.100']);
    assert.equal(gcnRule.v4Only, false);
    assert.ok(!gcnRule.domains.includes('google'), 'Bare TLD token google must be stripped');
    assert.ok(gcnRule.domains.includes('google.com'));
    assert.ok(gcnRule.domains.includes('google.com.hk'));
    assert.ok(gcnRule.domains.includes('gstatic.com'));
    assert.ok(gcnRule.domains.includes('googleapis.com'));
    assert.ok(gcnRule.domains.includes('googleusercontent.com'));
    assert.ok(gcnRule.domains.includes('ytimg.com'));
    assert.ok(gcnRule.domains.includes('ggpht.com'));
    for (const ytDomain of [...YOUTUBE_GGC_DOMAINS, ...YOUTUBE_HYBRID_DOMAINS]) {
      assert.ok(!gcnRule.domains.includes(ytDomain), `gcnRule must exclude ${ytDomain}`);
    }
    assert.ok(!gcnRule.domains.some((d) => d.includes('^excluded')));
    assert.equal(new Set(gcnRule.domains).size, gcnRule.domains.length);
  });

  it('generateGoogleProxyTs emits valid TypeScript using YOUTUBE_GGC_DOMAINS, YOUTUBE_HYBRID_DOMAINS, GOOGLE_RELAY_DOMAINS, GOOGLE_DIRECT_DOMAINS, GoogleProxyRule, and deduplicated GOOGLE_MATCH_DOMAINS', () => {
    const ts = generateGoogleProxyTs([
      {
        domains: ['youtube.com', 'i.ytimg.com'],
        ips: ['8.137.102.117', '47.102.115.14'],
        v6Ips: ['google.spacetime.cc.cd'],
        v4Only: false,
        h3Ipv6OnlyHint: true,
      },
      { domains: ['gemini.google.com', '=google.com'], ips: ['8.137.102.117', '47.102.115.14'], v4Only: true },
      { domains: ['google.com', 'gstatic.com'], ips: ['google.spacetime.cc.cd'], v4Only: false },
    ]);

    assert.match(ts, /import type \{ GoogleProxyRule \} from '\.\.\/types\.js';/);
    assert.match(ts, /export const YOUTUBE_GGC_DOMAINS: readonly string\[\] =/);
    assert.match(ts, /export const YOUTUBE_HYBRID_DOMAINS: readonly string\[\] =/);
    assert.match(ts, /export const GOOGLE_RELAY_DOMAINS: readonly string\[\] =/);
    assert.match(ts, /export const GOOGLE_DIRECT_DOMAINS: readonly string\[\] =/);
    assert.match(ts, /export const GOOGLE_PROXY_RULES: readonly GoogleProxyRule\[\] =/);
    assert.match(ts, /export const GOOGLE_MATCH_DOMAINS: readonly string\[\] =/);
    assert.match(ts, /v6Ips: \['google\.spacetime\.cc\.cd'\]/);
    assert.match(ts, /h3Ipv6OnlyHint: true/);

    const transformed = esbuild.transformSync(ts, { loader: 'ts', format: 'esm' });
    assert.match(transformed.code, /YOUTUBE_GGC_DOMAINS/);
    assert.match(transformed.code, /YOUTUBE_HYBRID_DOMAINS/);
    assert.match(transformed.code, /GOOGLE_RELAY_DOMAINS/);
    assert.match(transformed.code, /GOOGLE_DIRECT_DOMAINS/);
    assert.match(transformed.code, /GOOGLE_PROXY_RULES/);
    assert.match(transformed.code, /GOOGLE_MATCH_DOMAINS/);

    const countGoogle = ts.match(/'google\.com'/g)?.length ?? 0;
    assert.equal(countGoogle, 3);
  });

  it(
    'syncData runs offline with injected fetchText, writes src/data files, and fails on empty inputs',
    withTempDir(async (tmpDir) => {
      const originalFetch = globalThis.fetch;
      let realFetchCalls = 0;
      globalThis.fetch = async () => {
        realFetchCalls++;
        throw new Error('Unexpected real network call in offline syncData test');
      };

      try {
        const res = await syncData({
          outDir: tmpDir,
          fetchText: async (url) => {
            if (url === DEFAULT_DNS302_DOMAINS_URL || url.includes('domain-list-custom')) {
              return '# dns302 domains\nbaidu.com\ntaobao.com\nfull:api.alibabacloud.com\n';
            }
            if (url.endsWith('/cloudflare.txt')) return '# cf\n1.1.1.0/24\n2606:4700::/32\n';
            if (url.endsWith('/cloudfront.txt')) return '13.32.0.0/15\n';
            if (url.endsWith('/facebook.txt')) return '57.144.44.0/24\n';
            if (url.endsWith('/cn.txt')) return '180.163.150.0/23\n240e:983::/32\n';
            if (url.endsWith('Cealing-Host.json')) {
              return JSON.stringify([[['*google.com'], 'g.cn', '142.250.4.100']]);
            }
            throw new Error(`Unexpected URL: ${url}`);
          },
        });

        assert.equal(realFetchCalls, 0);
        assert.equal(res.counts.CF, 2);
        assert.equal(res.counts.CFT, 1);
        assert.equal(res.counts.META, 1);
        assert.equal(res.counts.VRC, VERCEL_CIDRS.length);
        assert.equal(res.counts.FASTLY, FASTLY_SOURCE_CIDRS.length);
        assert.equal(res.counts.CN, 2);
        assert.equal(res.counts.googleRules, 1);
        assert.equal(res.counts.dns302Domains, 3);
        assert.ok(fs.existsSync(path.join(tmpDir, 'cidrs.ts')));
        assert.match(fs.readFileSync(path.join(tmpDir, 'cidrs.ts'), 'utf8'), /export const FASTLY_CIDRS: CompiledCidrs =/);
        assert.ok(fs.existsSync(path.join(tmpDir, 'google-proxy.ts')));
        assert.ok(fs.existsSync(path.join(tmpDir, 'dns302-domains.ts')));

        const skipDir = path.join(tmpDir, 'skip-cealing');
        const skipRes = await syncData({
          outDir: skipDir,
          skipCealing: true,
          skipDns302Domains: true,
          fetchText: async () => '1.1.1.0/24\n',
        });
        assert.equal(skipRes.googleProxyPath, null);
        assert.equal(skipRes.dns302DomainsPath, null);
        assert.equal(skipRes.counts.googleRules, 0);
        assert.equal(skipRes.counts.dns302Domains, 0);
        assert.ok(fs.existsSync(path.join(skipDir, 'cidrs.ts')));
        assert.equal(fs.existsSync(path.join(skipDir, 'google-proxy.ts')), false);
        assert.equal(fs.existsSync(path.join(skipDir, 'dns302-domains.ts')), false);

        await assert.rejects(
          () =>
            syncData({
              outDir: tmpDir,
              skipCealing: true,
              skipDns302Domains: true,
              fetchText: async () => '# only comments\n\n',
            }),
          /returned 0 CIDRs/,
        );

        await assert.rejects(
          () =>
            syncData({
              outDir: tmpDir,
              skipDns302Domains: true,
              fetchText: async (url) => (url.endsWith('Cealing-Host.json') ? '[]' : '1.1.1.0/24\n'),
            }),
          /returned 0 Google proxy rules/,
        );

        await assert.rejects(
          () =>
            syncData({
              outDir: tmpDir,
              skipCealing: true,
              fetchText: async (url) =>
                url.includes('domain-list-custom') ? '# only comments\nregexp:^foo\n' : '1.1.1.0/24\n',
            }),
          /returned 0 domains/,
        );
      } finally {
        globalThis.fetch = originalFetch;
      }
    }),
  );

  it('extractDns302Domains and generateDns302DomainsTs filter unsafe rules, fold parent suffixes, and emit blob-based TS', () => {
    const sample = [
      '# comment',
      '',
      'domain:Baidu.COM.',
      'map.baidu.com',
      'full:www.baidu.com',
      'domain:qq.com:@cn',
      'domain:ad.qq.com:@ads',
      'domain:track.example.com:@telemetry',
      'domain:overseas.example.com:@!cn',
      'full:api.alibabacloud.com',
      'full:dup.only.org',
      'domain:dup.only.org',
      'regexp:^.*\\.cn$',
      'keyword:taobao',
      'top',
      'wang',
      'ms',
      'alibaba',
      'cn',
      'edu.cn',
      'gov.cn',
      'xn--fiqs8s',
      'test.xn--fiqs8s',
      'lenovo.com.cdn.cloudflare.net',
      'foo.cloudfront.net',
      'bar.akamaized.net',
      'baz.vercel.app',
      'bad_label.com',
      '-bad.com',
      'bad-.com',
      'taobao.com',
      'taobao.com',
    ].join('\n');

    const extracted = extractDns302Domains(sample);
    assert.deepEqual(extracted.tlds, [...DNS302_DIRECT_TLDS]);
    assert.deepEqual(extracted.suffixes, ['baidu.com', 'dup.only.org', 'qq.com', 'taobao.com']);
    assert.deepEqual(extracted.exact, ['api.alibabacloud.com']);

    const ts = generateDns302DomainsTs(extracted);
    assert.match(ts, /export const DNS302_DIRECT_TLDS: readonly string\[\] =/);
    assert.match(ts, /export const DNS302_EXACT_DOMAINS: readonly string\[\] =/);
    assert.match(ts, /export const DNS302_SUFFIX_BLOB: string = `baidu\.com\ndup\.only\.org\nqq\.com\ntaobao\.com`;/);
    const transformed = esbuild.transformSync(ts, { loader: 'ts', format: 'esm' });
    assert.match(transformed.code, /DNS302_SUFFIX_BLOB/);
  });

  it('fetchRemoteText enforces redirect hop limit (<=5), rejects non-200 & missing Location, and leaks zero timers on malformed proxy URLs', async () => {
    let reqCount = 0;
    const server = http.createServer((req, res) => {
      reqCount++;
      if (req.url === '/hop0') { res.writeHead(302, { Location: '/hop1' }); res.end(); return; }
      if (req.url === '/hop1') { res.writeHead(301, { Location: '/hop2' }); res.end(); return; }
      if (req.url === '/hop2') { res.writeHead(307, { Location: '/hop3' }); res.end(); return; }
      if (req.url === '/hop3') { res.writeHead(308, { Location: '/hop4' }); res.end(); return; }
      if (req.url === '/hop4') { res.writeHead(303, { Location: '/hop5' }); res.end(); return; }
      if (req.url === '/hop5') { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('ok-5-hops'); return; }
      if (req.url === '/loop') { res.writeHead(302, { Location: '/loop' }); res.end(); return; }
      if (req.url === '/err500') { res.writeHead(500); res.end('boom'); return; }
      if (req.url === '/noloc') { res.writeHead(302); res.end(); return; }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;

    let proxyHits = 0;
    const proxyServer = http.createServer((req, res) => {
      proxyHits++;
      if (req.url === `${base}/hop5`) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('via-proxy');
        return;
      }
      res.writeHead(502);
      res.end('bad gateway');
    });
    await new Promise((resolve) => proxyServer.listen(0, '127.0.0.1', resolve));
    const proxyPort = proxyServer.address().port;

    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const activeTimers = new Set();

    try {
      const ok5 = await fetchRemoteText(`${base}/hop0`, { timeoutMs: 2000 });
      assert.equal(ok5, 'ok-5-hops');

      reqCount = 0;
      await assert.rejects(() => fetchRemoteText(`${base}/loop`, { timeoutMs: 2000 }), /Too many redirects/);
      assert.equal(reqCount, 6);

      await assert.rejects(() => fetchRemoteText(`${base}/err500`, { timeoutMs: 2000 }), /HTTP 500/);
      await assert.rejects(() => fetchRemoteText(`${base}/noloc`, { timeoutMs: 2000 }), /without Location/);

      const viaProxy = await fetchRemoteText(`${base}/hop5`, {
        proxy: `http://127.0.0.1:${proxyPort}`,
        timeoutMs: 2000,
      });
      assert.equal(viaProxy, 'via-proxy');
      assert.equal(proxyHits, 1);

      globalThis.setTimeout = (fn, ms, ...args) => {
        const id = origSetTimeout(() => {
          activeTimers.delete(id);
          fn(...args);
        }, ms);
        activeTimers.add(id);
        return id;
      };
      globalThis.clearTimeout = (id) => {
        activeTimers.delete(id);
        return origClearTimeout(id);
      };

      await assert.rejects(
        () => fetchRemoteText(`${base}/hop5`, { proxy: 'not-a-valid-url', timeoutMs: 5000 }),
      );
      assert.equal(
        activeTimers.size,
        0,
        `fetchRemoteText leaked ${activeTimers.size} timer(s) on malformed proxy URL`,
      );
    } finally {
      for (const id of activeTimers) origClearTimeout(id);
      activeTimers.clear();
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
      await new Promise((resolve) => server.close(resolve));
      await new Promise((resolve) => proxyServer.close(resolve));
    }
  });
});

describe('committed src/data/*, src/infra/cidr.ts, and src/config.ts invariants', () => {
  it('CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS, FASTLY_CIDRS, FASTLY_POP_CIDRS, CN_CIDRS, and BLOCKED_CIDRS satisfy sorted disjoint interval invariants', async () => {
    const cidrsMod = await bundleAndImportTs('src/data/cidrs.ts');
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const cidrUtil = await bundleAndImportTs('src/infra/cidr.ts');
    const matchIp = (ipStr, compiled) => matchTestIp(ipStr, compiled, cidrUtil.matchCompiledBytes);

    for (const [name, compiled] of [
      ['CF_CIDRS', cidrsMod.CF_CIDRS],
      ['CFT_CIDRS', cidrsMod.CFT_CIDRS],
      ['META_CIDRS', cidrsMod.META_CIDRS],
      ['VRC_CIDRS', cidrsMod.VRC_CIDRS],
      ['FASTLY_CIDRS', cidrsMod.FASTLY_CIDRS],
      ['FASTLY_POP_CIDRS', configMod.FASTLY_POP_CIDRS],
      ['CN_CIDRS', cidrsMod.CN_CIDRS],
      ['BLOCKED_CIDRS', configMod.BLOCKED_CIDRS],
    ]) {
      assertCompiledCidrsInvariants(name, compiled);
      assert.ok(compiled.v4.length >= 2, `${name}.v4 must be non-empty`);
    }

    assert.ok(cidrsMod.CF_CIDRS.v6.length > 0, 'CF_CIDRS.v6 must be non-empty');
    assert.ok(cidrsMod.META_CIDRS.v6.length > 0, 'META_CIDRS.v6 must be non-empty');
    assert.ok(cidrsMod.FASTLY_CIDRS.v6.length > 0, 'FASTLY_CIDRS.v6 must be non-empty');
    assert.ok(cidrsMod.CN_CIDRS.v6.length > 0, 'CN_CIDRS.v6 must be non-empty');
    assert.ok(configMod.BLOCKED_CIDRS.v6.length > 0, 'BLOCKED_CIDRS.v6 must be non-empty');

    for (const compiled of [
      cidrsMod.CF_CIDRS,
      cidrsMod.CFT_CIDRS,
      cidrsMod.META_CIDRS,
      cidrsMod.VRC_CIDRS,
      cidrsMod.FASTLY_CIDRS,
      configMod.FASTLY_POP_CIDRS,
      cidrsMod.CN_CIDRS,
      configMod.BLOCKED_CIDRS,
    ]) {
      const firstStart = compiled.v4[0];
      const firstEnd = compiled.v4[1];
      assert.equal(cidrUtil.matchCompiledBytes(uint32ToBytes(firstStart), compiled), true);
      assert.equal(cidrUtil.matchCompiledBytes(uint32ToBytes(firstEnd), compiled), true);
      if (firstStart > 0) {
        assert.equal(cidrUtil.matchCompiledBytes(uint32ToBytes(firstStart - 1), compiled), false);
      }
      if (compiled.v6.length > 0) {
        const [v6Start, v6End] = compiled.v6[0];
        assert.equal(cidrUtil.matchCompiledBytes(bigIntToV6Bytes(v6Start), compiled), true);
        assert.equal(cidrUtil.matchCompiledBytes(bigIntToV6Bytes(v6End), compiled), true);
      }
    }

    assert.equal(matchIp('1.1.1.1', cidrsMod.CF_CIDRS), true);
    assert.equal(matchIp('8.8.8.8', cidrsMod.CF_CIDRS), false);
    assert.equal(matchIp('57.144.44.1', cidrsMod.META_CIDRS), true);
    assert.equal(matchIp('8.8.8.8', cidrsMod.META_CIDRS), false);
    assert.equal(matchIp('76.76.21.21', cidrsMod.VRC_CIDRS), true);
    assert.equal(matchIp('8.8.8.8', cidrsMod.VRC_CIDRS), false);

    assert.equal(matchIp('146.75.33.140', cidrsMod.FASTLY_CIDRS), true);
    assert.equal(matchIp('151.101.64.223', cidrsMod.FASTLY_CIDRS), true);
    assert.equal(matchIp('199.232.0.223', cidrsMod.FASTLY_CIDRS), true);
    assert.equal(matchIp('2a04:4e42::223', cidrsMod.FASTLY_CIDRS), true);
    assert.equal(matchIp('185.199.108.153', cidrsMod.FASTLY_CIDRS), false);
    assert.equal(matchIp('167.82.0.223', cidrsMod.FASTLY_CIDRS), false);
    assert.equal(matchIp('8.8.8.8', cidrsMod.FASTLY_CIDRS), false);

    for (const validPopIp of [
      '167.82.123.52',
      '167.82.130.1',
      '167.82.165.1',
      '199.232.243.52',
      '151.101.199.52',
      '140.248.128.1',
    ]) {
      assert.equal(
        matchIp(validPopIp, configMod.FASTLY_POP_CIDRS),
        true,
        `${validPopIp} must match FASTLY_POP_CIDRS`,
      );
    }
    for (const invalidPopIp of [
      '103.244.50.1',
      '167.82.200.1',
      '185.199.108.153',
      '8.8.8.8',
    ]) {
      assert.equal(
        matchIp(invalidPopIp, configMod.FASTLY_POP_CIDRS),
        false,
        `${invalidPopIp} must not match FASTLY_POP_CIDRS`,
      );
    }

    for (const domesticIp of [
      '180.163.150.34',
      '202.101.48.98',
      '114.250.68.34',
      '223.106.89.226',
      '240e:983:1a04:7::1002',
    ]) {
      assert.equal(
        matchIp(domesticIp, cidrsMod.CN_CIDRS),
        true,
        `${domesticIp} must match CN_CIDRS`,
      );
    }
    for (const overseasIp of ['142.250.4.100', '66.102.1.117', '2a00:1450:4010:c0a::b5']) {
      assert.equal(
        matchIp(overseasIp, cidrsMod.CN_CIDRS),
        false,
        `${overseasIp} must not match CN_CIDRS`,
      );
    }

    assert.equal(matchIp('0.0.0.0', configMod.BLOCKED_CIDRS), true);
    assert.equal(matchIp('127.0.0.1', configMod.BLOCKED_CIDRS), true);
    assert.equal(matchIp('127.255.255.254', configMod.BLOCKED_CIDRS), true);
    assert.equal(matchIp('::', configMod.BLOCKED_CIDRS), true);
    assert.equal(matchIp('::1', configMod.BLOCKED_CIDRS), true);
    assert.equal(matchIp('1.1.1.1', configMod.BLOCKED_CIDRS), false);
    assert.equal(matchIp('2001:4860:4860::8888', configMod.BLOCKED_CIDRS), false);
    assert.equal(matchIp('not-an-ip', configMod.BLOCKED_CIDRS), false);
    assert.equal(cidrUtil.matchCompiledBytes([1, 2, 3], configMod.BLOCKED_CIDRS), false);

    const custom = compileTestCidrs(['203.0.113.0/24', '203.0.114.0/24', '2001:db8::/32']);
    assertCompiledCidrsInvariants('custom', custom);
    assert.equal(custom.v4.length, 2);
    assert.equal(matchIp('203.0.113.42', custom), true);
    assert.equal(matchIp('203.0.114.99', custom), true);
    assert.equal(matchIp('203.0.115.1', custom), false);
    assert.equal(matchIp('2001:db8::1', custom), true);
  });

  it('translateFastlyIpv4Slots preserves 10-bit /22 slots, validates bases, filters blocked CIDRs, and appends non-Fastly public IPv4s', async () => {
    const optMod = await bundleAndImportTs('src/rules/fastly.ts', STUB_RUNTIME_OPTS);

    const fmt = (list) => list.map((b) => Array.from(b).join('.'));
    assert.deepEqual(
      fmt(optMod.translateFastlyIpv4Slots([[151, 101, 64, 223], [199, 232, 0, 223]])),
      ['167.82.0.223', '167.82.48.223', '167.82.80.223'],
    );
    assert.deepEqual(
      fmt(
        optMod.translateFastlyIpv4Slots(
          [[151, 101, 194, 137], [146, 75, 33, 140], [203, 0, 113, 5], [127, 0, 0, 1]],
          undefined,
          compileTestCidrs(['127.0.0.0/8']),
        ),
      ),
      [
        '167.82.2.137',
        '167.82.50.137',
        '167.82.82.137',
        '167.82.1.140',
        '167.82.49.140',
        '167.82.81.140',
        '203.0.113.5',
      ],
    );
    assert.deepEqual(
      fmt(
        optMod.translateFastlyIpv4Slots(
          [[151, 101, 1, 91]],
          [-4, 1, 48, 48, 252, 256, 1.5],
          compileTestCidrs(['167.82.252.0/22']),
        ),
      ),
      ['167.82.49.91'],
    );

    assert.equal(optMod.DEFAULT_FASTLY_PREFERRED_DOMAIN, 'worker.fastly.182682.xyz');

    const extracted = optMod.extractFastlyPopPrefixes(
      [
        [199, 232, 243, 52],
        [167, 82, 123, 52],
        [167, 82, 121, 9], // same /22 as 167.82.123.52 -> deduplicated
        [151, 101, 199, 52],
        [8, 8, 8, 8], // non-Fastly
        [103, 244, 50, 52], // fragmented /24
        [167, 82, 200, 1], // non-Fastly gap inside 167.82/16
        [127, 0, 0, 1], // blocked
        [1, 2, 3], // invalid length
      ],
      compileTestCidrs(['127.0.0.0/8', '151.101.196.0/22']),
    );
    assert.deepEqual(extracted, [
      (199 << 16) | (232 << 8) | 240,
      (167 << 16) | (82 << 8) | 120,
    ]);

    const translated = optMod.translateFastlyPopPrefixes(
      [[151, 101, 64, 223], [151, 101, 194, 137], [203, 0, 113, 7], [127, 0, 0, 2]],
      [
        -4,
        (199 << 16) | (232 << 8) | 241, // unaligned (p & 3 !== 0)
        0x1000000, // > 0xfffffc
        1.5,
        (199 << 16) | (232 << 8) | 240,
        (167 << 16) | (82 << 8) | 120,
        (151 << 16) | (101 << 8) | 196, // blocked below
      ],
      compileTestCidrs(['127.0.0.0/8', '151.101.196.0/22']),
    );
    assert.deepEqual(fmt(translated), [
      '199.232.240.223',
      '167.82.120.223',
      '199.232.242.137',
      '167.82.122.137',
      '203.0.113.7',
    ]);
  });

  it('DEFAULT_CONFIG, specialDomains, metaEcsGroups, preferredDomains, and GOOGLE_PROXY_RULES are statically valid', async () => {
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const googleMod = await bundleAndImportTs('src/data/google-proxy.ts');

    const cfg = configMod.DEFAULT_CONFIG;
    assert.deepEqual(cfg.upstreams.primary, {
      name: 'google',
      url: 'https://dns.google/dns-query',
    });
    assert.deepEqual(cfg.upstreams.fallback, {
      name: 'quad9',
      url: 'https://dns12.quad9.net/dns-query',
    });
    assert.deepEqual(cfg.upstreams.meta, {
      name: 'google-dot',
      url: 'tls://8.8.8.8:853',
    });
    assert.equal(cfg.upstreams.primaryGraceMs, 10);
    assert.ok(cfg.upstreams.hardTimeoutMs > 0);
    assert.match(cfg.upstreams.primary.url, /^(?:https|tls|dot|tcp):\/\//);
    assert.match(cfg.upstreams.fallback.url, /^(?:https|tls|dot|tcp):\/\//);
    assert.match(cfg.upstreams.meta.url, /^(?:https|tls|dot|tcp):\/\//);

    // resolveMetaUpstream & applyEnvUpstreams compatibility rules
    assert.deepEqual(configMod.resolveMetaUpstream(cfg, {}), {
      target: { name: 'google-dot', url: 'tls://8.8.8.8:853' },
      allowPrimaryFallback: true,
    });
    assert.deepEqual(
      configMod.resolveMetaUpstream(cfg, { META_UPSTREAM: 'tcp://8.8.8.8:53' }),
      {
        target: { name: 'meta-env', url: 'tcp://8.8.8.8:53' },
        allowPrimaryFallback: false,
      },
    );
    assert.deepEqual(
      configMod.resolveMetaUpstream(cfg, { PRIMARY_UPSTREAM: 'https://custom-doh.test/dns-query' }),
      {
        target: { name: 'primary-env', url: 'https://custom-doh.test/dns-query' },
        allowPrimaryFallback: false,
      },
    );
    assert.deepEqual(
      configMod.resolveMetaUpstream(cfg, { PRIMARY_UPSTREAM: 'tls://9.9.9.9:853' }),
      {
        target: { name: 'primary-env', url: 'tls://9.9.9.9:853' },
        allowPrimaryFallback: false,
      },
    );
    assert.deepEqual(
      configMod.resolveMetaUpstream(cfg, {
        PRIMARY_UPSTREAM: 'https://custom-doh.test/dns-query',
        META_UPSTREAM: 'tls://8.8.4.4:853',
      }),
      {
        target: { name: 'meta-env', url: 'tls://8.8.4.4:853' },
        allowPrimaryFallback: false,
      },
    );
    const appliedCfg = configMod.applyEnvUpstreams(cfg, {
      PRIMARY_UPSTREAM: ' https://custom-doh.test/dns-query ',
      META_UPSTREAM: ' tcp://127.0.0.1:5353 ',
    });
    assert.equal(appliedCfg.upstreams.primary.url, 'https://custom-doh.test/dns-query');
    assert.equal(appliedCfg.upstreams.meta.url, 'tcp://127.0.0.1:5353');

    // applyEnvConfig & parseDisabledGroups: aliases, delimiters, all/*, unknown ignored, merge & memoization
    assert.equal(configMod.parseDisabledGroups(undefined), undefined);
    assert.equal(configMod.parseDisabledGroups(''), undefined);
    assert.equal(configMod.parseDisabledGroups('   ,  '), undefined);
    assert.equal(configMod.parseDisabledGroups('unknown,bogus'), undefined);
    assert.deepEqual(
      [...configMod.parseDisabledGroups('META, cloudflare cloudfront\tVercel, google, fastly, unknown')].sort(),
      ['cf', 'cft', 'fastly', 'google', 'meta', 'vrc'],
    );
    assert.deepEqual(
      [...configMod.parseDisabledGroups('forced, forced-ech, manual, x, twitter, pixiv')].sort(),
      ['forced'],
    );
    assert.deepEqual(
      [...configMod.parseDisabledGroups('dns302, 302')].sort(),
      ['dns302'],
    );
    assert.deepEqual(
      [...configMod.parseDisabledGroups('all')].sort(),
      ['cf', 'cft', 'dns302', 'fastly', 'forced', 'google', 'meta', 'vrc'],
    );
    assert.deepEqual(
      [...configMod.parseDisabledGroups('*')].sort(),
      ['cf', 'cft', 'dns302', 'fastly', 'forced', 'google', 'meta', 'vrc'],
    );
    assert.equal(configMod.applyEnvConfig(cfg, {}), cfg);
    assert.equal(configMod.applyEnvConfig(cfg, { DISABLE_GROUPS: '   ' }), cfg);
    const memoDisabled1 = configMod.applyEnvConfig(cfg, { DISABLE_GROUPS: 'meta, google' });
    const memoDisabled2 = configMod.applyEnvConfig(cfg, { DISABLE_GROUPS: 'meta, google' });
    assert.equal(memoDisabled1, memoDisabled2, 'applyEnvConfig must memoize identical env overrides');
    assert.deepEqual([...memoDisabled1.disabledGroups].sort(), ['google', 'meta']);
    assert.equal(configMod.applyEnvUpstreams, configMod.applyEnvConfig);

    // Union programmatic disabledGroups with env DISABLE_GROUPS
    const baseWithDisabled = { ...cfg, disabledGroups: new Set(['cf']) };
    const unionCfg = configMod.applyEnvConfig(baseWithDisabled, { DISABLE_GROUPS: 'meta' });
    assert.deepEqual([...unionCfg.disabledGroups].sort(), ['cf', 'meta']);
    assert.equal(configMod.applyEnvConfig(baseWithDisabled, { DISABLE_GROUPS: 'cf' }), baseWithDisabled);

    // normalizeEntrance & DEFAULT_ENTRANCE unit checks
    const entranceMod = await bundleAndImportTs('src/entrance.ts', {
      platform: 'neutral',
      conditions: ['browser'],
      mainFields: ['browser', 'module', 'main'],
    });
    assert.equal(entranceMod.DEFAULT_ENTRANCE, '/dns-query');
    assert.equal(entranceMod.normalizeEntrance(undefined), '/dns-query');
    assert.equal(entranceMod.normalizeEntrance(''), '/dns-query');
    assert.equal(entranceMod.normalizeEntrance('   '), '/dns-query');
    assert.equal(entranceMod.normalizeEntrance('/my-doh'), '/my-doh');
    assert.equal(entranceMod.normalizeEntrance('my-doh'), '/my-doh');
    assert.equal(entranceMod.normalizeEntrance('/a/b/'), '/a/b');
    for (const bad of ['/', '//x', '/../x', '/a/../b', '/./x', '/x?y=1', '/x#h', 'bad space']) {
      assert.equal(entranceMod.normalizeEntrance(bad), null, `Expected null for bad ENTRANCE: ${bad}`);
    }

    assert.equal(cfg.ecsPrefix4, 24);
    assert.equal(cfg.ecsPrefix6, 56);
    assert.ok(cfg.preferredTimeoutMs > 0);
    assert.ok(cfg.probeTimeoutMs > 0);
    assert.equal(cfg.allowPlaintextFallback, false);

    assert.ok(Array.isArray(cfg.specialDomains) && cfg.specialDomains.length >= 4);
    for (const rule of cfg.specialDomains) {
      assert.ok(Array.isArray(rule.domains) && rule.domains.length > 0);
      assert.ok(['cf', 'meta', 'google', 'cft', 'vrc'].includes(rule.group));
      assert.equal(typeof rule.v4Only, 'boolean');
    }
    const xRule = cfg.specialDomains.find((r) => r.domains.includes('x.com'));
    assert.ok(xRule && xRule.group === 'cf' && xRule.v4Only === true && xRule.preferredDomain === 'icook.tw');
    assert.deepEqual(xRule.domains, ['x.com']);
    assert.equal(xRule.forced, true);
    assert.equal(xRule.alpn, undefined);

    const twitterMediaRule = cfg.specialDomains.find((r) => r.domains.includes('twimg.com'));
    assert.ok(
      twitterMediaRule &&
        twitterMediaRule.group === 'cf' &&
        twitterMediaRule.v4Only === true &&
        twitterMediaRule.preferredDomain === 'cloudflare.182682.xyz',
    );
    assert.deepEqual(twitterMediaRule.alpn, ['h2']);
    assert.equal(twitterMediaRule.forced, true);
    assert.ok(twitterMediaRule.domains.includes('t.co'));
    assert.ok(twitterMediaRule.domains.includes('twitter.com'));

    const pixivRule = cfg.specialDomains.find((r) => r.domains.includes('pixiv.net'));
    assert.ok(pixivRule && pixivRule.group === 'cf' && pixivRule.v4Only === true && pixivRule.preferredDomain === 'icook.tw');
    assert.equal(pixivRule.forced, true);

    const forcedCfRule = cfg.specialDomains.find((r) => r.domains.includes('notion.so'));
    assert.ok(forcedCfRule && forcedCfRule.group === 'cf');
    assert.equal(forcedCfRule.forced, true);

    const forcedVrcRule = cfg.specialDomains.find((r) => r.domains.includes('ddex.io'));
    assert.ok(forcedVrcRule && forcedVrcRule.group === 'vrc');
    assert.equal(forcedVrcRule.forced, true);

    const metaRule = cfg.specialDomains.find((r) => r.domains.includes('facebook.com'));
    assert.ok(metaRule && metaRule.group === 'meta' && metaRule.v4Only === true);
    assert.ok(configMod.META_DOMAINS.includes('connect.facebook.net'));
    assert.ok(configMod.META_DOMAINS.includes('metacareers.com'));
    assert.ok(configMod.META_DOMAINS.includes('workplace.com'));
    assert.ok(!configMod.META_DOMAINS.includes('atmeta.com'));
    assert.ok(!configMod.META_DOMAINS.includes('metaquest.com'));
    assert.ok(!configMod.META_DOMAINS.includes('facebook.net'));

    const vrcRule = cfg.specialDomains.find((r) => r.domains.includes('vercel.app'));
    assert.ok(vrcRule && vrcRule.group === 'vrc' && vrcRule.v4Only === true);
    assert.deepEqual(vrcRule.alpn, ['h2']);
    assert.equal(vrcRule.forced, undefined, 'Official VERCEL_DOMAINS must not set forced=true');
    assert.deepEqual(configMod.VERCEL_DOMAINS, ['vercel.app', 'vercel.com', 'vercel-dns.com']);
    assert.deepEqual(vrcRule.domains, configMod.VERCEL_DOMAINS);

    const ytGgcIdx = cfg.specialDomains.findIndex((r) => r.domains.includes('googlevideo.com'));
    const ytHybridIdx = cfg.specialDomains.findIndex((r) => r.domains.includes('youtube.com'));
    const googleRelayIdx = cfg.specialDomains.findIndex((r) => r.domains.includes('www.google.com'));
    const googleDirectIdx = cfg.specialDomains.findIndex((r) => r.domains.includes('google.com'));
    assert.ok(
      ytGgcIdx >= 0 && ytHybridIdx > ytGgcIdx && googleRelayIdx > ytHybridIdx && googleDirectIdx > googleRelayIdx,
      'Special rules must be ordered: YOUTUBE_GGC_DOMAINS -> YOUTUBE_HYBRID_DOMAINS -> GOOGLE_RELAY_DOMAINS -> GOOGLE_DIRECT_DOMAINS',
    );
    assert.equal(cfg.specialDomains[ytGgcIdx].group, 'google');
    assert.equal(cfg.specialDomains[ytGgcIdx].googleMode, 'ggc');
    assert.equal(cfg.specialDomains[ytHybridIdx].group, 'google');
    assert.equal(cfg.specialDomains[ytHybridIdx].v4Only, false);
    assert.equal(cfg.specialDomains[ytHybridIdx].googleMode, 'hybrid');
    assert.equal(cfg.specialDomains[googleRelayIdx].group, 'google');
    assert.equal(cfg.specialDomains[googleRelayIdx].v4Only, true);
    assert.equal(cfg.specialDomains[googleDirectIdx].group, 'google');
    assert.equal(cfg.specialDomains[googleDirectIdx].v4Only, false);

    assert.deepEqual(googleMod.YOUTUBE_GGC_DOMAINS, ['googlevideo.com', 'c.youtube.com']);
    assert.deepEqual(googleMod.YOUTUBE_HYBRID_DOMAINS, [
      'youtube.com',
      'youtube.com.hk',
      'youtube.com.tw',
      'youtube-nocookie.com',
      'youtubei.googleapis.com',
      'i.ytimg.com',
      'ytimg.l.google.com',
      'yt3.ggpht.com',
      'youtu.be',
      'yt.be',
      'g.co',
      'goo.gl',
      'gcr.io',
      'web.dev',
      'translate.goog',
      'usercontent.goog',
      'pki.goog',
    ]);
    for (const ggcDomain of googleMod.YOUTUBE_GGC_DOMAINS) {
      assert.ok(!googleMod.GOOGLE_RELAY_DOMAINS.includes(ggcDomain));
      assert.ok(!googleMod.GOOGLE_DIRECT_DOMAINS.includes(ggcDomain));
      assert.ok(!googleMod.GOOGLE_MATCH_DOMAINS.includes(ggcDomain));
    }
    for (const hybridDomain of googleMod.YOUTUBE_HYBRID_DOMAINS) {
      assert.ok(!googleMod.GOOGLE_RELAY_DOMAINS.includes(hybridDomain));
      assert.ok(!googleMod.GOOGLE_DIRECT_DOMAINS.includes(hybridDomain));
      assert.ok(googleMod.GOOGLE_MATCH_DOMAINS.includes(hybridDomain));
    }
    assert.deepEqual(googleMod.GOOGLE_PROXY_RULES[0], {
      domains: [...googleMod.YOUTUBE_HYBRID_DOMAINS],
      ips: ['8.137.102.117', '47.102.115.14'],
      v6Ips: ['google.spacetime.cc.cd'],
      v4Only: false,
      h3Ipv6OnlyHint: true,
    });
    assert.deepEqual(googleMod.GOOGLE_PROXY_RULES[1].ips, ['8.137.102.117', '47.102.115.14']);
    assert.equal(googleMod.GOOGLE_PROXY_RULES[1].v4Only, true);

    assert.deepEqual(cfg.metaEcsGroups, [
      { label: 'jp-iij', subnet: '210.130.1.0', v4: true, v6: true },
      { label: 'kr-kt', subnet: '168.126.63.0', v4: true, v6: true },
      { label: 'hk-hkt', subnet: '218.102.0.0', v4: true, v6: true },
      { label: 'us-sjc', subnet: '208.67.222.0', v4: true, v6: true },
    ]);

    assert.deepEqual(cfg.preferredDomains, {
      cf: 'cloudflare.182682.xyz',
      cft: 'worker.cloudfront.182682.xyz',
      vrc: 'worker.vercel.182682.xyz',
      fastly: 'worker.fastly.182682.xyz',
    });
    assert.equal(configMod.DEFAULT_FASTLY_PREFERRED_DOMAIN, 'worker.fastly.182682.xyz');
    assert.deepEqual(configMod.DEFAULT_FASTLY_POP_BASES, [0, 48, 80]);
    assert.deepEqual(cfg.fastlyPopBases, [0, 48, 80]);

    assert.ok(Array.isArray(googleMod.GOOGLE_PROXY_RULES) && googleMod.GOOGLE_PROXY_RULES.length > 0);
    const allRuleDomains = new Set();
    for (const rule of googleMod.GOOGLE_PROXY_RULES) {
      assert.ok(rule.domains.length > 0);
      assert.ok(rule.ips.length > 0);
      for (const d of rule.domains) allRuleDomains.add(d);
    }
    assert.equal(
      new Set(googleMod.GOOGLE_MATCH_DOMAINS).size,
      googleMod.GOOGLE_MATCH_DOMAINS.length,
      'GOOGLE_MATCH_DOMAINS must be deduplicated',
    );
    assert.deepEqual(new Set(googleMod.GOOGLE_MATCH_DOMAINS), allRuleDomains);
  });

  it('forced-ech ruleset has zero duplicates, valid patterns, O(1) matcher equivalence, and zero companion/blacklist leaks', async () => {
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const forcedMod = await bundleAndImportTs('src/rules/forced-ech.ts');
    const googleMod = await bundleAndImportTs('src/data/google-proxy.ts');
    const pipelineMod = await bundleAndImportTs('src/pipeline/matcher.ts', {
      platform: 'neutral',
      conditions: ['browser'],
      mainFields: ['browser', 'module', 'main'],
    });

    const cfg = configMod.DEFAULT_CONFIG;

    // 1. Validate forced-ech arrays: non-empty, trimmed, lowercase, deduplicated, valid host patterns
    const allForcedPatterns = [
      ...forcedMod.X_DOMAINS,
      ...forcedMod.TWITTER_MEDIA_DOMAINS,
      ...forcedMod.PIXIV_DOMAINS,
      ...forcedMod.FORCED_CF_DOMAINS,
      ...forcedMod.VERCEL_DOMAINS,
      ...forcedMod.FORCED_VRC_DOMAINS,
    ];
    assert.ok(allForcedPatterns.length > 80);
    const seenPatterns = new Set();
    const metaAndGoogleSet = new Set([...configMod.META_DOMAINS, ...googleMod.GOOGLE_MATCH_DOMAINS]);
    for (const pat of allForcedPatterns) {
      assert.equal(typeof pat, 'string');
      assert.equal(pat.trim(), pat, `Pattern must be trimmed: ${pat}`);
      assert.equal(pat.toLowerCase(), pat, `Pattern must be lowercase: ${pat}`);
      assert.ok(pat.length > 0 && !pat.includes(' '), `Invalid pattern: ${pat}`);
      const host = pat.startsWith('=') ? pat.slice(1) : pat;
      assert.ok(/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host), `Malformed host in pattern: ${pat}`);
      assert.equal(seenPatterns.has(pat), false, `Duplicate forced-ECH pattern: ${pat}`);
      seenPatterns.add(pat);
      assert.equal(metaAndGoogleSet.has(pat), false, `Pattern conflicts with Meta/Google rules: ${pat}`);
    }
    assert.deepEqual(
      forcedMod.FORCED_CF_DOMAINS,
      [...forcedMod.FORCED_CF_SUFFIX_DOMAINS, ...forcedMod.FORCED_CF_EXACT_DOMAINS],
    );

    // 2. Positive hits: must match expected forced group & options
    const expectedCfHits = [
      'x.com',
      'pbs.twimg.com',
      'www.pixiv.net',
      'i.pximg.net',
      's.pximg.net',
      'downloads.fanbox.cc',
      's2.booth.pm',
      'www.notion.so',
      'api.notion.com',
      'img.notionusercontent.com',
      'notion-status.com',
      'ollama.com',
      'registry.gitlab.com',
      'jupyter.org',
      'blog.jupyter.org',
      'update.greasyfork.org',
      'api.greasyfork.org',
      'update.sleazyfork.org',
      'hello.vrchat.com',
      'ask.vrchat.com',
      'upld.e-hentai.org',
      'api.e-hentai.org',
      'repo.e-hentai.org',
      's.exhentai.org',
      'www.yahoo.com',
      'login.yahoo.com',
      'mail.yahoo.com',
      'finance.yahoo.com',
      'sports.yahoo.com',
      'okx.com',
      'www.okx.com',
      'app.okx.com',
      'web3.okx.com',
      'tr.okx.com',
      'www.gate.com',
      'www.hostloc.com',
      'eyny.com',
      'www.eyny.com',
      'www.voanews.com',
      'gdb.voanews.com',
      'ctinews.com',
      'www.ctinews.com',
      'unwire.hk',
      'cdn.unwire.hk',
      'pixnet.net',
      'www.pixnet.net',
      'overcast.fm',
      'term.ptt.cc',
    ];
    for (const host of expectedCfHits) {
      const m = pipelineMod.matchSpecialDomain(host, cfg.specialDomains);
      assert.ok(m !== null && m.group === 'cf' && m.v4Only === true, `Expected cf hit for ${host}, got ${JSON.stringify(m)}`);
    }

    for (const vrcHost of ['app.vercel.app', 'vercel.com', 'ns1.vercel-dns.com', 'ddex.io', 'www.ddex.io', 'kards.com']) {
      const m = pipelineMod.matchSpecialDomain(vrcHost, cfg.specialDomains);
      assert.ok(
        m !== null && m.group === 'vrc' && m.v4Only === true,
        `Expected vrc hit for ${vrcHost}, got ${JSON.stringify(m)}`,
      );
      assert.deepEqual(m.alpn, ['h2']);
    }

    // 3. Anti-collateral & blacklist negative checks: MUST return null (never captured!)
    const mustNotMatch = [
      // Non-CF companions & Flexible-SSL looping siblings
      'www.pixiv.co.jp',
      'pixiv.me',
      'files.vrchat.cloud',
      'assets.vrchat.com',
      'ehgt.org',
      'ehtracker.org',
      'exhentai.org',
      'yahoo.com',
      's.yimg.com',
      's1.yimg.com',
      'guce.yahoo.com',
      'consent.yahoo.com',
      'hk.yahoo.com',
      'static.okx.com',
      'static.coinall.ltd',
      'api.upbit.com',
      'static.upbit.com',
      'reddit.com',
      'www.reddit.com',
      'preview.redd.it',
      'v.redd.it',
      'www.redditstatic.com',
      'i.redd.it',
      'old.reddit.com',
      'oauth.reddit.com',
      'emkt.pixnet.net',
      'goris.pixnet.net',
      'lifeservice.pixnet.net',
      'luna777.pixnet.net',
      'notionusercontent.com',
      'attachment.notionusercontent.com',
      'www.notion-status.com',
      'www.overcast.fm',
      'ptt.cc',
      // Loop / geo-lock / edge-error / Stage-1 redundant blacklists
      'hex.pm',
      'www.hex.pm',
      'hexdocs.pm',
      'repo.hex.pm',
      'sstm.moe',
      't66y.com',
      'yande.re',
      'www.yande.re',
      'gdaily.org',
      'mate-desktop.org',
      'monocloud.me',
      'nat.moe',
      'reabble.com',
      'www.clashyun.com',
      'www.coolaler.com',
      'www.itemfix.com',
      'www.mariadb.org',
      'cmoney.tw',
      'claude.ai',
      'clau.de',
      'www.claude.new',
      'docs.anthropic.com',
      'app.uniswap.org',
      'uniswap.org',
      'kucoin.com',
      'www.dmm.com',
      'hembed.com',
      'www.paste.ee',
      'singtao.com',
      'mexc.co',
      'momoshop.com.tw',
      'hideman.net',
      'www.kards.com',
      'www.taptap.io',
      'docs.jupyter.org',
      'www.ollama.com',
      'evilnotion.com',
      'notx.com',
    ];
    for (const host of mustNotMatch) {
      const m = pipelineMod.matchSpecialDomain(host, cfg.specialDomains);
      assert.equal(m, null, `Forbidden/excluded domain must NOT match specialDomains: ${host}, got ${JSON.stringify(m)}`);
    }

    // 4. O(1) matcher equivalence with brute-force order semantics (Google & custom overlapping rules)
    function bruteForceMatch(normalizedQname, rules) {
      for (const rule of rules) {
        for (const raw of rule.domains) {
          const t = raw.trim();
          if (t.startsWith('=')) {
            const exact = t.slice(1).toLowerCase().replace(/^\.+|\.+$/g, '');
            if (exact && normalizedQname === exact) {
              return {
                group: rule.group,
                v4Only: rule.v4Only,
                googleMode: rule.googleMode,
                preferredDomain: rule.preferredDomain,
                alpn: rule.alpn,
                forced: rule.forced,
              };
            }
          } else {
            const clean = t.toLowerCase().replace(/^\.+|\.+$/g, '');
            if (clean && (normalizedQname === clean || normalizedQname.endsWith(`.${clean}`))) {
              return {
                group: rule.group,
                v4Only: rule.v4Only,
                googleMode: rule.googleMode,
                preferredDomain: rule.preferredDomain,
                alpn: rule.alpn,
                forced: rule.forced,
              };
            }
          }
        }
      }
      return null;
    }

    const precedenceProbes = [
      'google.com',
      'www.google.com',
      'sub.www.google.com',
      'mail.google.com',
      'maps.google.com',
      'google.com.hk',
      'scholar.google.com.hk',
      'youtube.com',
      'www.youtube.com',
      'r1---sn-abc.googlevideo.com',
      'downloads.fanbox.cc',
      'fanbox.cc',
      'www.notion.com',
      'evil.example',
      '',
      '.',
    ];
    for (const probe of precedenceProbes) {
      assert.deepEqual(
        pipelineMod.matchSpecialDomain(probe, cfg.specialDomains),
        bruteForceMatch(probe, cfg.specialDomains),
        `Mismatch vs brute-force for ${probe}`,
      );
    }

    // Custom rule-order test: earlier suffix rule beats later exact rule, and earlier exact beats later suffix
    const customRules = [
      { domains: ['example.org', '=sub.example.net'], group: 'cf', v4Only: true },
      { domains: ['=sub.example.org', 'example.net'], group: 'vrc', v4Only: false, alpn: ['h2'] },
    ];
    for (const probe of ['sub.example.org', 'example.org', 'sub.example.net', 'other.example.net']) {
      assert.deepEqual(
        pipelineMod.matchSpecialDomain(probe, customRules),
        bruteForceMatch(probe, customRules),
        `Custom rule precedence mismatch for ${probe}`,
      );
    }
  });
});

describe('repo cleanup, wrangler.jsonc, public/ camouflage & zero test backdoors', () => {
  it('legacy src/doh.ts, src/profile.ts, and obsolete files are deleted and zero __reset*ForTests backdoors exist in src/', () => {
    const deletedPaths = [
      'frontend',
      'superdoh.config.js',
      'scripts/build-config.mjs',
      'src/generated',
      'src/homepage.ts',
      'src/logger.ts',
      'src/camouflage.ts',
      'src/auto.ts',
      'src/cdn.ts',
      'src/meta-route.ts',
      'src/doh.ts',
      'src/profile.ts',
      'src/cache.ts',
      'src/cidr.ts',
      'src/data/forced-ech.ts',
      'src/ech.ts',
      'src/edns.ts',
      'src/optimize.ts',
      'src/pipeline.ts',
      'src/providers',
      'src/upstream.ts',
    ];
    for (const rel of deletedPaths) {
      assert.equal(
        fs.existsSync(path.join(REPO_ROOT, rel)),
        false,
        `Obsolete path must be deleted: ${rel}`,
      );
    }

    const srcFiles = collectFiles(path.join(REPO_ROOT, 'src')).filter((f) => f.endsWith('.ts'));
    assert.ok(srcFiles.length >= 8);
    for (const file of srcFiles) {
      const content = fs.readFileSync(file, 'utf8');
      assert.doesNotMatch(
        content,
        /__reset\w*ForTests/,
        `Production file ${path.relative(REPO_ROOT, file)} must not contain __reset*ForTests backdoors`,
      );
    }
  });

  it('package.json and wrangler.jsonc satisfy static-assets, no_nodejs_compat, ENTRANCE, and zero-storage/cron invariants', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.scripts.build, 'npm run build:packages');
    assert.equal(pkg.scripts['build:config'], undefined);
    assert.equal(pkg.scripts['sync-data'], 'node scripts/sync-data.mjs');
    assert.doesNotMatch(JSON.stringify(pkg.scripts), /build-config/);

    const wranglerRaw = fs.readFileSync(path.join(REPO_ROOT, 'wrangler.jsonc'), 'utf8');
    const wrangler = JSON.parse(wranglerRaw);
    assert.equal(wrangler.main, 'src/index.ts');
    assert.equal(wrangler.compatibility_date, '2026-10-19');
    assert.deepEqual(wrangler.compatibility_flags, ['no_nodejs_compat', 'no_nodejs_compat_v2']);
    assert.equal(wrangler.build?.command, 'npm run build:packages');
    assert.equal(wrangler.observability?.enabled, true);
    assert.deepEqual(wrangler.assets, {
      directory: './public',
      binding: 'ASSETS',
      html_handling: 'auto-trailing-slash',
      not_found_handling: '404-page',
    });
    assert.equal(wrangler.vars, undefined);
    assert.equal(wrangler.keep_vars, true);
    assert.equal(wrangler.kv_namespaces, undefined);
    assert.equal(wrangler.d1_databases, undefined);
    assert.equal(wrangler.r2_buckets, undefined);
    assert.equal(wrangler.durable_objects, undefined);
    assert.equal(wrangler.triggers, undefined);
  });

  it('public/ static camouflage files exist, are valid, and contain zero DoH/DNS/Proxy/Cloudflare/Workers/SuperDoH/ECH/ENTRANCE terms', () => {
    const publicDir = path.join(REPO_ROOT, 'public');
    const expectedFiles = [
      'index.html',
      '404.html',
      'robots.txt',
      'style.css',
      'favicon.svg',
      'favicon.ico',
    ];
    for (const file of expectedFiles) {
      const fullPath = path.join(publicDir, file);
      assert.ok(fs.existsSync(fullPath), `Missing public asset: ${file}`);
      assert.ok(fs.statSync(fullPath).size > 0, `Empty public asset: ${file}`);
    }

    const indexHtml = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
    const notFoundHtml = fs.readFileSync(path.join(publicDir, '404.html'), 'utf8');
    assert.match(indexHtml, /^<!doctype html>/i);
    assert.match(notFoundHtml, /^<!doctype html>/i);

    const forbiddenPattern =
      /\b(?:doh|dns|proxy|cloudflare|workers?|superdoh|ech|aloneowo)\b/i;
    for (const textFile of ['index.html', '404.html', 'robots.txt', 'style.css', 'favicon.svg']) {
      const content = fs.readFileSync(path.join(publicDir, textFile), 'utf8');
      assert.doesNotMatch(
        content,
        forbiddenPattern,
        `public/${textFile} must not contain DoH/DNS/Proxy/Cloudflare/Workers/SuperDoH/ECH/ENTRANCE terms`,
      );
      assert.equal(
        content.toLowerCase().includes('aloneowo'),
        false,
        `public/${textFile} must not leak ENTRANCE`,
      );
    }
  });
});

describe('CF_PASSTHROUGH_DOMAINS, parseEcsOverride, CN_CARRIER_ECS_TABLE & ECS_OVERRIDE env memoization', () => {
  it('exempts only argotunnel.com, cftunnel.com, cloudflareclient.com (case-insensitive, trailing-dot tolerant) and excludes cfargotunnel.com', async () => {
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const cfg = configMod.DEFAULT_CONFIG;

    assert.deepEqual(configMod.CF_PASSTHROUGH_DOMAINS, [
      'argotunnel.com',
      'cftunnel.com',
      'cloudflareclient.com',
    ]);
    assert.deepEqual(cfg.passthroughDomains, configMod.CF_PASSTHROUGH_DOMAINS);

    for (const domain of [
      'argotunnel.com',
      'region1.v2.argotunnel.com',
      'REGION1.V2.ARGOTUNNEL.COM.',
      'cftunnel.com',
      'edge.cftunnel.com.',
      'cloudflareclient.com',
      'engage.cloudflareclient.com',
    ]) {
      assert.equal(
        configMod.isPassthroughDomain(domain, cfg.passthroughDomains),
        true,
        `${domain} must match passthroughDomains`,
      );
    }

    for (const domain of [
      'abc123.cfargotunnel.com',
      'cfargotunnel.com',
      'notargotunnel.com',
      'my-cftunnel.com',
      'example.com',
      '',
      '.',
    ]) {
      assert.equal(
        configMod.isPassthroughDomain(domain, cfg.passthroughDomains),
        false,
        `${domain} must NOT match passthroughDomains`,
      );
    }
    assert.equal(configMod.isPassthroughDomain('argotunnel.com', undefined), false);
    assert.equal(configMod.isPassthroughDomain('argotunnel.com', []), false);
  });

  it(
    'parseEcsOverride enforces fail-closed privacy semantics and normalizes public IPv4/CIDR',
    withTempDir(async (tmpDir) => {
      const outPath = path.join(tmpDir, 'config.mjs');
      await esbuild.build({
        entryPoints: [path.join(REPO_ROOT, 'src/config.ts')],
        outfile: outPath,
        bundle: true,
        format: 'esm',
        platform: 'neutral',
        conditions: ['browser'],
        mainFields: ['browser', 'module', 'main'],
        plugins: [
          {
            name: 'stub-net-and-dns-url',
            setup(build) {
              build.onResolve({ filter: /^(cloudflare:sockets|@superdoh\/ech-probe)$/ }, (args) => ({
                path: args.path,
                namespace: 'stub-net',
              }));
              build.onLoad({ filter: /.*/, namespace: 'stub-net' }, () => ({
                contents:
                  'export function probeEch() {} export function probeWithConnect() {} export function connect() {}',
                loader: 'js',
              }));
              build.onResolve({ filter: /^@superdoh\/dns$/ }, () => ({
                path: import.meta.resolve('@superdoh/dns'),
                external: true,
              }));
            },
          },
        ],
      });
      const configMod = await import(pathToFileURL(outPath).href);
      const { parseEcsOverride, resolveEffectiveClientIp, applyEnvConfig, DEFAULT_CONFIG } = configMod;

    // Empty / unset -> undefined (default behavior)
    assert.equal(parseEcsOverride(undefined), undefined);
    assert.equal(parseEcsOverride(''), undefined);
    assert.equal(parseEcsOverride('   \t '), undefined);

    // Off tokens
    for (const token of ['off', 'OFF', 'none', 'None', 'false', 'FALSE', '0', ' 0 ']) {
      assert.deepEqual(parseEcsOverride(token), { mode: 'off' }, `Expected off for ${JSON.stringify(token)}`);
    }

    // Auto tokens
    for (const token of ['auto', 'AUTO', 'isp', 'ISP', ' auto ']) {
      assert.deepEqual(parseEcsOverride(token), { mode: 'auto' }, `Expected auto for ${JSON.stringify(token)}`);
    }

    // Valid public IPv4 and IPv4 CIDR
    assert.deepEqual(parseEcsOverride('221.12.1.227'), { mode: 'static', ip: '221.12.1.0' });
    assert.deepEqual(parseEcsOverride('221.12.1.0/24'), { mode: 'static', ip: '221.12.1.0' });
    assert.deepEqual(parseEcsOverride('221.12.1.227/28'), { mode: 'static', ip: '221.12.1.0' });
    assert.deepEqual(parseEcsOverride('221.12.1.227/16'), { mode: 'static', ip: '221.12.0.0' });
    assert.deepEqual(parseEcsOverride('221.12.1.0/0'), { mode: 'off' });

    // Fail-closed: private, CGNAT, loopback, documentation reserved, IPv6, and malformed strings -> { mode: 'off' }
    for (const bad of [
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '169.254.1.1',
      '192.0.2.1',
      '198.51.100.1',
      '203.0.113.1',
      '240e:983::1',
      '2001:db8::1',
      '221.12.1.0/33',
      '221.12.1.0/08',
      '221.12.1.0/24/1',
      '221.12.1.0/abc',
      'not-an-ip',
      'auo',
    ]) {
      assert.deepEqual(
        parseEcsOverride(bad),
        { mode: 'off' },
        `Expected fail-closed { mode: 'off' } for ${JSON.stringify(bad)}`,
      );
    }

    // resolveEffectiveClientIp behavior
    assert.equal(resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 4837, regionCode: 'ZJ' }, undefined), '1.2.3.4');
    assert.equal(resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 4837, regionCode: 'ZJ' }, { mode: 'off' }), null);
    assert.equal(resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 4837, regionCode: 'ZJ' }, { mode: 'static', ip: '202.96.128.0' }), '202.96.128.0');

    // auto mode: never uses rawClientIp (even IPv6), identifies by ASN & org fallback
    assert.equal(
      resolveEffectiveClientIp('2408:8207:1234::5678', { country: 'CN', asn: 4837, regionCode: 'ZJ' }, { mode: 'auto' }),
      '221.12.1.0',
    );
    assert.equal(
      resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 4134, regionCode: 'GD' }, { mode: 'auto' }),
      '202.96.128.0',
    );
    assert.equal(
      resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 9808, regionCode: 'SH' }, { mode: 'auto' }),
      '211.136.112.0',
    );
    assert.equal(
      resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 4538, regionCode: 'BJ' }, { mode: 'auto' }),
      '166.111.8.0',
    );
    // Unknown region falls back to carrier default
    assert.equal(
      resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asOrganization: 'China Unicom Network' }, { mode: 'auto' }),
      '123.125.81.0',
    );
    // Non-CN or unknown CN ISP returns null (omit ECS)
    assert.equal(
      resolveEffectiveClientIp('1.2.3.4', { country: 'US', asn: 4837, regionCode: 'ZJ' }, { mode: 'auto' }),
      null,
    );
    assert.equal(
      resolveEffectiveClientIp('1.2.3.4', { country: 'CN', asn: 13335, asOrganization: 'Cloudflare' }, { mode: 'auto' }),
      null,
    );

    // applyEnvConfig memoization and override precedence for ECS_OVERRIDE
    assert.equal(applyEnvConfig(DEFAULT_CONFIG, { ECS_OVERRIDE: '   ' }), DEFAULT_CONFIG);
    const auto1 = applyEnvConfig(DEFAULT_CONFIG, { ECS_OVERRIDE: 'auto' });
    const auto2 = applyEnvConfig(DEFAULT_CONFIG, { ECS_OVERRIDE: 'auto' });
    assert.equal(auto1, auto2);
    assert.deepEqual(auto1.ecsOverride, { mode: 'auto' });

    const baseWithStatic = { ...DEFAULT_CONFIG, ecsOverride: { mode: 'static', ip: '221.12.1.0' } };
    const overridden = applyEnvConfig(baseWithStatic, { ECS_OVERRIDE: 'off' });
    assert.deepEqual(overridden.ecsOverride, { mode: 'off' });
    assert.equal(applyEnvConfig(baseWithStatic, { ECS_OVERRIDE: '221.12.1.0/24' }), baseWithStatic);
    }),
  );

  it('every built-in CN_CARRIER_ECS_TABLE surrogate IP satisfies ip.isPublic and is not in BLOCKED_CIDRS', async () => {
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const cidrUtil = await bundleAndImportTs('src/infra/cidr.ts');
    const dnsMod = await import('@superdoh/dns');

    const { CN_CARRIER_ECS_TABLE, BLOCKED_CIDRS } = configMod;
    const entries = [];
    for (const [carrier, table] of Object.entries(CN_CARRIER_ECS_TABLE)) {
      entries.push([`${carrier}.default`, table.default]);
      for (const [region, addr] of Object.entries(table.regions)) {
        entries.push([`${carrier}.${region}`, addr]);
      }
    }
    assert.equal(entries.length >= 60, true);
    for (const [label, addr] of entries) {
      assert.equal(dnsMod.ip.isPublic(addr), true, `${label} (${addr}) must be public`);
      const bytes = dnsMod.ip.parseBytes(addr);
      assert.ok(bytes && bytes.byteLength === 4, `${label} (${addr}) must be valid IPv4`);
      assert.equal(
        cidrUtil.matchCompiledBytes(bytes, BLOCKED_CIDRS),
        false,
        `${label} (${addr}) must not be in BLOCKED_CIDRS`,
      );
    }
  });
});

describe('dns302 domain list, isDns302Domain, resolveDns302Target & DISABLE_GROUPS=dns302', () => {
  it('committed src/data/dns302-domains.ts is populated, clean, and has zero conflict with SPECIAL_DOMAINS or CF_PASSTHROUGH_DOMAINS', async () => {
    const dns302Data = await bundleAndImportTs('src/data/dns302-domains.ts');
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);

    const suffixes = dns302Data.DNS302_SUFFIX_BLOB.length > 0 ? dns302Data.DNS302_SUFFIX_BLOB.split('\n') : [];
    assert.ok(suffixes.length >= 5000, `Expected >= 5000 dns302 suffixes, got ${suffixes.length}`);
    assert.equal(suffixes.filter((s) => !s.includes('.')).length, 0, 'No single-label suffixes allowed');
    assert.equal(new Set(suffixes).size, suffixes.length, 'DNS302_SUFFIX_BLOB must be deduplicated');

    const { isDns302Domain, DEFAULT_CONFIG } = configMod;
    for (const dom of [
      'www.baidu.com',
      'm.taobao.com',
      'www.qq.com',
      'www.bilibili.com',
      'www.ctrip.com',
      'www.huawei.com',
      'www.tsinghua.edu.cn',
      'test.中国',
      'test.xn--fiqs8s',
      'WWW.BAIDU.COM.',
    ]) {
      assert.equal(isDns302Domain(dom), true, `Expected dns302 match for ${dom}`);
    }

    for (const dom of [
      '',
      '.',
      'cn',
      'localhost',
      'github.com',
      'www.google.com',
      'dl.google.com',
      'x.com',
      'cloudflare.com',
      'cfhub.1molchuan.top',
      'aka.ms',
      'office.com',
      'argotunnel.com',
      'lenovo.com.cdn.cloudflare.net',
    ]) {
      assert.equal(isDns302Domain(dom), false, `Expected NO dns302 match for ${dom}`);
    }

    const specialList = DEFAULT_CONFIG.specialDomains.flatMap((r) => r.domains);
    const passthroughList = DEFAULT_CONFIG.passthroughDomains ?? [];
    for (const pat of [...specialList, ...passthroughList]) {
      const clean = pat.startsWith('=') ? pat.slice(1) : pat;
      assert.equal(
        isDns302Domain(clean),
        false,
        `SPECIAL_DOMAINS/CF_PASSTHROUGH_DOMAINS entry must not conflict with dns302-domains: ${pat}`,
      );
    }
  });

  it('resolveDns302Target supports multi-country custom rules, dns302Url override on default rules, and exact/suffix boundaries', async () => {
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const { DEFAULT_CONFIG, DEFAULT_DNS302_URL, DNS302_RULES, resolveDns302Target } = configMod;

    // Default rule set matches CN and ignores other countries
    assert.equal(resolveDns302Target('www.baidu.com', 'CN', DEFAULT_CONFIG), DEFAULT_DNS302_URL);
    assert.equal(resolveDns302Target('www.baidu.com', 'cn', DEFAULT_CONFIG), DEFAULT_DNS302_URL);
    assert.equal(resolveDns302Target('www.baidu.com', 'US', DEFAULT_CONFIG), null);
    assert.equal(resolveDns302Target('www.baidu.com', '', DEFAULT_CONFIG), null);

    // Explicit dns302Url override applies when using default DNS302_RULES
    const overriddenDefault = {
      ...DEFAULT_CONFIG,
      dns302Url: 'https://custom-default.example/dns-query',
    };
    assert.equal(
      resolveDns302Target('www.baidu.com', 'CN', overriddenDefault),
      'https://custom-default.example/dns-query',
    );
    assert.equal(resolveDns302Target('www.baidu.com', 'JP', overriddenDefault), null);

    // Custom multi-country rules with suffix + exact patterns + wildcard country
    const jpTarget = 'https://jp-doh.example/dns-query';
    const globalTarget = 'https://global-doh.example/dns-query';
    const customConfig = {
      ...DEFAULT_CONFIG,
      dns302Rules: [
        ...DNS302_RULES,
        {
          countries: ['jp'],
          targetUrl: jpTarget,
          domains: ['jp', '=exact.example.org'],
        },
        {
          countries: ['*'],
          targetUrl: globalTarget,
          domains: ['anycountry.test'],
        },
      ],
    };

    assert.equal(resolveDns302Target('www.baidu.com', 'CN', customConfig), DEFAULT_DNS302_URL);
    assert.equal(resolveDns302Target('example.co.jp', 'JP', customConfig), jpTarget);
    assert.equal(resolveDns302Target('JP.', 'jp', customConfig), jpTarget);
    assert.equal(resolveDns302Target('exact.example.org', 'JP', customConfig), jpTarget);
    assert.equal(resolveDns302Target('sub.exact.example.org', 'JP', customConfig), null);
    assert.equal(resolveDns302Target('notjp', 'JP', customConfig), null);
    assert.equal(resolveDns302Target('example.jp.com', 'JP', customConfig), null);
    assert.equal(resolveDns302Target('example.co.jp', 'US', customConfig), null);
    assert.equal(resolveDns302Target('api.anycountry.test', 'SG', customConfig), globalTarget);
    assert.equal(resolveDns302Target('api.anycountry.test', '', customConfig), globalTarget);
    assert.equal(resolveDns302Target('.', 'JP', customConfig), null);

    // Custom match predicate receives normalized domain
    let seen = null;
    const matchConfig = {
      ...DEFAULT_CONFIG,
      dns302Rules: [
        {
          countries: ['SG'],
          targetUrl: 'https://sg-doh.example/dns-query',
          match: (q) => {
            seen = q;
            return q.endsWith('.sg');
          },
        },
      ],
    };
    assert.equal(resolveDns302Target('Foo.Example.SG.', 'sg', matchConfig), 'https://sg-doh.example/dns-query');
    assert.equal(seen, 'foo.example.sg');
  });

  it('applyEnvConfig handles DISABLE_GROUPS=dns302 aliases, all/*, defaults, and memoization', async () => {
    const configMod = await bundleAndImportTs('src/config.ts', STUB_RUNTIME_OPTS);
    const { DEFAULT_CONFIG, DEFAULT_DNS302_URL, DNS302_RULES, applyEnvConfig, parseDisabledGroups } = configMod;

    assert.equal('dns302' in DEFAULT_CONFIG, false);
    assert.equal(DEFAULT_CONFIG.dns302Url, DEFAULT_DNS302_URL);
    assert.equal(DEFAULT_CONFIG.dns302Rules, DNS302_RULES);
    assert.equal(DEFAULT_DNS302_URL, 'https://223.5.5.5/dns-query');

    assert.deepEqual([...parseDisabledGroups('dns302')].sort(), ['dns302']);
    assert.deepEqual([...parseDisabledGroups('302')].sort(), ['dns302']);
    assert.deepEqual([...parseDisabledGroups('DNS302, 302')].sort(), ['dns302']);
    assert.equal(parseDisabledGroups('all').has('dns302'), true);
    assert.equal(parseDisabledGroups('*').has('dns302'), true);

    assert.equal(applyEnvConfig(DEFAULT_CONFIG, {}), DEFAULT_CONFIG);
    assert.equal(applyEnvConfig(DEFAULT_CONFIG, { DISABLE_GROUPS: '   ' }), DEFAULT_CONFIG);
    assert.equal(applyEnvConfig(DEFAULT_CONFIG, { DISABLE_GROUPS: 'unknown' }), DEFAULT_CONFIG);

    const off1 = applyEnvConfig(DEFAULT_CONFIG, { DISABLE_GROUPS: 'dns302' });
    const off2 = applyEnvConfig(DEFAULT_CONFIG, { DISABLE_GROUPS: 'dns302' });
    assert.equal(off1, off2, 'applyEnvConfig must memoize identical DISABLE_GROUPS=dns302 overrides');
    assert.equal(off1.disabledGroups.has('dns302'), true);

    const aliasOff = applyEnvConfig(DEFAULT_CONFIG, { DISABLE_GROUPS: '302' });
    assert.equal(aliasOff.disabledGroups.has('dns302'), true);

    const allOff = applyEnvConfig(DEFAULT_CONFIG, { DISABLE_GROUPS: 'all' });
    assert.equal(allOff.disabledGroups.has('dns302'), true);

    const merged = applyEnvConfig(off1, { DISABLE_GROUPS: 'meta' });
    assert.deepEqual([...merged.disabledGroups].sort(), ['dns302', 'meta']);
    assert.equal(applyEnvConfig(off1, { DISABLE_GROUPS: '302' }), off1);
  });
});

describe('src/dns/huffman-pad.ts RFC 7541 Huffman X-Padding invariants', () => {
  it('HPACK_HUFFMAN_BITS satisfies RFC 7541 Kraft completeness and HUFFMAN_6BIT_ALPHABET entries are strictly 6 bits', async () => {
    const mod = await bundleAndImportTs('src/dns/huffman-pad.ts');
    const { HPACK_HUFFMAN_BITS, HUFFMAN_6BIT_ALPHABET, huffmanByteLength } = mod;

    assert.ok(HPACK_HUFFMAN_BITS instanceof Uint8Array);
    assert.equal(HPACK_HUFFMAN_BITS.length, 256);

    let kraftSum = 1n; // 30-bit EOS symbol (256)
    for (let i = 0; i < 256; i++) {
      const len = HPACK_HUFFMAN_BITS[i];
      assert.ok(len >= 5 && len <= 30, `Invalid bit length ${len} at byte ${i}`);
      kraftSum += 1n << BigInt(30 - len);
    }
    assert.equal(kraftSum, 1n << 30n, 'RFC 7541 Kraft completeness identity must hold strictly');

    // Key spot-checks from RFC 7541 Appendix B
    assert.equal(HPACK_HUFFMAN_BITS['0'.charCodeAt(0)], 5);
    assert.equal(HPACK_HUFFMAN_BITS['a'.charCodeAt(0)], 5);
    assert.equal(HPACK_HUFFMAN_BITS['3'.charCodeAt(0)], 6);
    assert.equal(HPACK_HUFFMAN_BITS['A'.charCodeAt(0)], 6);
    assert.equal(HPACK_HUFFMAN_BITS[':'.charCodeAt(0)], 7);
    assert.equal(HPACK_HUFFMAN_BITS['X'.charCodeAt(0)], 8);

    // 16 unique 6-bit alphanumeric characters
    assert.equal(HUFFMAN_6BIT_ALPHABET.length, 16);
    assert.equal(new Set(HUFFMAN_6BIT_ALPHABET).size, 16);
    for (const ch of HUFFMAN_6BIT_ALPHABET) {
      assert.equal(
        HPACK_HUFFMAN_BITS[ch.charCodeAt(0)],
        6,
        `Alphabet char '${ch}' must have strictly 6-bit Huffman code length`,
      );
    }

    // ASCII & UTF-8 huffmanByteLength sanity checks
    assert.equal(huffmanByteLength(''), 0);
    assert.equal(huffmanByteLength('a'), 1); // 5 bits -> 1 byte
    assert.equal(huffmanByteLength('0a'), 2); // 10 bits -> 2 bytes
    assert.equal(huffmanByteLength('3456'), 3); // 24 bits -> 3 bytes
    const utf8Bytes = new TextEncoder().encode('中');
    const expectedBits = Array.from(utf8Bytes).reduce((acc, b) => acc + HPACK_HUFFMAN_BITS[b], 0);
    assert.equal(huffmanByteLength('中'), Math.ceil(expectedBits / 8));
  });

  it('generateHuffmanPadding aligns currentWireBytes + huffmanByteLength(pad) to 468 with 0-byte error across 0..1000', async () => {
    const mod = await bundleAndImportTs('src/dns/huffman-pad.ts');
    const { generateHuffmanPadding, huffmanByteLength } = mod;
    const alphabetRe = /^[3456789Abdfghlmn]+$/;

    for (let b = 0; b <= 1000; b++) {
      const pad1 = generateHuffmanPadding(b, 468);
      const pad2 = generateHuffmanPadding(b, 468);

      assert.ok(pad1.length >= 16, `b=${b}: expected pad.length >= 16, got ${pad1.length}`);
      assert.match(pad1, alphabetRe, `b=${b}: pad must use only HUFFMAN_6BIT_ALPHABET`);
      assert.match(pad2, alphabetRe, `b=${b}: pad2 must use only HUFFMAN_6BIT_ALPHABET`);

      const huffLen = huffmanByteLength(pad1);
      assert.ok(huffLen < pad1.length, `b=${b}: Huffman length ${huffLen} must be < raw length ${pad1.length}`);
      assert.equal(
        (b + huffLen) % 468,
        0,
        `b=${b}: (${b} + ${huffLen}) must be an exact multiple of 468`,
      );
      assert.notEqual(pad1, pad2, `b=${b}: consecutive random paddings must differ`);
    }
  });
});
