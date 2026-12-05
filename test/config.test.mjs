import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

import {
  VERCEL_CIDRS,
  compileCidrIntervals,
  extractCealingGoogleRules,
  fetchRemoteText,
  generateCidrsTs,
  generateGoogleProxyTs,
  syncData,
} from '../scripts/sync-data.mjs';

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

async function bundleAndImportTs(relPath) {
  const result = await esbuild.build({
    entryPoints: [path.join(REPO_ROOT, relPath)],
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    mainFields: ['module', 'main'],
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

  it('generateCidrsTs emits valid TypeScript with CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS', () => {
    const ts = generateCidrsTs({
      CF: ['1.1.1.0/24', '2606:4700::/32'],
      CFT: ['13.32.0.0/15'],
      META: ['57.144.44.0/24'],
      VRC: ['76.76.21.0/24'],
    });

    assert.match(ts, /import type \{ CompiledCidrs \} from '\.\.\/types\.js';/);
    assert.match(ts, /export const CF_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const CFT_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const META_CIDRS: CompiledCidrs =/);
    assert.match(ts, /export const VRC_CIDRS: CompiledCidrs =/);
    assert.match(ts, /0x1010100, 0x10101ff/);
    assert.match(ts, /0x26064700000000000000000000000000n/);

    // Verify generated output compiles cleanly with esbuild without syntax/type errors
    const transformed = esbuild.transformSync(ts, { loader: 'ts', format: 'esm' });
    assert.match(transformed.code, /CF_CIDRS/);
  });

  it('extractCealingGoogleRules filters, normalizes, merges, and supplements Google/YouTube rules', () => {
    assert.deepEqual(extractCealingGoogleRules(null), []);
    assert.deepEqual(extractCealingGoogleRules('not-an-array'), []);

    const rules = extractCealingGoogleRules([
      [['*example.org'], 'ex.org', '192.0.2.1'], // non-Google ignored
      [['*google.com'], 'g.cn', '[2001:db8::1]'], // bracketed IPv6 ignored
      [['*google.com'], 'g.cn', ''], // empty IP ignored
      [['*google.com#$', '^excluded.google.com', '*youtube.com'], 'g.cn', '142.250.4.100'],
      [['*gstatic.com', '*youtube.com'], 'g.cn', '142.250.4.100'], // same ip+sni -> merged + deduped
      [['*gemini.google.com'], '', '47.102.115.14'],
    ]);

    assert.equal(rules.length, 2);

    const gcnRule = rules.find((r) => r.ips[0] === '142.250.4.100');
    assert.ok(gcnRule);
    assert.ok(gcnRule.domains.includes('google.com'));
    assert.ok(gcnRule.domains.includes('youtube.com'));
    assert.ok(gcnRule.domains.includes('gstatic.com'));
    assert.ok(gcnRule.domains.includes('googlevideo.com'));
    assert.ok(gcnRule.domains.includes('googleusercontent.com'));
    assert.ok(!gcnRule.domains.some((d) => d.includes('^excluded')));
    assert.equal(new Set(gcnRule.domains).size, gcnRule.domains.length);

    const geminiRule = rules.find((r) => r.ips[0] === '47.102.115.14');
    assert.deepEqual(geminiRule, {
      domains: ['gemini.google.com'],
      ips: ['47.102.115.14'],
    });
  });

  it('generateGoogleProxyTs emits valid TypeScript with deduplicated GOOGLE_MATCH_DOMAINS', () => {
    const ts = generateGoogleProxyTs([
      { domains: ['gemini.google.com', 'google.com'], ips: ['47.102.115.14'] },
      { domains: ['google.com', 'youtube.com'], ips: ['142.250.4.100'] },
    ]);

    assert.match(ts, /import type \{ StaticAddressRule \} from '\.\.\/types\.js';/);
    assert.match(ts, /export const GOOGLE_PROXY_RULES: readonly StaticAddressRule\[\] =/);
    assert.match(ts, /export const GOOGLE_MATCH_DOMAINS: readonly string\[\] =/);

    const transformed = esbuild.transformSync(ts, { loader: 'ts', format: 'esm' });
    assert.match(transformed.code, /GOOGLE_PROXY_RULES/);
    assert.match(transformed.code, /GOOGLE_MATCH_DOMAINS/);

    const countGoogle = ts.match(/'google\.com'/g)?.length ?? 0;
    // Appears twice in GOOGLE_PROXY_RULES + once in GOOGLE_MATCH_DOMAINS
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
            if (url.endsWith('/cloudflare.txt')) return '# cf\n1.1.1.0/24\n2606:4700::/32\n';
            if (url.endsWith('/cloudfront.txt')) return '13.32.0.0/15\n';
            if (url.endsWith('/facebook.txt')) return '57.144.44.0/24\n';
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
        assert.equal(res.counts.googleRules, 1);
        assert.ok(fs.existsSync(path.join(tmpDir, 'cidrs.ts')));
        assert.ok(fs.existsSync(path.join(tmpDir, 'google-proxy.ts')));

        const skipDir = path.join(tmpDir, 'skip-cealing');
        const skipRes = await syncData({
          outDir: skipDir,
          skipCealing: true,
          fetchText: async () => '1.1.1.0/24\n',
        });
        assert.equal(skipRes.googleProxyPath, null);
        assert.equal(skipRes.counts.googleRules, 0);
        assert.ok(fs.existsSync(path.join(skipDir, 'cidrs.ts')));
        assert.equal(fs.existsSync(path.join(skipDir, 'google-proxy.ts')), false);

        await assert.rejects(
          () =>
            syncData({
              outDir: tmpDir,
              skipCealing: true,
              fetchText: async () => '# only comments\n\n',
            }),
          /returned 0 CIDRs/,
        );

        await assert.rejects(
          () =>
            syncData({
              outDir: tmpDir,
              fetchText: async (url) => (url.endsWith('Cealing-Host.json') ? '[]' : '1.1.1.0/24\n'),
            }),
          /returned 0 Google proxy rules/,
        );
      } finally {
        globalThis.fetch = originalFetch;
      }
    }),
  );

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

describe('committed src/data/*, src/cidr.ts, and src/config.ts invariants', () => {
  it('CF_CIDRS, CFT_CIDRS, META_CIDRS, VRC_CIDRS, and BLOCKED_CIDRS satisfy sorted disjoint interval invariants', async () => {
    const cidrsMod = await bundleAndImportTs('src/data/cidrs.ts');
    const configMod = await bundleAndImportTs('src/config.ts');
    const cidrUtil = await bundleAndImportTs('src/cidr.ts');

    for (const [name, compiled] of [
      ['CF_CIDRS', cidrsMod.CF_CIDRS],
      ['CFT_CIDRS', cidrsMod.CFT_CIDRS],
      ['META_CIDRS', cidrsMod.META_CIDRS],
      ['VRC_CIDRS', cidrsMod.VRC_CIDRS],
      ['BLOCKED_CIDRS', configMod.BLOCKED_CIDRS],
    ]) {
      assertCompiledCidrsInvariants(name, compiled);
      assert.ok(compiled.v4.length >= 2, `${name}.v4 must be non-empty`);
    }

    assert.ok(cidrsMod.CF_CIDRS.v6.length > 0, 'CF_CIDRS.v6 must be non-empty');
    assert.ok(cidrsMod.META_CIDRS.v6.length > 0, 'META_CIDRS.v6 must be non-empty');
    assert.ok(configMod.BLOCKED_CIDRS.v6.length > 0, 'BLOCKED_CIDRS.v6 must be non-empty');

    // Verify boundary matching via matchCompiledBytes across every dataset
    for (const compiled of [
      cidrsMod.CF_CIDRS,
      cidrsMod.CFT_CIDRS,
      cidrsMod.META_CIDRS,
      cidrsMod.VRC_CIDRS,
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

    // Known IPv4/IPv6 sample checks via matchCompiledIp
    assert.equal(cidrUtil.matchCompiledIp('1.1.1.1', cidrsMod.CF_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('8.8.8.8', cidrsMod.CF_CIDRS), false);
    assert.equal(cidrUtil.matchCompiledIp('57.144.44.1', cidrsMod.META_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('8.8.8.8', cidrsMod.META_CIDRS), false);
    assert.equal(cidrUtil.matchCompiledIp('76.76.21.21', cidrsMod.VRC_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('8.8.8.8', cidrsMod.VRC_CIDRS), false);

    assert.equal(cidrUtil.matchCompiledIp('0.0.0.0', configMod.BLOCKED_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('127.0.0.1', configMod.BLOCKED_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('127.255.255.254', configMod.BLOCKED_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('::', configMod.BLOCKED_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('::1', configMod.BLOCKED_CIDRS), true);
    assert.equal(cidrUtil.matchCompiledIp('1.1.1.1', configMod.BLOCKED_CIDRS), false);
    assert.equal(cidrUtil.matchCompiledIp('2001:4860:4860::8888', configMod.BLOCKED_CIDRS), false);
    assert.equal(cidrUtil.matchCompiledIp('not-an-ip', configMod.BLOCKED_CIDRS), false);
    assert.equal(cidrUtil.matchCompiledBytes([1, 2, 3], configMod.BLOCKED_CIDRS), false);

    // Runtime compileCidrs matches expected behavior
    const custom = cidrUtil.compileCidrs(['203.0.113.0/24', '203.0.114.0/24', '2001:db8::/32']);
    assertCompiledCidrsInvariants('custom', custom);
    assert.equal(custom.v4.length, 2); // adjacent /24s merged into one /23
    assert.equal(cidrUtil.matchCompiledIp('203.0.113.42', custom), true);
    assert.equal(cidrUtil.matchCompiledIp('203.0.114.99', custom), true);
    assert.equal(cidrUtil.matchCompiledIp('203.0.115.1', custom), false);
    assert.equal(cidrUtil.matchCompiledIp('2001:db8::1', custom), true);
  });

  it('DEFAULT_CONFIG, SERVICE_PROFILES, and GOOGLE_PROXY_RULES are statically valid', async () => {
    const configMod = await bundleAndImportTs('src/config.ts');
    const googleMod = await bundleAndImportTs('src/data/google-proxy.ts');

    const cfg = configMod.DEFAULT_CONFIG;
    assert.ok(Array.isArray(cfg.upstreams) && cfg.upstreams.length >= 2);
    assert.ok(cfg.upstreams.some((u) => u.ecs === true), 'must have at least 1 ECS upstream');
    assert.deepEqual(
      cfg.upstreams.map((u) => ({ name: u.name, url: u.url, ecs: u.ecs })),
      [
        { name: 'google', url: 'https://dns.google/dns-query', ecs: true },
        { name: 'opendns', url: 'https://dns.opendns.com/dns-query', ecs: false },
      ],
    );
    for (const u of cfg.upstreams) {
      assert.ok(u.name.length > 0);
      assert.match(
        u.url,
        /^(?:https|tls|dot|tcp):\/\//,
        `upstream ${u.name} must use https://, tls://, dot://, or tcp://`,
      );
    }

    assert.equal(cfg.ecsPrefix4, 24);
    assert.equal(cfg.ecsPrefix6, 56);
    assert.ok(cfg.ecsProtectMs >= 0);
    assert.ok(cfg.hardTimeoutMs > 0);
    assert.ok(cfg.preferredTimeoutMs > 0);

    assert.ok(Array.isArray(cfg.profiles) && cfg.profiles.length >= 5);
    const ids = cfg.profiles.map((p) => p.id);
    assert.equal(new Set(ids).size, ids.length, 'profile IDs must be unique');
    for (const profile of cfg.profiles) {
      assert.ok(Array.isArray(profile.regions) && profile.regions.length > 0);
      assert.ok(
        (profile.match.domains?.length ?? 0) > 0 || profile.match.cidrs !== undefined,
        `profile ${profile.id} must define domains or cidrs match`,
      );
      if (profile.address?.kind === 'preferred') {
        assert.ok(profile.address.domain.length > 0);
      } else if (profile.address?.kind === 'static') {
        assert.ok(['prepend', 'merge-cidr', 'replace'].includes(profile.address.mode));
        assert.ok(Array.isArray(profile.address.rules));
      }
      if (profile.ech?.kind === 'dns') {
        assert.ok(profile.ech.domain.length > 0);
      } else if (profile.ech?.kind === 'tls-probe') {
        assert.ok(profile.ech.targets.length > 0);
      }
    }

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
});

describe('repo cleanup, wrangler.jsonc & zero-codegen build verification', () => {
  it('obsolete frontend, config codegen, logger, and legacy routing files are deleted', () => {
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
    ];
    for (const rel of deletedPaths) {
      assert.equal(
        fs.existsSync(path.join(REPO_ROOT, rel)),
        false,
        `Obsolete path must be deleted: ${rel}`,
      );
    }
  });

  it('package.json and wrangler.jsonc contain zero config codegen and enforce no_nodejs_compat', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.scripts.build, 'npm run build:packages');
    assert.equal(pkg.scripts['build:config'], undefined);
    assert.equal(pkg.scripts['sync-data'], 'node scripts/sync-data.mjs');
    assert.doesNotMatch(JSON.stringify(pkg.scripts), /build-config/);

    const wranglerRaw = fs.readFileSync(path.join(REPO_ROOT, 'wrangler.jsonc'), 'utf8');
    const wrangler = JSON.parse(wranglerRaw);
    assert.equal(wrangler.main, 'src/index.ts');
    assert.deepEqual(wrangler.compatibility_flags, ['no_nodejs_compat', 'no_nodejs_compat_v2']);
    assert.equal(wrangler.build?.command, 'npm run build:packages');
    assert.equal(wrangler.observability?.enabled, true);
  });
});
