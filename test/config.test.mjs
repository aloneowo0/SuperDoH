import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import esbuild from 'esbuild';

import { buildConfig, parseBlockedCidrs } from '../scripts/build-config.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const SCRIPT_PATH = path.join(REPO_ROOT, 'scripts', 'build-config.mjs');

function withTempRoot(fn) {
  return async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-cfg-test-'));
    try {
      await fn(tmpDir);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

function writeConfig(rootDir, content) {
  fs.writeFileSync(path.join(rootDir, 'superdoh.config.js'), content, 'utf8');
}

describe('scripts/build-config.mjs', () => {
  it(
    'builds default configured=0 offline with zero network calls and emits valid config.ts + templates.ts',
    withTempRoot(async (tmpDir) => {
      writeConfig(
        tmpDir,
        `export default {
          configured: 0,
          upstreams: { google: true, cloudflare_Public: true },
        };\n`,
      );

      const originalFetch = globalThis.fetch;
      let fetchCount = 0;
      globalThis.fetch = async () => {
        fetchCount++;
        throw new Error('Unexpected network call during configured=0 build');
      };

      try {
        const res = await buildConfig({ rootDir: tmpDir });
        assert.equal(fetchCount, 0);
        assert.equal(res.cfg.configured, 0);

        const configTs = fs.readFileSync(res.configTsPath, 'utf8');
        const templatesTs = fs.readFileSync(res.templatesTsPath, 'utf8');

        assert.match(configTs, /export const CONFIGURED: 0 \| 1 = 0;/);
        assert.match(configTs, /google: \{ url: 'https:\/\/dns\.google\/dns-query', ecs: true \}/);
        assert.match(configTs, /cloudflare_Public: \{ url: 'https:\/\/cloudflare-dns\.com\/dns-query', ecs: false \}/);
        assert.match(configTs, /export const GEOIP_CF: readonly string\[\] = \[\];/);
        assert.match(configTs, /export const REGION = '';/);
        assert.match(configTs, /export const REGION_CONFIG: RegionConfigMap = \{\};/);

        assert.match(templatesTs, /export const HTML_CN: string = /);
        assert.match(templatesTs, /export const HTML_EN: string = /);
        assert.match(templatesTs, /export const CSS: string = /);
        assert.match(templatesTs, /export const JS: string = /);
        assert.match(templatesTs, /export const WIZARD_JS: string = /);
        assert.match(templatesTs, /__BASE_PATH_HTML__/);
        assert.match(templatesTs, /__BASE_PATH_JSON__/);
        assert.match(templatesTs, /__UPSTREAM_LIST__/);
        assert.match(templatesTs, /__CONFIGURED_VALUE__/);
      } finally {
        globalThis.fetch = originalFetch;
      }
    }),
  );

  it(
    'builds configured=1 via CLI (--root + .env CUSTOM_* override + regions.CN + SUPERDOH_SKIP_REMOTE_FETCH=1)',
    withTempRoot(async (tmpDir) => {
      writeConfig(
        tmpDir,
        `export default {
          configured: 1,
          upstreams: {
            google: true,
            dnspod: true,
            '360': true,
            inline_doh: 'https://doh.inline.example/dns-query',
          },
          ecsPrefix4: 24,
          ecsPrefix6: 64,
          autoConcurrency: 4,
          hardTimeoutMs: 1200,
          logLevel: 'warn',
          blockedCidrs: '127.0.0.0/8 10.0.0.0/8 ::/128 ::1/128',
          regions: {
            CN: {
              preferredCf: 'cf.090227.xyz',
              preferredCft: 'cft.example.com',
              preferredVrc: 'vrc.example.com',
              remap: 'twimg.com, twitter.com  x.com',
              ech: true,
              google: true,
            },
          },
        };\n`,
      );

      fs.writeFileSync(
        path.join(tmpDir, '.env'),
        [
          '# Optional .env overrides',
          'CUSTOM_MYDNS=https://mydns.example.org/dns-query',
          'ECS_PREFIX4=20',
        ].join('\n'),
        'utf8',
      );

      const { stdout } = await execFileAsync(process.execPath, [SCRIPT_PATH, '--root', tmpDir], {
        env: { ...process.env, SUPERDOH_SKIP_REMOTE_FETCH: '1' },
      });
      assert.match(stdout, /CONFIGURED=1/);

      const configTs = fs.readFileSync(path.join(tmpDir, 'src', 'generated', 'config.ts'), 'utf8');
      assert.match(configTs, /export const CONFIGURED: 0 \| 1 = 1;/);
      assert.match(configTs, /'360': \{ url: 'https:\/\/doh\.360\.cn\/dns-query', ecs: true \}/);
      assert.match(configTs, /inline_doh: \{ url: 'https:\/\/doh\.inline\.example\/dns-query', ecs: true \}/);
      assert.match(configTs, /mydns: \{ url: 'https:\/\/mydns\.example\.org\/dns-query', ecs: true \}/);
      assert.match(configTs, /export const FOREIGN_UPSTREAMS: readonly string\[\] = \['google', 'inline_doh', 'mydns'\];/);
      assert.match(configTs, /export const ECS_PREFIX4 = 20;/);
      assert.match(configTs, /export const ECS_PREFIX6 = 64;/);
      assert.match(configTs, /export const AUTO_CONCURRENCY = 4;/);
      assert.match(configTs, /export const HARD_TIMEOUT_MS = 1200;/);
      assert.match(configTs, /export const LOG_LEVEL: LogLevel = 'warn';/);
      assert.match(configTs, /export const REGION = 'CN';/);
      assert.match(configTs, /"remap": \[\s*"twimg\.com",\s*"twitter\.com",\s*"x\.com"\s*\]/);
      assert.match(configTs, /"ech": true/);
      assert.match(configTs, /"google": \[\]/);
    }),
  );

  it(
    'fetches GeoIP and Cealing-Host lists when configured=1 with active regions and remote fetch enabled',
    withTempRoot(async (tmpDir) => {
      writeConfig(
        tmpDir,
        `export default {
          configured: 1,
          upstreams: { google: true },
          regions: {
            CN: { ech: true, google: true },
          },
          geoipUrl: 'https://geoip.mock.example/text/',
          cealingHostUrl: 'https://cealing.mock.example/Cealing-Host.json',
        };\n`,
      );

      const originalFetch = globalThis.fetch;
      const originalSkip = process.env.SUPERDOH_SKIP_REMOTE_FETCH;
      delete process.env.SUPERDOH_SKIP_REMOTE_FETCH;

      globalThis.fetch = async (url) => {
        const str = String(url);
        if (str.endsWith('/cloudflare.txt')) {
          return new Response('# comment\n104.16.0.0/13\n2606:4700::/32\n', { status: 200 });
        }
        if (str.startsWith('https://geoip.mock.example/')) {
          return new Response('198.51.100.0/24\n', { status: 200 });
        }
        if (str === 'https://cealing.mock.example/Cealing-Host.json') {
          return new Response(
            JSON.stringify([[['*google.com', '^excluded.google.com'], 'g.cn', '142.250.4.100']]),
            { status: 200 },
          );
        }
        return new Response('not found', { status: 404 });
      };

      try {
        const { configTsPath } = await buildConfig({ rootDir: tmpDir, skipRemoteFetch: false });
        const configTs = fs.readFileSync(configTsPath, 'utf8');
        assert.match(configTs, /export const GEOIP_CF: readonly string\[\] = \["104\.16\.0\.0\/13","2606:4700::\/32"\];/);
        assert.match(configTs, /"sni": "g\.cn"/);
        assert.match(configTs, /"142\.250\.4\.100"/);
        assert.match(configTs, /"googlevideo\.com"/);
      } finally {
        globalThis.fetch = originalFetch;
        if (originalSkip !== undefined) process.env.SUPERDOH_SKIP_REMOTE_FETCH = originalSkip;
      }
    }),
  );

  it(
    'rejects invalid configurations with descriptive errors and non-zero CLI exit code',
    async () => {
      const invalidCases = [
        {
          name: 'invalid configured value',
          config: `export default { configured: 2, upstreams: { google: true } };`,
          pattern: /Invalid configured/i,
        },
        {
          name: 'out-of-range ecsPrefix4: 33',
          config: `export default { configured: 1, upstreams: { google: true }, ecsPrefix4: 33 };`,
          pattern: /ecsPrefix4.*0\.\.32/i,
        },
        {
          name: 'out-of-range ecsPrefix6: 200',
          config: `export default { configured: 1, upstreams: { google: true }, ecsPrefix6: 200 };`,
          pattern: /ecsPrefix6.*0\.\.128/i,
        },
        {
          name: 'out-of-range hardTimeoutMs: 10',
          config: `export default { configured: 1, upstreams: { google: true }, hardTimeoutMs: 10 };`,
          pattern: /hardTimeoutMs.*50\.\.30000/i,
        },
        {
          name: 'invalid logLevel: verbose',
          config: `export default { configured: 1, upstreams: { google: true }, logLevel: 'verbose' };`,
          pattern: /Invalid logLevel/i,
        },
        {
          name: 'insecure http:// upstream URL',
          config: `export default { configured: 1, upstreams: { insecure: 'http://insecure.example/dns-query' } };`,
          pattern: /https:\/\//i,
        },
        {
          name: 'malformed IPv4 CIDR in blockedCidrs',
          config: `export default { configured: 1, upstreams: { google: true }, blockedCidrs: '999.0.0.1/24' };`,
          pattern: /blockedCidrs|IPv4/i,
        },
        {
          name: 'malformed IPv6 CIDR in blockedCidrs',
          config: `export default { configured: 1, upstreams: { google: true }, blockedCidrs: '2001:db8/32' };`,
          pattern: /blockedCidrs|IPv6/i,
        },
        {
          name: 'out-of-range CIDR mask in blockedCidrs',
          config: `export default { configured: 1, upstreams: { google: true }, blockedCidrs: '10.0.0.0/33' };`,
          pattern: /0\.\.32/i,
        },
        {
          name: 'zero enabled upstreams when configured=1',
          config: `export default { configured: 1, upstreams: { google: false, cloudflare_Public: false } };`,
          pattern: /No upstreams enabled|at least 1 upstream/i,
        },
      ];

      for (const tc of invalidCases) {
        await withTempRoot(async (tmpDir) => {
          writeConfig(tmpDir, tc.config);
          await assert.rejects(
            () => buildConfig({ rootDir: tmpDir, skipRemoteFetch: true }),
            tc.pattern,
            `Expected buildConfig to reject for: ${tc.name}`,
          );
        })();
      }

      // Also verify CLI exits non-zero with descriptive stderr message via SUPERDOH_ROOT
      await withTempRoot(async (tmpDir) => {
        writeConfig(
          tmpDir,
          `export default { configured: 1, upstreams: { bad: 'http://insecure.example' } };`,
        );
        await assert.rejects(
          () =>
            execFileAsync(process.execPath, [SCRIPT_PATH], {
              env: { ...process.env, SUPERDOH_ROOT: tmpDir, SUPERDOH_SKIP_REMOTE_FETCH: '1' },
            }),
          (err) => {
            assert.notEqual(err.code, 0);
            assert.match(err.stderr, /https:\/\//i);
            return true;
          },
        );
      })();
    },
  );

  it('parses valid IPv4 and IPv6 blockedCidrs accurately', () => {
    const parsed = parseBlockedCidrs('127.0.0.0/8 ::/128 ::1/128 2001:db8::/32');
    assert.deepEqual(parsed, [
      { family: 4, addr: [127, 0, 0, 0], mask: 8 },
      { family: 6, mask: 128 },
      { family: 6, addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], mask: 128 },
      { family: 6, addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], mask: 32 },
    ]);
  });

  it('serves localized homepages from src/homepage.ts with escaped entrance, host, and upstream table', async () => {
    const bundled = await esbuild.build({
      entryPoints: [path.join(REPO_ROOT, 'src', 'homepage.ts')],
      bundle: true,
      format: 'esm',
      write: false,
    });
    const code = bundled.outputFiles[0].text;
    const dataUrl = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
    const homepageMod = await import(dataUrl);

    const upstreams = {
      google: { url: 'https://dns.google/dns-query', ecs: true },
      cloudflare_Public: { url: 'https://cloudflare-dns.com/dns-query', ecs: false },
    };

    const cnRes = homepageMod.serveHomepage(
      new Request('https://doh.example.com/secret/'),
      upstreams,
      ['auto', 'google', 'cloudflare_Public'],
      0,
      '/secret',
    );
    assert.equal(cnRes.status, 200);
    assert.equal(cnRes.headers.get('Content-Type'), 'text/html;charset=utf-8');
    const cnHtml = await cnRes.text();
    assert.match(cnHtml, /window\.__CONFIGURED__ = 0;/);
    assert.match(cnHtml, /window\.__BASE_PATH__ = "\/secret";/);
    assert.match(cnHtml, /href="\/secret\/en"/);
    assert.match(cnHtml, /src="\/secret\/js\/resolver\.js"/);
    assert.match(cnHtml, /src="\/secret\/js\/config-wizard\.js"/);
    assert.match(cnHtml, /<span class="endpoint">\/secret\/auto\/dns-query<\/span>/);
    assert.match(cnHtml, /<table class="caps-table">/);

    const enRes = homepageMod.serveHomepageEn(
      new Request('https://doh.example.com/secret/en'),
      upstreams,
      ['auto', 'google'],
      1,
      '/secret',
    );
    const enHtml = await enRes.text();
    assert.match(enHtml, /window\.__CONFIGURED__ = 1;/);
    assert.match(enHtml, /href="\/secret\/"/);
  });
});
