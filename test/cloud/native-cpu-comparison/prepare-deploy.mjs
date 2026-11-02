import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import './build.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const outputRoot = path.join(root, '.acceptance/native-cpu-comparison');
const variants = ['baseline', 'candidate'];
const compatibilityDate = '2026-10-19';
const compatibilityFlags = ['enable_request_signal', 'global_fetch_strictly_public', 'no_nodejs_compat', 'no_nodejs_compat_v2'];
const dnsLimits = JSON.stringify({ maxExecutionTimeMs: 3000, maxWork: 65536, maxQueryBytes: 4096, maxResponseBytes: 16384 });

export async function prepareDeployConfigs({ suffix, now = Date.now(), outputDirectory = outputRoot }) {
  if (typeof suffix !== 'string' || !/^[a-z0-9]{4,12}$/.test(suffix)) throw new TypeError('Use a lowercase alphanumeric temporary suffix (4-12 characters).');
  if (!Number.isSafeInteger(now)) throw new TypeError('Invalid preparation time.');
  const expiry = String(now + 30 * 60 * 1000);
  const prepared = [];
  for (const variant of variants) {
    const name = `superdoh-cpu-${variant}-${suffix}`;
    const directory = path.join(outputDirectory, variant);
    const configPath = path.join(directory, 'wrangler.jsonc');
    const config = {
      $schema: '../../../node_modules/wrangler/config-schema.json',
      name,
      main: 'worker.js',
      workers_dev: true,
      preview_urls: false,
      compatibility_date: compatibilityDate,
      compatibility_flags: compatibilityFlags,
      limits: { cpu_ms: 50 },
      vars: { CPU_BENCH_EXPIRES_AT: expiry, DNS_LIMITS: dnsLimits },
      observability: {
        enabled: true,
        logs: { invocation_logs: true, head_sampling_rate: 1 },
        traces: { enabled: false },
      },
    };
    await mkdir(directory, { recursive: true });
    await writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    const configBytes = await readFile(configPath);
    prepared.push({ variant, name, configPath: path.relative(root, configPath).replaceAll(path.sep, '/'), configSha256: createHash('sha256').update(configBytes).digest('hex') });
  }
  const buildEvidence = JSON.parse(await readFile(path.join(outputRoot, 'build-evidence.json'), 'utf8'));
  const evidence = {
    suffix,
    expiresAt: expiry,
    legacySnapshot: buildEvidence.legacySnapshot,
    bundles: buildEvidence.bundles,
    configs: prepared.map(({ variant, name, configPath, configSha256 }) => ({ variant, name, configPath, configSha256 })),
  };
  await writeFile(path.join(outputDirectory, 'prepared-evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  return Object.freeze({ expiry, prepared, evidence });
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
  const suffixIndex = process.argv.indexOf('--suffix');
  const suffix = suffixIndex >= 0 ? process.argv[suffixIndex + 1] : undefined;
  if (!suffix) throw new Error('Usage: node test/cloud/native-cpu-comparison/prepare-deploy.mjs --suffix <4-12 lowercase letters/digits>');
  const outputDirectoryIndex = process.argv.indexOf('--output-directory');
  if (outputDirectoryIndex >= 0 && !process.argv[outputDirectoryIndex + 1]) throw new Error('--output-directory requires a path.');
  const outputDirectory = outputDirectoryIndex >= 0 ? path.resolve(process.argv[outputDirectoryIndex + 1]) : outputRoot;
  const { expiry, prepared, evidence } = await prepareDeployConfigs({ suffix, outputDirectory });
  console.log(JSON.stringify({
    status: 'prepared-only; no deploy or secret was created',
    expiresAt: expiry,
    evidence,
    workers: prepared.map(worker => ({
      variant: worker.variant,
      name: worker.name,
      deployCommand: `npx wrangler deploy --config ${worker.configPath}`,
    })),
  }));
}
