import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prepareDeployConfigs } from './prepare-deploy.mjs';

test('deploy preparation writes paired matching temporary configs without tokens or deploy calls', async () => {
  const outputDirectory = await mkdtemp(path.join(os.tmpdir(), 'cpu-bench-config-'));
  try {
    const { expiry, prepared, evidence } = await prepareDeployConfigs({ suffix: 'unit1', now: 1_000_000, outputDirectory });
    assert.equal(expiry, '2800000');
    assert.deepEqual(prepared.map(item => item.variant), ['baseline', 'candidate']);
    const configs = await Promise.all(prepared.map(item => readFile(path.join(outputDirectory, item.variant, 'wrangler.jsonc'), 'utf8').then(JSON.parse)));
    assert.equal(configs[0].name, 'superdoh-cpu-baseline-unit1');
    assert.equal(configs[1].name, 'superdoh-cpu-candidate-unit1');
    for (const config of configs) {
      assert.equal(config.preview_urls, false);
      assert.equal(config.compatibility_date, '2026-10-19');
      assert.deepEqual(config.compatibility_flags, configs[0].compatibility_flags);
      assert.deepEqual(config.limits, { cpu_ms: 50 });
      assert.equal(config.vars.CPU_BENCH_EXPIRES_AT, expiry);
      assert.deepEqual(JSON.parse(config.vars.DNS_LIMITS), JSON.parse(configs[0].vars.DNS_LIMITS));
      assert.equal(config.observability.logs.invocation_logs, true);
      assert.equal(config.observability.logs.head_sampling_rate, 1);
      assert.equal(config.observability.traces.enabled, false);
      assert.equal('CPU_BENCH_TOKEN' in config.vars, false);
    }
    assert.equal(evidence.legacySnapshot.sha256, '2162c4a317d895e9eeba8cf2804775d8ef81d17fd45597b013e5c80a3b153fee');
    assert.match(evidence.bundles.baseline.workerSha256, /^[a-f0-9]{64}$/);
    assert.match(evidence.bundles.baseline.wasmSha256, /^[a-f0-9]{64}$/);
    assert.match(evidence.bundles.candidate.workerSha256, /^[a-f0-9]{64}$/);
    assert.match(evidence.bundles.candidate.wasmSha256, /^[a-f0-9]{64}$/);
    assert.equal(JSON.stringify(evidence).includes('CPU_BENCH_TOKEN'), false);
    const evidenceFile = JSON.parse(await readFile(path.join(outputDirectory, 'prepared-evidence.json'), 'utf8'));
    assert.deepEqual(evidenceFile, evidence);
    const before = await readFile(path.join(outputDirectory, 'baseline', 'wrangler.jsonc'), 'utf8');
    await assert.rejects(() => prepareDeployConfigs({ suffix: 'unit1', now: 1_000_000, outputDirectory }));
    assert.equal(await readFile(path.join(outputDirectory, 'baseline', 'wrangler.jsonc'), 'utf8'), before);
  } finally {
    await rm(outputDirectory, { recursive: true, force: true });
  }
});

test('deploy preparation can select the account-default CPU limit without changing DNS limits', async () => {
  const outputDirectory = await mkdtemp(path.join(os.tmpdir(), 'cpu-bench-account-default-'));
  try {
    const { prepared, evidence } = await prepareDeployConfigs({ suffix: 'acct1', now: 1_000_000, outputDirectory, cpuLimitMode: 'account-default' });
    const configs = await Promise.all(prepared.map(item => readFile(path.join(outputDirectory, item.variant, 'wrangler.jsonc'), 'utf8').then(JSON.parse)));
    for (const config of configs) {
      assert.equal(Object.hasOwn(config, 'limits'), false);
      assert.deepEqual(JSON.parse(config.vars.DNS_LIMITS), { maxExecutionTimeMs: 3000, maxWork: 65536, maxQueryBytes: 4096, maxResponseBytes: 16384 });
    }
    assert.equal(evidence.cpuLimitMode, 'account-default');
  } finally {
    await rm(outputDirectory, { recursive: true, force: true });
  }
});

test('deploy preparation CLI emits safe deploy instructions without deploying or storing tokens', async () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
  const outputDirectory = await mkdtemp(path.join(os.tmpdir(), 'cpu-bench-cli-'));
  try {
    const script = path.join(root, 'test/cloud/native-cpu-comparison/prepare-deploy.mjs');
    const child = spawnSync(process.execPath, [script, '--suffix', 'cli1', '--output-directory', outputDirectory], {
      cwd: root, encoding: 'utf8', timeout: 30_000,
    });
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stderr, '');
    const result = JSON.parse(child.stdout);
    assert.equal(result.status, 'prepared-only; no deploy or secret was created');
    assert.equal(result.workers.length, 2);
    assert.ok(result.workers.every(worker => worker.deployCommand.includes('wrangler deploy')));
    assert.equal('secretCommand' in result.workers[0], false);
    assert.equal('secretSetter' in result, false);
    assert.equal(result.evidence.configs.every(config => config.variant && config.name && config.configSha256), true);
    assert.equal(result.evidence.configs.length, 2);
    assert.equal(JSON.parse(await readFile(path.join(outputDirectory, 'prepared-evidence.json'), 'utf8')).suffix, 'cli1');
  } finally {
    await rm(outputDirectory, { recursive: true, force: true });
  }
});

test('deploy preparation rejects unsafe suffixes before writing configs', async () => {
  await assert.rejects(() => prepareDeployConfigs({ suffix: '../leak', now: 1_000_000 }), /lowercase alphanumeric/);
});
