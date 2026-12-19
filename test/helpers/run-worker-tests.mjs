import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildWorkerBundles } from './worker-harness.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEST_DIR = path.resolve(__dirname, '..');

function collectTestFiles() {
  const workerFiles = fs
    .readdirSync(TEST_DIR)
    .filter((name) => /^worker-.+\.test\.mjs$/.test(name))
    .sort()
    .map((name) => path.join(TEST_DIR, name));
  return [path.join(TEST_DIR, 'config.test.mjs'), ...workerFiles];
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdoh-worker-suite-'));
  let exitCode = 1;
  try {
    await buildWorkerBundles(tmpDir);
    const files = collectTestFiles();
    const res = spawnSync(process.execPath, ['--test', ...files], {
      stdio: 'inherit',
      env: {
        ...process.env,
        SUPERDOH_TEST_BUNDLE_DIR: tmpDir,
      },
    });
    exitCode = typeof res.status === 'number' ? res.status : 1;
    if (res.error) {
      console.error(res.error);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
  process.exit(exitCode);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
