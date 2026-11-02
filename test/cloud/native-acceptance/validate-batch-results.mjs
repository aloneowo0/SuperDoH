import { readFile } from 'node:fs/promises';
import { validateBatchResults } from './batch-results.mjs';

const inputPath = process.argv[2];
if (!inputPath) {
  console.log(JSON.stringify({ passed: false, code: 'INPUT_PATH_REQUIRED' }));
  process.exitCode = 2;
} else {
  try {
    const input = JSON.parse(await readFile(inputPath, 'utf8'));
    console.log(JSON.stringify(validateBatchResults(input)));
  } catch (error) {
    console.log(JSON.stringify({
      passed: false,
      code: /^[A-Z0-9_]+$/.test(error?.code ?? '') ? error.code : 'BATCH_VALIDATION_FAILED',
      ...(typeof error?.id === 'string' ? { id: error.id } : {}),
      ...(typeof error?.field === 'string' ? { field: error.field } : {}),
    }));
    process.exitCode = 1;
  }
}
