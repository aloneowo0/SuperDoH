import { executeQuery } from '../../../.acceptance/native-baseline/legacy-entry.js';
import { createCpuComparisonWorker } from './worker-common.js';
import { legacyEnvironment } from './fixtures.mjs';

export default createCpuComparisonWorker({
  variant: 'baseline',
  execute: async (queryWire, testCase, env) => {
    const result = await executeQuery(queryWire, {
      ...legacyEnvironment(testCase),
      DNS_LIMITS: env.DNS_LIMITS,
    });
    return result.response;
  },
});
