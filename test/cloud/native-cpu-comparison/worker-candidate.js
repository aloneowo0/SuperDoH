import { executeDnsPlan } from '../../../src/native/application.js';
import { createCpuComparisonWorker } from './worker-common.js';
import { nativeConfiguration } from './fixtures.mjs';

export default createCpuComparisonWorker({
  variant: 'candidate',
  execute: (queryWire, testCase, env) => executeDnsPlan(queryWire, nativeConfiguration(testCase), { limits: env.DNS_LIMITS }),
});
