import { scope } from './scope.js';

export default {
  async fetch() {
    const checks = Object.create(null), failures = [];
    await scope(async (name, run) => {
      try { await run(); checks[name] = true; }
      catch (error) { checks[name] = false; failures.push({ name, message: String(error?.message ?? 'failed').slice(0, 160) }); }
    });
    const pass = Object.values(checks).every(value => value === true) && failures.length === 0;
    return Response.json({ pass, checks, failures }, { status: pass ? 200 : 500 });
  },
};
