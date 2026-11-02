import { randomBytes } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

const scratch = ".acceptance/native-cel";
const configPath = join(scratch, "deploy-config.jsonc");
const secretPath = join(scratch, "secret.json");
const expiresAt = Date.now() + 30 * 60 * 1000;
const workerName = "superdoh-native-cel-20261029";
const config = {
  $schema: "../../node_modules/wrangler/config-schema.json",
  name: workerName,
  main: "./bundle.js",
  keep_vars: true,
  compatibility_date: "2026-10-19",
  compatibility_flags: ["enable_request_signal", "global_fetch_strictly_public", "no_nodejs_compat", "no_nodejs_compat_v2"],
  workers_dev: true,
  preview_urls: false,
  vars: { EXPIRES_AT: String(expiresAt), REQUEST_LIMIT: "200" },
  observability: { enabled: true, logs: { invocation_logs: false }, traces: { enabled: false } },
};
await mkdir(scratch, { recursive: true });
await writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, { flag: "wx", mode: 0o600 });
const secret = randomBytes(32).toString("base64url");
await writeFile(secretPath, `${JSON.stringify({ GATE_SECRET: secret }, null, 2)}\n`, { flag: "wx", mode: 0o600 });
console.log(JSON.stringify({ configPath, secretPath, workerName, expiresAt: new Date(expiresAt).toISOString(), requestLimit: 200, deployPerformed: false }));
