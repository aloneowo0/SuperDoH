import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";

const config = JSON.parse(await readFile(".acceptance/native-cel/deploy-config.jsonc", "utf8"));
const { GATE_SECRET: secret } = JSON.parse(await readFile(".acceptance/native-cel/secret.json", "utf8"));
if (typeof secret !== "string" || secret.length < 32) throw new Error("Missing or invalid generated gate secret.");
const subdomain = process.env.NATIVE_CEL_WORKERS_DEV_SUBDOMAIN || "aloneowo0";
if (!/^[a-z0-9-]+$/.test(subdomain)) throw new Error("Invalid workers.dev account subdomain.");
const env = {
  ...process.env,
  NATIVE_CEL_GATE_URL: `https://${config.name}.${subdomain}.workers.dev`,
  NATIVE_CEL_GATE_SECRET: secret,
  NATIVE_CEL_GATE_EXPIRES_AT: config.vars.EXPIRES_AT,
};
const child = spawn(process.execPath, ["test/cloud/native-cel/runner.mjs"], { stdio: "inherit", env });
child.once("error", (error) => { throw error; });
child.once("exit", (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  else process.exitCode = code ?? 1;
});
