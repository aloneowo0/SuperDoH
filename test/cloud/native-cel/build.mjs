import { build } from "../../../.acceptance/native-cel/node_modules/esbuild/lib/main.js";
import { mkdir } from "node:fs/promises";

await mkdir(".acceptance/native-cel", { recursive: true });
const { metafile } = await build({
  entryPoints: ["test/cloud/native-cel/main.js"],
  outfile: ".acceptance/native-cel/bundle.js",
  bundle: true,
  platform: "browser",
  format: "esm",
  target: "es2022",
  packages: "bundle",
  nodePaths: [".acceptance/native-cel/node_modules"],
  sourcemap: false,
  metafile: true,
  logLevel: "info",
});
const forbidden = Object.keys(metafile.inputs).filter((path) => /node_modules[\\/]node:/.test(path));
if (forbidden.length) throw new Error(`Node builtin in bundle graph: ${forbidden.join(", ")}`);
