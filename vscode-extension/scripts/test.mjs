import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { readdirSync, rmSync } from "node:fs";

const tests = readdirSync("test").filter((name) => name.endsWith(".test.ts"));
rmSync("out-test", { recursive: true, force: true });
await build({
  entryPoints: tests.map((name) => `test/${name}`),
  outdir: "out-test",
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node20",
});
const files = tests.map((name) => `out-test/${name.replace(/\.ts$/, ".js")}`);
const run = spawnSync(process.execPath, ["--test", "--test-concurrency=1", ...files], { stdio: "inherit" });
process.exit(run.status ?? 1);
