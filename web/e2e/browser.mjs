/** Starts the real server and a real browser for the end-to-end tests. */

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** An installed browser is used, so nothing has to be downloaded. */
export async function launch(options = {}) {
  const wanted = process.env.CODIBIS_BROWSER ? [process.env.CODIBIS_BROWSER] : ["msedge", "chrome", "chromium"];
  for (const channel of wanted) {
    try {
      return await chromium.launch({ channel, ...options });
    } catch (error) {
      if (channel === wanted.at(-1)) throw error;
    }
  }
}

export async function startServer(port) {
  const local = ["Scripts/python.exe", "bin/python"].map((name) => join(ROOT, ".venv", name)).find((path) => existsSync(path));
  const python = process.env.CODIBIS_PYTHON ?? local ?? "python";
  const env = { ...process.env, CODIBIS_SCANS_PER_MINUTE: "5000", CODIBIS_LIVE_SCANS_PER_MINUTE: "5000" };
  const server = spawn(python, ["-m", "cli.sca", "serve", "--port", String(port)], { cwd: ROOT, env, stdio: "ignore" });
  const url = `http://127.0.0.1:${port}`;
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (server.exitCode !== null) throw new Error(`The server stopped with code ${server.exitCode}.`);
    const answer = await fetch(`${url}/api/health`).catch(() => null);
    if (answer?.ok) return { url, stop: () => server.kill() };
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  server.kill();
  throw new Error("The server did not start.");
}
