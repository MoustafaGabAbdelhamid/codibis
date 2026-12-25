/** Runs the packaged extension in a real, separate VS Code and checks the list from the project plan.
 *
 *  node e2e/vscode.mjs [folder for pictures]
 *
 *  It installs the .vsix into a temporary profile, so your own VS Code is not touched.
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { _electron } from "playwright-core";
import { ROOT } from "./browser.mjs";

const PORT = 8058;
const OUT = process.argv[2] ?? join(ROOT, "docs", "images");
const CODE = process.env.CODIBIS_VSCODE ?? join(process.env.LOCALAPPDATA ?? "", "Programs", "Microsoft VS Code", "Code.exe");
const PYTHON = process.env.CODIBIS_PYTHON ?? "python";
const SERVER_ROOT = process.env.CODIBIS_ROOT ?? ROOT;

const base = mkdtempSync(join(tmpdir(), "sl-"));
const [profile, extensions, project] = ["user", "ext", "corner-shop"].map((name) => join(base, name));
mkdirSync(join(profile, "User"), { recursive: true });
mkdirSync(extensions);
cpSync(join(ROOT, "samples", "project", "vulnerable"), project, { recursive: true });
writeFileSync(
  join(profile, "User", "settings.json"),
  JSON.stringify({
    "codibis.backendUrl": `http://127.0.0.1:${PORT}`,
    "telemetry.telemetryLevel": "off",
    "update.mode": "none",
    "extensions.autoUpdate": false,
    "extensions.ignoreRecommendations": true,
    "workbench.startupEditor": "none",
    "workbench.colorTheme": "Default Light Modern",
    "workbench.secondarySideBar.defaultVisibility": "hidden",
    "chat.commandCenter.enabled": false,
    "security.workspace.trust.enabled": false,
    "git.enabled": false,
    "editor.minimap.enabled": false,
    "editor.stickyScroll.enabled": false,
    "editor.fontSize": 15,
    "editor.hover.delay": 100,
    "window.titleBarStyle": "custom",
    "window.restoreWindows": "none",
  }),
);

const cli = join(CODE, "..", "bin", process.platform === "win32" ? "code.cmd" : "code");
const vsix = join(ROOT, "vscode-extension", "codibis-1.1.0.vsix");
assert.ok(existsSync(vsix), "Build the extension first: npm run package");
execFileSync(`"${cli}"`, ["--user-data-dir", `"${profile}"`, "--extensions-dir", `"${extensions}"`, "--install-extension", `"${vsix}"`], { shell: true, stdio: "ignore" });

const startBackend = async () => {
  const server = spawn(PYTHON, ["-m", "cli.sca", "serve", "--port", String(PORT)], { cwd: SERVER_ROOT, stdio: "ignore" });
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if ((await fetch(`http://127.0.0.1:${PORT}/api/health`).catch(() => null))?.ok) return server;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error("The backend did not start.");
};

let server = await startBackend();
const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;
const app = await _electron.launch({
  executablePath: CODE,
  args: [project, join(project, "app.py"), "--user-data-dir", profile, "--extensions-dir", extensions, "--skip-welcome", "--skip-release-notes", "--disable-workspace-trust", "--new-window"],
  env,
});
const passed = [];
const check = (name) => {
  passed.push(name);
  console.log(`ok  ${name}`);
};
let page;
const shot = async (name) => {
  await page.screenshot({ path: join(OUT, `${name}.png`), animations: "disabled" });
};
const command = async (title) => {
  await page.keyboard.press("F1");
  await page.locator(".quick-input-widget input").first().waitFor();
  await page.keyboard.insertText(title);
  await page.locator(".quick-input-list .monaco-list-row", { hasText: title }).first().waitFor();
  await page.keyboard.press("Enter");
};
const goToLine = async (line, column = 1) => {
  await page.keyboard.press("Control+g");
  await page.locator(".quick-input-widget input").first().waitFor();
  await page.keyboard.insertText(`${line}:${column}`); // the box already contains ":"
  await page.keyboard.press("Enter");
  await page.locator(".statusbar-item", { hasText: `Ln ${line},` }).waitFor();
};

try {
  page = await app.firstWindow();
  await page.setViewportSize({ width: 1360, height: 820 }).catch(() => undefined);
  await page.locator(".squiggly-error").first().waitFor({ timeout: 30_000 });
  const status = page.locator(".statusbar-item", { hasText: "Codibis" });
  await status.waitFor();
  assert.match(await status.innerText(), /Codibis \d+ [A-F]/);
  check("squiggles and the score of the file appear when a file is opened");

  await goToLine(28, 12);
  const word = page.locator(".view-line", { hasText: "database().execute(query)" }).locator("span", { hasText: "execute" }).last();
  await word.hover();
  const hover = page.locator(".monaco-hover", { hasText: "Attack path" }).first();
  await hover.waitFor({ timeout: 10_000 });
  const text = await hover.innerText();
  for (const part of ["SQL Injection", "CWE-89", "Severity: Critical", "Confidence: High", "line 26", "line 28", "Secure version"]) assert.ok(text.includes(part), part);
  await shot("vscode-hover");
  check("the hover shows name, CWE, severity, confidence, explanation, attack path and fix");

  await page.keyboard.press("Escape");
  await goToLine(28, 30);
  await page.keyboard.press("Control+.");
  await page.getByText("Apply secure fix: SQL Injection").first().waitFor({ timeout: 10_000 });
  await page.getByText("Suppress this finding").first().waitFor();
  await shot("vscode-quickfix");
  await page.keyboard.press("Enter");
  await page.locator(".view-line", { hasText: "(uid,)" }).first().waitFor({ timeout: 10_000 });
  check("the light bulb applies a verified fix");

  await page.keyboard.press("Control+Shift+m");
  await page.locator(".markers-panel .monaco-list-row").nth(3).waitFor({ timeout: 10_000 });
  await command("Codibis: Scan Workspace");
  await page.locator(".notification-toast", { hasText: "Codibis scanned" }).waitFor({ timeout: 20_000 });
  assert.match(await page.locator(".notification-toast", { hasText: "Codibis scanned" }).innerText(), /scanned 3 files: 24 findings/);
  await shot("vscode-problems");
  const filter = page.locator(".panel input[placeholder^='Filter']").first();
  await filter.fill("label_printer"); // the list shows only the rows that fit, so ask for the C file
  await page.locator(".markers-panel .monaco-list-row", { hasText: "label_printer.c" }).first().waitFor();
  await filter.fill("");
  check("the workspace scan fills the Problems panel for all files");

  await command("Notifications: Clear All Notifications");
  await goToLine(41, 10);
  await page.keyboard.press("Control+.");
  await page.getByText("Suppress this finding").first().waitFor();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await page.locator(".view-line", { hasText: "# sca-ignore: CWE-78" }).first().waitFor({ timeout: 10_000 });
  check("suppressing adds an sca-ignore comment");

  const errors = async () => Number(/(\d+)/.exec(await page.locator("[id='status.problems']").innerText())?.[1]);
  const before = await errors();
  await page.keyboard.press("Control+End");
  await page.keyboard.insertText("\neval(input())\n");
  for (let wait = 0; (await errors()) !== before + 1; wait += 1) {
    assert.ok(wait < 40, `still ${await errors()} errors`);
    await page.waitForTimeout(250);
  }
  check("new problems are found while typing");

  await command("Codibis: Open Security Report");
  const frame = page.frameLocator("iframe.webview").frameLocator("iframe");
  await frame.getByText("Fix these first").waitFor({ timeout: 20_000 });
  await shot("vscode-report");
  check("the report opens inside VS Code");

  server.kill();
  await new Promise((resolve) => server.once("exit", resolve));
  await page.locator(".tab", { hasText: "app.py" }).first().click();
  await page.keyboard.press("Control+End");
  await page.keyboard.insertText("x = 1\n");
  await page.locator(".statusbar-item", { hasText: "Codibis offline" }).waitFor({ timeout: 15_000 });
  const message = page.locator(".notification-toast", { hasText: "cannot reach its backend" });
  await message.waitFor({ timeout: 10_000 });
  assert.match(await message.innerText(), /Start it with: sca serve/);
  await page.keyboard.insertText("y = 2\n");
  await page.waitForTimeout(1500);
  assert.equal(await message.count(), 1);
  await shot("vscode-offline");
  check("one clear message when the backend is not running");

  server = await startBackend();
  await page.locator(".statusbar-item", { hasText: /Codibis \d+ [A-F]/ }).waitFor({ timeout: 25_000 });
  check("the extension continues by itself when the backend is back");
  console.log(`${passed.length} of 9 checks passed`);
} catch (error) {
  await page?.screenshot({ path: join(base, "failure.png") }).catch(() => undefined);
  if (existsSync(join(base, "failure.png"))) cpSync(join(base, "failure.png"), join(OUT, "vscode-failure.png"));
  console.error(`FAILED after ${passed.length} checks: ${error.message}`);
  process.exitCode = 1;
} finally {
  await app.close().catch(() => undefined);
  server.kill();
  await new Promise((resolve) => setTimeout(resolve, 800));
  rmSync(base, { recursive: true, force: true, maxRetries: 5 });
}
