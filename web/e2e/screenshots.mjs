/** Takes the pictures of the web app that are used in the report, the slides and the README. */

import { join } from "node:path";
import { launch, ROOT, startServer } from "./browser.mjs";

const OUT = process.argv[2] ?? join(ROOT, "docs", "images");
const server = await startServer(8057);
// A real zoom level instead of deviceScaleFactor: Chromium draws framed pages too small with an emulated one.
const browser = await launch({ args: ["--force-device-scale-factor=1.5", "--window-size=1456,960"] });
const context = await browser.newContext({ viewport: null, colorScheme: "light" });
const page = await context.newPage();
const shot = async (name) => {
  await page.mouse.move(0, 0);
  await page.waitForTimeout(350);
  await page.screenshot({ path: join(OUT, `${name}.png`) });
};
const upload = async (name) => {
  const done = page.waitForResponse((response) => response.url().endsWith("/api/analyze"));
  await page.locator("input[type=file]").first().setInputFiles(join(ROOT, "samples/demo", name));
  await done;
  await page.locator(".monaco-editor .view-line").first().waitFor();
};
const row = (text) => page.locator(".rows tbody tr", { hasText: text }).first();

await page.goto(server.url);
await page.waitForTimeout(900);
await shot("web-start");
await upload("corner-shop.zip");
await shot("web-overview");
await row("SQL Injection").click();
await shot("web-finding");
await page.getByRole("button", { name: "Fix it" }).click();
await page.getByRole("dialog").waitFor();
await shot("web-fix");
await page.getByRole("button", { name: "Apply the fix" }).click();
await row("Buffer Overflow").click();
await shot("web-c-finding");
await page.getByRole("button", { name: "Dark" }).click();
await shot("web-dark");
await page.getByRole("button", { name: "Light" }).click();
page.once("dialog", (dialog) => dialog.accept());
await upload("corner-shop-fixed.zip");
await page.locator(".progress").waitFor();
await shot("web-clean");
await page.goto(`${server.url}/#/report/compare`);
await page.waitForTimeout(700);
await shot("web-compare");
await page.goto(`${server.url}/#/report`);
await page.waitForTimeout(700);
await shot("web-report");
await page.goto(`${server.url}/#/rules`);
await page.locator(".rule summary").nth(5).click();
await shot("web-rules");
await browser.close();
server.stop();
console.log(`Pictures written to ${OUT}`);
