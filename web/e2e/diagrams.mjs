/** Renders docs/diagrams/*.svg to PNG for the report and the slides. */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { launch, ROOT } from "./browser.mjs";

const folder = join(ROOT, "docs", "diagrams");
const browser = await launch();
// The chart of the evaluation is left out: it comes with a picture of its own.
for (const name of readdirSync(folder).filter((file) => file.endsWith(".svg") && file !== "evaluation.svg")) {
  const svg = readFileSync(join(folder, name), "utf8");
  const [, , width, height] = /viewBox="([^"]+)"/.exec(svg)[1].split(" ").map(Number);
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
  await page.setContent(`<style>body{margin:0}</style>${svg}`);
  await page.screenshot({ path: join(folder, name.replace(".svg", ".png")) });
  await page.close();
}
await browser.close();
