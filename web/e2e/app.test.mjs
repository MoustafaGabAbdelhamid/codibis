/** The UI checklist from the project plan, run in a real browser against the real server. */

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { after, afterEach, before, beforeEach, test } from "node:test";
import { launch, ROOT, startServer } from "./browser.mjs";

const VULNERABLE = join(ROOT, "samples/demo/corner-shop.zip");
const FIXED = join(ROOT, "samples/demo/corner-shop-fixed.zip");
let server, browser, page, problems;

before(async () => {
  server = await startServer(8056);
  browser = await launch();
});
after(async () => {
  await browser?.close();
  server?.stop();
});
beforeEach(async () => {
  page = await browser.newPage({ viewport: { width: 1440, height: 900 }, colorScheme: "light" });
  problems = [];
  page.on("pageerror", (error) => problems.push(String(error)));
  page.on("console", (message) => message.type() === "error" && problems.push(message.text()));
  await page.goto(server.url);
});
afterEach(async () => {
  await page.close();
  assert.deepEqual(problems, []);
});

const score = async () => (await page.locator(".score-number").innerText()).replace("/100", "").trim();
const scoreIs = (wanted) => page.waitForFunction((text) => document.querySelector(".score-number")?.textContent === text, `${wanted}/100`);
const rows = () => page.locator(".rows tbody tr");
const editorText = () => page.locator(".view-lines").innerText().then((text) => text.replaceAll("\u00a0", " "));
/** The editor draws a file a moment after its tab was chosen, so wait for the text. */
const editorShows = async (pattern) => {
  for (let i = 0; i < 100 && !pattern.test(await editorText()); i++) await page.waitForTimeout(50);
  assert.match(await editorText(), pattern);
};
const upload = async (...files) => {
  const done = page.waitForResponse((response) => response.url().endsWith("/api/analyze"));
  await page.locator("input[type=file]").first().setInputFiles(files);
  await done;
};
const file = (name, text) => ({ name, mimeType: "text/plain", buffer: Buffer.from(text) });
const write = async (text) => {
  await page.getByRole("button", { name: "Write Python" }).click();
  await page.locator(".monaco-editor").waitFor();
  await page.keyboard.insertText(text);
};

test("uploading a zip shows the score, the files and all findings", async () => {
  await upload(VULNERABLE);
  await rows().first().waitFor();
  assert.equal(await score(), "0");
  assert.equal(await rows().count(), 25);
  assert.deepEqual(await page.locator(".file-name").allInnerTexts(), ["label_printer.c", "accounts.py", "app.py"]);
  assert.match(await page.locator(".issues").innerText(), /Not scanned: README\.md/);
});

test("uploading a single file", async () => {
  await upload(file("one.py", "eval(input())\n"));
  await rows().first().waitFor();
  assert.equal(await rows().count(), 1);
  assert.equal(await score(), "75");
});

test("JavaScript is scanned, explained and fixed", async () => {
  await page.getByRole("button", { name: "Write JavaScript" }).click();
  await page.locator(".monaco-editor").waitFor();
  await page.keyboard.insertText("box.innerHTML = location.hash;\n");
  await rows().first().waitFor();
  assert.match(await rows().first().innerText(), /Cross-Site Scripting/);
  await rows().first().click();
  await page.getByRole("button", { name: "Fix it" }).click();
  await page.getByRole("button", { name: /^Apply/ }).click();
  await scoreIs(100);
  await editorShows(/box\.textContent = location\.hash;/);
});

test("the language list limits the next scan", async () => {
  await upload(VULNERABLE);
  await rows().first().waitFor();
  await page.getByLabel("Language").selectOption("C");
  await upload(VULNERABLE);
  await page.waitForFunction(() => document.querySelectorAll(".file").length === 1);
  assert.deepEqual(await page.locator(".file-name").allInnerTexts(), ["label_printer.c"]);
  assert.equal(await rows().count(), 8);
  assert.match(await page.locator(".issues").innerText(), /Not scanned: .*app\.py/);
});

test("a click on a row opens the file at that line and shows the attack path", async () => {
  await upload(VULNERABLE);
  await rows().filter({ hasText: "Format String" }).click();
  await page.locator(".detail h2", { hasText: "Format String" }).waitFor();
  await page.waitForFunction(() => document.querySelector(".active-line-number")?.textContent === "60");
  await editorShows(/printf\(argv\[1\]\);/);
  assert.deepEqual(await page.locator(".trace-word").allInnerTexts(), ["comes in", "does damage"]);
  assert.equal(await page.locator(".rail-sink").count(), 1);
});

test("every finding shows name, severity, confidence, explanation, impact, fix and links", async () => {
  await upload(VULNERABLE);
  await rows().filter({ hasText: "Path Traversal" }).click();
  const text = await page.locator(".detail").innerText();
  for (const part of ["Path Traversal", "High", "Confidence: high", "CWE-22", "OWASP A01:2025 Broken Access Control", "How to fix it", "Why it is dangerous"]) {
    assert.ok(text.includes(part), part);
  }
});

test("filters and sorting", async () => {
  await upload(VULNERABLE);
  await rows().first().waitFor();
  const critical = page.locator(".chip", { hasText: "Critical" });
  await critical.click();
  assert.equal(await rows().filter({ hasText: "Critical" }).count(), 0);
  await critical.click();
  await page.getByLabel("Filter by file").selectOption("accounts.py");
  assert.equal(await rows().count(), 5);
  await page.getByLabel("Filter by confidence").selectOption("Medium");
  assert.equal(await rows().count(), 1);
  await page.getByLabel("Filter by problem").selectOption({ label: "Weak Cryptography" });
  await page.getByRole("button", { name: "Clear filters" }).click();
  assert.equal(await rows().count(), 25);
  await page.getByRole("button", { name: /^Line/ }).click();
  const lines = (await page.locator(".rows td.number").allInnerTexts()).map(Number);
  assert.deepEqual(lines, [...lines].sort((a, b) => a - b));
});

test("Fix it: nothing changes until the developer accepts", async () => {
  await upload(VULNERABLE);
  await rows().filter({ hasText: "Cross-Site Scripting" }).click();
  await page.getByRole("button", { name: "Fix it" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  assert.match(await dialog.innerText(), /Checked: the new file was scanned again/);
  assert.equal(await dialog.locator(".diff-new").count() > 0, true);
  await dialog.getByRole("button", { name: "Keep my code" }).click();
  assert.equal(await rows().count(), 25);

  await page.getByRole("button", { name: "Fix it" }).click();
  await dialog.waitFor();
  await page.keyboard.press("Enter"); // the accept button has the focus
  await page.waitForFunction(() => document.querySelectorAll(".rows tbody tr").length === 24);
  assert.equal(await rows().filter({ hasText: "Cross-Site Scripting" }).count(), 0);
});

test("fix all problems of a file, then undo with Ctrl+Z", async () => {
  await upload(file("a.py", "import os\nhost = input()\nos.system('ping ' + host)\nos.system('ls ' + host)\n"));
  await page.getByRole("button", { name: "Fix 2 of 2 in a.py" }).click();
  await page.getByRole("button", { name: "Apply all fixes" }).click();
  await scoreIs(100);
  await editorShows(/subprocess\.run/);
  await page.locator(".view-lines").click();
  await page.keyboard.press("Control+z");
  await scoreIs(50);
});

test("a fix that changes what the program accepts is shown with a warning and left out of fix all", async () => {
  await upload(file("a.py", "import os\nx = eval(input())\nos.system('ping ' + input())\n"));
  await page.getByRole("button", { name: "Fix 1 of 2 in a.py" }).click();
  assert.match(await page.getByRole("dialog").innerText(), /1 problem is left for you to decide/);
  await page.getByRole("button", { name: "Apply all fixes" }).click();
  await scoreIs(75);
  await rows().first().click();
  assert.match(await page.locator(".detail .caution").innerText(), /2\*3/);
  await page.getByRole("button", { name: "Fix it" }).click();
  assert.match(await page.getByRole("dialog").locator(".caution").innerText(), /accept different input/);
  await page.getByRole("button", { name: "Apply the fix" }).click();
  await scoreIs(100);
});

test("live mode marks a problem while typing, and the mark goes away with the fix", async () => {
  await write('import os\nhost = input()\nos.system("ping " + host)');
  await page.locator(".squiggle-critical").first().waitFor();
  assert.equal(await score(), "75");
  await rows().first().click();
  await page.getByRole("button", { name: "Fix it" }).click();
  await page.getByRole("button", { name: "Apply the fix" }).click();
  await page.waitForFunction(() => document.querySelectorAll(".squiggle").length === 0);
  assert.equal(await score(), "100");
});

test("live mode ignores an old answer that arrives late", async () => {
  let calls = 0;
  await page.route("**/api/analyze/snippet", async (route) => {
    calls += 1;
    if (calls === 1) await new Promise((resolve) => setTimeout(resolve, 1500));
    await route.continue().catch(() => undefined);
  });
  await write("eval(input())");
  await page.waitForTimeout(700);
  await page.keyboard.press("Control+a");
  await page.keyboard.insertText("print(1)");
  await page.waitForTimeout(2200);
  assert.equal(calls, 2);
  assert.equal(await rows().count(), 0);
  assert.equal(await score(), "100");
});

test("live mode off: nothing is sent until Scan is pressed", async () => {
  await write("");
  await page.getByLabel("Scan while typing").uncheck();
  await page.locator(".view-lines").click();
  await page.keyboard.insertText("eval(input())");
  await page.waitForTimeout(900);
  assert.match(await page.locator(".rows").innerText(), /Nothing scanned yet/);
  await page.keyboard.press("Control+Enter");
  await rows().first().waitFor();
  assert.equal(await rows().count(), 1);
});

test("a second upload with the same file names keeps every text in its own file", async () => {
  await upload(VULNERABLE);
  await rows().first().waitFor();
  await page.locator(".file", { hasText: "app.py" }).click();
  await upload(FIXED);
  await scoreIs(100);
  await page.waitForTimeout(900); // longer than the live delay: no scan may change the result
  assert.equal(await score(), "100");
  await page.locator(".file", { hasText: "accounts.py" }).click();
  await editorShows(/Accounts of the Corner Shop/);
  await page.locator(".file", { hasText: "app.py" }).click();
  await editorShows(/the corrected version of the demo application/);
  assert.match(await page.locator(".progress").innerText(), /From 0 to 100 points\s+25 fixed, 0 still open, 0 new/);
});

test("close all goes back to the start page, and asks first when something was typed", async () => {
  await upload(VULNERABLE);
  await rows().first().waitFor();
  await page.getByRole("button", { name: "Close all" }).click();
  await write("eval(input())");
  await rows().first().waitFor();
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Close all" }).click();
  await editorShows(/eval/);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Close all" }).click();
  await page.getByRole("button", { name: "Choose files" }).waitFor();
});

test("reports: view, compare and download", async () => {
  await upload(VULNERABLE);
  await rows().first().waitFor();
  await upload(FIXED);
  await scoreIs(100);
  await page.getByRole("link", { name: "Report", exact: true }).click();
  await page.frameLocator("iframe").getByRole("heading", { name: /Security report/ }).waitFor();
  assert.equal(await page.getByText("The code was changed").count(), 0);
  for (const [name, ending] of [["HTML", ".html"], ["JSON", ".json"], ["SARIF", ".sarif"]]) {
    const waiting = page.waitForEvent("download");
    await page.getByRole("link", { name, exact: true }).click();
    assert.ok((await waiting).suggestedFilename().endsWith(ending));
  }
  await page.getByRole("link", { name: "Before and after" }).click();
  await page.frameLocator("iframe").getByText("+100").waitFor();
  const size = () => page.frameLocator("iframe").locator("h1").evaluate((title) => title.getBoundingClientRect().height);
  const normal = await size();
  await page.getByRole("button", { name: "Large text" }).click();
  await page.frameLocator("iframe").locator("html.large h1").waitFor();
  assert.ok((await size()) > normal * 1.2, "large text also reaches the report");
  problems = problems.filter((text) => !text.includes("frame is sandboxed")); // the browser driver tries to run a script there
});

test("the fixed files can be downloaded as a zip that scans clean", async () => {
  await upload(FIXED);
  await scoreIs(100);
  const waiting = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download the files" }).click();
  const path = await (await waiting).path();
  await upload({ name: "again.zip", mimeType: "application/zip", buffer: await readFile(path) });
  await page.waitForFunction(() => document.querySelectorAll(".file").length === 3);
  assert.equal(await score(), "100");
});

test("a syntax error shows a banner and partial results", async () => {
  await upload(file("broken.py", "import os\ndef f(x):\n    os.system('ls ' + x)\n\ndef g(:\n    pass\n"));
  await rows().first().waitFor();
  assert.match(await page.locator(".issues").innerText(), /Partial result: broken.py Syntax error on line 5/);
});

test("unsupported and oversized files are explained", async () => {
  await upload(file("photo.png", "x"));
  assert.match(await page.locator(".issues").innerText(), /Not scanned: photo\.png/);
  await page.locator("input[type=file]").first().setInputFiles({ name: "big.py", mimeType: "text/plain", buffer: Buffer.alloc(10_500_000) });
  assert.match(await page.locator(".toast").innerText(), /The limit is 10 MB/);
});

test("a missing backend is announced, and the page recovers", async () => {
  await page.route("**/api/**", (route) => route.abort());
  await write("eval(input())");
  await page.getByText("The backend is not running.").waitFor();
  await page.unroute("**/api/**");
  await page.getByText("The backend is not running.").waitFor({ state: "detached", timeout: 10_000 });
  await editorShows(/eval/);
  problems = problems.filter((text) => !text.includes("ERR_FAILED"));
});

test("F8 walks through the findings", async () => {
  await upload(file("a.py", "eval(input())\n\n\nexec(input())\n"));
  await rows().first().waitFor();
  const line = () => page.locator(".detail .links .code").innerText();
  await page.keyboard.press("F8");
  assert.equal(await line(), "a.py:1");
  await page.keyboard.press("F8");
  assert.equal(await line(), "a.py:4");
  await page.keyboard.press("Shift+F8");
  assert.equal(await line(), "a.py:1");
});

test("rules can be searched", async () => {
  await page.getByRole("link", { name: "Rules" }).click();
  await page.locator(".rule").first().waitFor();
  assert.equal(await page.locator(".rule").count(), 26);
  await page.getByLabel("Search the rules").fill("cwe-22");
  assert.deepEqual(await page.locator(".rule-name").allInnerTexts(), ["Path Traversal", "Path Traversal"]);
  await page.getByLabel("Language").selectOption("Python");
  await page.locator(".rule summary").click();
  assert.match(await page.locator(".rule-body").innerText(), /safe_join/);
});

test("dark theme and large text are remembered", async () => {
  await page.getByRole("button", { name: "Dark" }).click();
  await page.getByRole("button", { name: "Large text" }).click();
  await page.reload();
  const { theme, size } = await page.evaluate(() => ({ ...document.documentElement.dataset }));
  assert.deepEqual([theme, size], ["dark", "large"]);
});

test("code from a file never becomes HTML in the page", async () => {
  await upload(file("x.py", "import os\nos.system('<img src=x onerror=window.hacked=1>' + input())\n"));
  await rows().first().click();
  await page.locator(".detail").waitFor();
  assert.equal(await page.evaluate(() => window.hacked), undefined);
  assert.equal(await page.locator(".detail img").count(), 0);
});
