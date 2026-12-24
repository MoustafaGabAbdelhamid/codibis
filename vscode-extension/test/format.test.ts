import assert from "node:assert/strict";
import { test } from "node:test";
import { languageOfName, MAX_FILES, scanLanguage, withinLimits } from "../src/files";
import {
  cweUrl,
  diagnosticLevel,
  escapeMarkdown,
  hoverMarkdown,
  passesSeverity,
  statusText,
  suppression,
} from "../src/format";
import type { Finding } from "../src/model";

const finding: Finding = {
  id: "f-1",
  name: "SQL injection",
  cwe: "CWE-89",
  severity: "High",
  confidence: "High",
  confidence_reason: "User input reaches the query.",
  file: "app.py",
  line: 2,
  column: 0,
  end_line: 2,
  end_column: 5,
  message: "Query built from input.",
  path: [{ line: 1, label: "source", code: "q = request.args['q']  # `x`", note: "" }],
  explanation: "See [click](command:evil) <img src=x> http://evil.example",
  fix: "Use parameters.",
  fixed_example: "cursor.execute(sql, (q,))",
  autofix: { available: true, edits: [], before: "", after: "safe('```')", note: "", warning: "" },
  suppressed: false,
};

test("severity filter and diagnostic levels", () => {
  assert.ok(passesSeverity("Critical", "Medium"));
  assert.ok(passesSeverity("Medium", "Medium"));
  assert.ok(!passesSeverity("Low", "Medium"));
  assert.ok(passesSeverity("Low", "Nonsense"), "a wrong setting must not hide findings");
  assert.deepEqual(
    (["Critical", "High", "Medium", "Low"] as const).map(diagnosticLevel),
    ["error", "error", "warning", "information"],
  );
});

test("CWE links and status text", () => {
  assert.equal(cweUrl("CWE-89"), "https://cwe.mitre.org/data/definitions/89.html");
  assert.equal(cweUrl("javascript:1"), undefined);
  assert.equal(statusText({ score: 85, grade: "B" }), "$(shield) Codibis 85 B");
  assert.equal(statusText(), "$(shield) Codibis");
});

test("escaped text cannot form links, HTML or bare URLs", () => {
  const escaped = escapeMarkdown("[a](command:x) <b> http://x.y");
  assert.equal(escaped, "\\[a\\]\\(command\\:x\\) \\<b\\> http\\:\\/\\/x\\.y");
});

test("the hover holds every part and fences code safely", () => {
  const text = hoverMarkdown(finding, "python");
  assert.match(text, /\*\*SQL injection\*\*/);
  assert.match(text, /\[CWE\\-89\]\(https:\/\/cwe\.mitre\.org\/data\/definitions\/89\.html\)/);
  assert.match(text, /Severity: High\. Confidence: High\./);
  assert.match(text, /line 1 \(comes in\): `` q = request\.args\['q'\] # `x` ``/);
  assert.match(text, /````python\nsafe\('```'\)\n````/);
  assert.ok(!text.includes("[click](command:"));
  assert.doesNotMatch(text, /(?<!\\)<img/);
});

test("without an automatic fix the example is shown", () => {
  const text = hoverMarkdown({ ...finding, autofix: { ...finding.autofix, after: "" } }, "python");
  assert.ok(text.includes("cursor.execute(sql, (q,))"));
});

const at = (line: number, cwe = "CWE-89", end = line) => ({ line, end_line: end, cwe });

test("suppression appends a comment at the end line", () => {
  assert.deepEqual(suppression(["run(", "  q)  "], "python", at(1, "CWE-89", 2)), {
    line: 1,
    text: "  q)  # sca-ignore: CWE-89",
    insert: false,
  });
  assert.equal(suppression(["strcpy(a, b);"], "c", at(1, "CWE-120"))?.text, "strcpy(a, b);  // sca-ignore: CWE-120");
});

test("suppression extends an existing comment", () => {
  assert.equal(
    suppression(["f()  # sca-ignore: CWE-79 reviewed"], "python", at(1))?.text,
    "f()  # sca-ignore: CWE-79, CWE-89 reviewed",
  );
  assert.equal(suppression(["f(); /* sca-ignore: CWE-79 */"], "c", at(1))?.text, "f(); /* sca-ignore: CWE-79, CWE-89 */");
});

test("nothing is added when the CWE is already covered", () => {
  assert.equal(suppression(["f()  # sca-ignore: CWE-89"], "python", at(1)), undefined);
  assert.equal(suppression(["f()  # sca-ignore"], "python", at(1)), undefined);
});

test("after a backslash the comment goes above the statement", () => {
  const lines = ["#define A \\", "  strcpy(a, b) \\", "  ; done()"];
  assert.deepEqual(suppression(lines, "c", at(2, "CWE-120")), {
    line: 0,
    text: "// sca-ignore: CWE-120",
    insert: true,
  });
});

test("headers count as C, other C++ files are not scanned", () => {
  assert.equal(scanLanguage("cpp", "/a/b.h"), "c");
  assert.equal(scanLanguage("cpp", "/a/b.cpp"), undefined);
  assert.equal(scanLanguage("python", "/a/b.py"), "python");
});

test("JavaScript and JSX are scanned, TypeScript is not", () => {
  assert.equal(scanLanguage("javascript", "/a/b.js"), "javascript");
  assert.equal(scanLanguage("javascriptreact", "/a/b.jsx"), "javascript");
  assert.equal(scanLanguage("typescript", "/a/b.ts"), undefined);
  assert.deepEqual(["a.py", "a.h", "a.mjs", "a.JS"].map(languageOfName), ["python", "c", "javascript", "javascript"]);
  assert.equal(suppression(["eval(x);"], "javascript", at(1, "CWE-95"))?.text, "eval(x);  // sca-ignore: CWE-95");
});

test("workspace limits leave files out and count them", () => {
  const many = Array.from({ length: MAX_FILES + 3 }, () => ({ size: 1 }));
  assert.equal(withinLimits(many).leftOut, 3);
  const big = [{ size: 2_000_000 }, ...Array.from({ length: 12 }, () => ({ size: 1_000_000 }))];
  const { chosen, leftOut } = withinLimits(big);
  assert.equal(chosen.length, 10);
  assert.equal(leftOut, 3);
});
