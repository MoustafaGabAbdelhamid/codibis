import { describe, expect, test } from "vitest";
import engine from "../../engine/scoring.py?raw";
import { parseDiff } from "../src/components/DiffView";
import { uploadProblem } from "../src/lib/files";
import { toUtf16 } from "../src/lib/positions";
import { gradeOf, ledger, PENALTY, scoreOf, summarise } from "../src/lib/score";
import { crc32, makeZip } from "../src/lib/zip";
import { baseline, EMPTY, reduce, type State } from "../src/state";
import type { Finding, ProjectResult, ScanResult, Severity } from "../src/types";

const finding = (id: string, severity: Severity, file = "a.py", suppressed = false) => ({ id, severity, file, suppressed }) as Finding;

describe("score", () => {
  test("uses the same points and grades as the engine", () => {
    for (const [name, points] of Object.entries(PENALTY)) expect(engine).toMatch(new RegExp(`Severity\\.${name.toUpperCase()}: ${points}\\b`));
    for (const [grade, minimum] of [["A", 90], ["B", 75], ["C", 60], ["D", 40]] as const) {
      expect(engine).toMatch(new RegExp(`\\(${minimum}, "${grade}"\\)`));
      expect(gradeOf(minimum)).toBe(grade);
      expect(gradeOf(minimum - 1)).not.toBe(grade);
    }
  });

  test("never goes below 0, and suppressed problems cost nothing", () => {
    const many = summarise(Array.from({ length: 9 }, (_, index) => finding(String(index), "Critical")));
    expect(scoreOf(many)).toBe(0);
    const summary = summarise([finding("1", "High"), finding("2", "Critical", "a.py", true)]);
    expect([scoreOf(summary), summary.total, summary.suppressed]).toEqual([85, 1, 1]);
  });

  test("the points bar never gets wider than 100 percent", () => {
    const summary = summarise([..."abcdefg"].map((id) => finding(id, "Critical")));
    expect(ledger(summary).reduce((sum, part) => sum + part.width, 0)).toBeCloseTo(100);
  });
});

test("a diff keeps the line numbers of both versions", () => {
  const lines = parseDiff("--- a/x\n+++ b/x\n@@ -3,3 +3,4 @@\n same\n-old\n+new\n+more\n end\n@@ -20 +21 @@\n-a\n+b");
  expect(lines.map((line) => `${line.kind} ${line.number} ${line.text}`)).toEqual([
    "same 3 same", "old 4 old", "new 4 new", "new 5 more", "same 6 end", "gap null ", "old 20 a", "new 21 b",
  ]);
});

test("a column is translated for the editor, also behind an emoji", () => {
  expect(toUtf16("x = '😀'; eval(y)", 9)).toBe(10);
  expect(toUtf16("abc", 99)).toBe(3);
});

test("the zip has a correct checksum and names in UTF-8", async () => {
  expect(crc32(new TextEncoder().encode("123456789"))).toBe(0xcbf43926);
  const bytes = new Uint8Array(await makeZip([{ path: "tést/a.py", text: "x = 1\n" }]).arrayBuffer());
  expect([...bytes.slice(0, 4)]).toEqual([0x50, 0x4b, 3, 4]);
  expect(new TextDecoder().decode(bytes)).toContain("tést/a.pyx = 1");
});

test("an upload that cannot work is explained before it is sent", () => {
  expect(uploadProblem([])).toMatch(/No files/);
  expect(uploadProblem([{ name: "a.py", content: new Blob(["x"]) }])).toBeNull();
  expect(uploadProblem(Array.from({ length: 501 }, () => ({ name: "a.py", content: new Blob(["x"]) })))).toMatch(/500 files/);
});

describe("state", () => {
  const scan = (id: string, findings: Finding[], project = "shop"): ProjectResult =>
    ({ scan_id: id, project, findings, errors: [], rules_run: ["a"], score: 0, grade: "F", summary: summarise(findings), files: [{ file: "a.py", language: "python", lines: 1 }], sources: { "a.py": "x" } }) as unknown as ProjectResult;

  test("a scan of one file replaces only the problems of that file", () => {
    const start: State = { ...EMPTY, files: [{ path: "a.py", text: "x", language: "python", changed: true, revision: 0 }], findings: [finding("1", "High"), finding("2", "Low", "b.py")], scanned: true };
    const next = reduce(start, { type: "rescanned", path: "a.py", result: { findings: [finding("3", "Medium")], errors: [], rules_run: [] } as unknown as ScanResult });
    expect(next.findings.map((item) => item.id).sort()).toEqual(["2", "3"]);
  });

  test("typing marks the file, and an applied fix raises its revision", () => {
    let state = reduce(EMPTY, { type: "started", path: "a.py", language: "python" });
    state = reduce(state, { type: "edited", path: "a.py", text: "eval(x)" });
    expect(state.files[0]).toMatchObject({ text: "eval(x)", changed: true });
    const before = state.files[0]!.revision;
    state = reduce(state, { type: "fixed", path: "a.py", code: "1", result: { findings: [], errors: [], rules_run: [] } as unknown as ScanResult });
    expect(state.files[0]).toMatchObject({ text: "1", revision: before + 1 });
  });

  test("the comparison starts at the first scan of the same project", () => {
    let state = reduce(EMPTY, { type: "scanned", result: scan("one", []), time: 1, keepPlace: false });
    expect(baseline(state.history)).toBeNull();
    state = reduce(state, { type: "scanned", result: scan("two", []), time: 2, keepPlace: false });
    expect(baseline(state.history)?.id).toBe("one");
  });
});
