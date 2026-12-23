import assert from "node:assert/strict";
import { test } from "node:test";
import { editRange, findingRange, nextAfter, splitLines, toPosition, toUtf16Column } from "../src/positions";

test("columns are unchanged for plain text", () => {
  assert.equal(toUtf16Column("abcdef", 3), 3);
});

test("an emoji before the column shifts it by one extra unit", () => {
  const line = 'x = "😀"; eval(y)';
  const codePoints = Array.from(line.slice(0, line.indexOf("eval"))).length;
  assert.equal(toUtf16Column(line, codePoints), line.indexOf("eval"));
  assert.equal(line.indexOf("eval"), codePoints + 1);
});

test("accents count once and a column past the end stops at the end", () => {
  assert.equal(toUtf16Column("é = 1", 2), 2);
  assert.equal(toUtf16Column("ab", 99), 2);
});

test("lines split on every line ending", () => {
  assert.deepEqual(splitLines("a\r\nb\nc\rd\n"), ["a", "b", "c", "d", ""]);
});

test("a line one past the last one means the end of the text", () => {
  assert.deepEqual(toPosition(["a", "bcd"], 3, 0), { line: 1, character: 3 });
});

test("an insertion stays an empty range", () => {
  const edit = { line: 1, column: 0, end_line: 1, end_column: 0, replacement: "import os\n" };
  assert.deepEqual(editRange(["x"], edit), { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } });
});

test("an edit range over several lines is converted on each line", () => {
  const edit = { line: 1, column: 1, end_line: 2, end_column: 2, replacement: "" };
  assert.deepEqual(editRange(["😀a", "😀bc"], edit), {
    start: { line: 0, character: 2 },
    end: { line: 1, character: 3 },
  });
});

test("an empty finding is underlined to the end of its line", () => {
  const range = findingRange(["gets(buf);"], { line: 1, column: 0, end_line: 1, end_column: 0 });
  assert.equal(range.end.character, 10);
});

test("the next finding is found and wraps around", () => {
  const at = (line: number) => ({ line, character: 0 });
  assert.deepEqual(nextAfter([at(5), at(2)], at(2)), at(5));
  assert.deepEqual(nextAfter([at(5), at(2)], at(9)), at(2));
  assert.equal(nextAfter([], at(0)), undefined);
});
