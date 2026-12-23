// The API counts columns in code points; VS Code counts UTF-16 units. Lines are 0-based here.

import type { TextEdit } from "./model";

export interface Position {
  line: number;
  character: number;
}

export interface Range {
  start: Position;
  end: Position;
}

export function splitLines(text: string): string[] {
  return text.split(/\r\n|\r|\n/);
}

export function toUtf16Column(lineText: string, codePoints: number): number {
  let units = 0;
  let seen = 0;
  for (const char of lineText) {
    if (seen === codePoints) break;
    units += char.length;
    seen += 1;
  }
  return units;
}

/** A line past the end of the text means "the end of the text". */
export function toPosition(lines: string[], line: number, column: number): Position {
  if (line > lines.length) {
    const last = lines.length - 1;
    return { line: last, character: (lines[last] ?? "").length };
  }
  const index = Math.max(line - 1, 0);
  return { line: index, character: toUtf16Column(lines[index] ?? "", column) };
}

export function editRange(lines: string[], edit: TextEdit): Range {
  return {
    start: toPosition(lines, edit.line, edit.column),
    end: toPosition(lines, edit.end_line, edit.end_column),
  };
}

/** Like editRange, but never empty, so that there is something to underline. */
export function findingRange(
  lines: string[],
  finding: { line: number; column: number; end_line: number; end_column: number },
): Range {
  const range = editRange(lines, { ...finding, replacement: "" });
  const { start, end } = range;
  if (end.line > start.line || (end.line === start.line && end.character > start.character)) return range;
  return { start, end: { line: start.line, character: (lines[start.line] ?? "").length } };
}

/** The first position after the cursor, going back to the top after the last one. */
export function nextAfter(positions: Position[], cursor: Position): Position | undefined {
  const sorted = [...positions].sort((a, b) => a.line - b.line || a.character - b.character);
  const after = sorted.find(
    (p) => p.line > cursor.line || (p.line === cursor.line && p.character > cursor.character),
  );
  return after ?? sorted[0];
}
