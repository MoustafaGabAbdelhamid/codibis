/** Turns findings into editor decorations: squiggles, margin icons, hover cards and the trace. */

import type { Finding } from "../types";
import { toUtf16 } from "./positions";
import { monaco } from "./monaco";

type Decoration = monaco.editor.IModelDeltaDecoration;

/** The editor draws its overview ruler itself, so it cannot read the colours from tokens.css. */
const RULER_COLOURS = {
  light: { Critical: "#b3261e", High: "#e0661a", Medium: "#d9b310", Low: "#2f6fb5" },
  dark: { Critical: "#de3f47", High: "#f0883a", Medium: "#ecd66a", Low: "#5b9be6" },
} as const;
const ORDER = { Low: 0, Medium: 1, High: 2, Critical: 3 } as const;

/** Text from scanned code must never become a link or formatting in a hover card. */
function plain(text: string): string {
  return text.replace(/[\\`*_{}[\]()#+\-.!|<>~&$]/g, "\\$&").replace(/\n/g, "  \n");
}

function hover(finding: Finding): monaco.IMarkdownString[] {
  const fix = finding.autofix.available ? "A verified fix is available in the panel on the right." : plain(finding.fix.trim());
  return [
    { value: `**${plain(finding.name)}** (${finding.cwe})  \n${finding.severity}, confidence: ${finding.confidence.toLowerCase()}` },
    { value: plain(finding.message) },
    { value: `**Fix:** ${fix}` },
  ];
}

/** A finding that covers several lines is underlined on its first line only. */
export function rangeOf(model: monaco.editor.ITextModel, finding: Finding): monaco.Range {
  const line = Math.min(Math.max(finding.line, 1), model.getLineCount());
  const text = model.getLineContent(line);
  const start = toUtf16(text, finding.column) + 1;
  const end = finding.end_line > finding.line ? text.trimEnd().length + 1 : toUtf16(text, finding.end_column) + 1;
  return new monaco.Range(line, start, line, Math.max(end, start + 1));
}

export function findingDecorations(model: monaco.editor.ITextModel, findings: readonly Finding[], selected: string | null, dark: boolean): Decoration[] {
  return [...findings]
    .sort((a, b) => ORDER[a.severity] - ORDER[b.severity])
    .map((finding) => {
      const level = finding.severity.toLowerCase();
      const colour = RULER_COLOURS[dark ? "dark" : "light"][finding.severity];
      return {
        range: rangeOf(model, finding),
        options: {
          inlineClassName: `squiggle squiggle-${level}${finding.id === selected ? " squiggle-on" : ""}`,
          glyphMarginClassName: `glyph glyph-${level}`,
          hoverMessage: hover(finding),
          glyphMarginHoverMessage: hover(finding),
          overviewRuler: { color: colour, position: monaco.editor.OverviewRulerLane.Right },
          stickiness: monaco.editor.TrackedRangeStickiness.NeverGrowsWhenTypingAtEdges,
          zIndex: ORDER[finding.severity],
        },
      };
    });
}

/** The trace: a line in the margin from where data enters to where it does damage. */
export function traceDecorations(model: monaco.editor.ITextModel, finding: Finding | null): Decoration[] {
  if (finding === null || finding.path.length < 2) return [];
  const level = finding.severity.toLowerCase();
  const steps = new Map(finding.path.map((step) => [step.line, step.label]));
  const lines = finding.path.map((step) => step.line);
  const first = Math.max(1, Math.min(...lines));
  const last = Math.min(model.getLineCount(), Math.max(...lines));
  const result: Decoration[] = [];
  for (let line = first; line <= last; line += 1) {
    const label = steps.get(line);
    const end = line === first ? " rail-first" : line === last ? " rail-last" : "";
    const node = label ? ` rail-node rail-${label}` : "";
    result.push({
      range: new monaco.Range(line, 1, line, 1),
      options: {
        isWholeLine: true,
        className: label ? `trace-line trace-${level}` : null,
        linesDecorationsClassName: `rail trace-${level}${first === last ? "" : end}${node}`,
      },
    });
  }
  return result;
}
