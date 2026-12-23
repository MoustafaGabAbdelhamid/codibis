// Texts shown to the user. Anything taken from scanned code is escaped or fenced.

import type { Finding, Language, Severity } from "./model";

export const STEP_WORDS = { source: "comes in", flows: "is passed on", sink: "does damage" } as const;
const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"];

/** An unknown minimum, for example a typing mistake in the settings, hides nothing. */
export function passesSeverity(severity: Severity, minimum: string): boolean {
  const limit = (SEVERITY_ORDER as string[]).indexOf(minimum);
  return limit === -1 || SEVERITY_ORDER.indexOf(severity) <= limit;
}

export function diagnosticLevel(severity: Severity): "error" | "warning" | "information" {
  if (severity === "Critical" || severity === "High") return "error";
  return severity === "Medium" ? "warning" : "information";
}

export function cweUrl(cwe: string): string | undefined {
  const number = /^CWE-(\d+)$/.exec(cwe)?.[1];
  return number && `https://cwe.mitre.org/data/definitions/${number}.html`;
}

export function diagnosticMessage(finding: Finding): string {
  return `${finding.name}: ${finding.message} (confidence: ${finding.confidence})`;
}

export function statusText(score?: { score: number; grade: string }): string {
  const name = "$(shield) Codibis";
  return score ? `${name} ${score.score} ${score.grade}` : name;
}

/** Plain text that Markdown cannot turn into links, commands or HTML. */
export function escapeMarkdown(text: string): string {
  return text.replace(/\s+/g, " ").trim().replace(/[!-/:-@[-`{-~]/g, "\\$&");
}

function longestBackticks(text: string): number {
  return Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
}

function codeSpan(code: string): string {
  const text = code.replace(/\s+/g, " ").trim();
  const ticks = "`".repeat(longestBackticks(text) + 1);
  return text ? `${ticks} ${text} ${ticks}` : "";
}

function codeBlock(code: string, language: Language): string {
  const fence = "`".repeat(Math.max(3, longestBackticks(code) + 1));
  return `${fence}${language}\n${code}\n${fence}`;
}

export function hoverMarkdown(finding: Finding, language: Language): string {
  const url = cweUrl(finding.cwe);
  const cwe = url ? `[${escapeMarkdown(finding.cwe)}](${url})` : escapeMarkdown(finding.cwe);
  const parts = [
    `**${escapeMarkdown(finding.name)}** (${cwe})`,
    `Severity: ${finding.severity}. Confidence: ${finding.confidence}. ${escapeMarkdown(finding.confidence_reason)}`,
    escapeMarkdown(finding.explanation),
  ];
  if (finding.path.length > 0) {
    const steps = finding.path.map((step) => `- line ${step.line} (${STEP_WORDS[step.label]}): ${codeSpan(step.code)}`);
    parts.push("**Attack path**", steps.join("\n"));
  }
  parts.push("**Fix**", escapeMarkdown(finding.fix));
  const secure = finding.autofix.after || finding.fixed_example;
  if (secure) parts.push("**Secure version**", codeBlock(secure, language));
  if (finding.autofix.warning) {
    parts.push(`**The fix changes what the program accepts.** ${escapeMarkdown(finding.autofix.warning)}`);
  }
  return parts.join("\n\n");
}

export interface LineChange {
  /** 0-based line to replace, or to insert before. */
  line: number;
  text: string;
  insert: boolean;
}

/** Adds the CWE to an sca-ignore comment on this line; undefined when it is already covered. */
function withSuppression(lineText: string, language: Language, cwe: string): string | undefined {
  const marker = language === "python" ? "#" : "\\/[/*]";
  const existing = new RegExp(`${marker}.*?\\bsca-ignore\\b(\\s*:\\s*CWE-\\d+(?:\\s*,\\s*CWE-\\d+)*)?`, "i").exec(
    lineText,
  );
  if (!existing) {
    const comment = language === "python" ? "#" : "//";
    return `${lineText.trimEnd()}  ${comment} sca-ignore: ${cwe}`;
  }
  const ids = existing[1];
  // A comment without a list already covers every CWE.
  const covered: string[] = ids?.toUpperCase().match(/CWE-\d+/g) ?? [];
  if (!ids || covered.includes(cwe.toUpperCase())) return undefined;
  const end = existing.index + existing[0].length;
  return `${lineText.slice(0, end)}, ${cwe}${lineText.slice(end)}`;
}

export function suppression(
  lines: string[],
  language: Language,
  finding: { line: number; end_line: number; cwe: string },
): LineChange | undefined {
  const last = Math.min(finding.end_line, lines.length) - 1;
  const lastText = lines[last] ?? "";
  if (!lastText.endsWith("\\")) {
    const text = withSuppression(lastText, language, finding.cwe);
    return text === undefined ? undefined : { line: last, text, insert: false };
  }
  // A comment after a backslash would break the code, so it goes on its own line above the statement.
  let first = finding.line - 1;
  while (first > 0 && lines[first - 1]?.endsWith("\\")) first -= 1;
  const indent = /^\s*/.exec(lines[first] ?? "")?.[0] ?? "";
  const comment = language === "python" ? "#" : "//";
  return { line: first, text: `${indent}${comment} sca-ignore: ${finding.cwe}`, insert: true };
}
