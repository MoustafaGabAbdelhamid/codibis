/** The JSON that the API returns. Mirrors engine/models.py. */

export type Severity = "Critical" | "High" | "Medium" | "Low";
export type Confidence = "High" | "Medium" | "Low";
export type Language = "python" | "c" | "javascript";
export type LanguageChoice = "auto" | Language;
export type Grade = "A" | "B" | "C" | "D" | "F";

export const SEVERITIES: readonly Severity[] = ["Critical", "High", "Medium", "Low"];
export const CONFIDENCES: readonly Confidence[] = ["High", "Medium", "Low"];

export interface PathStep {
  line: number;
  label: "source" | "flows" | "sink";
  code: string;
  note: string;
}

export interface Autofix {
  available: boolean;
  strategy: string | null;
  before: string;
  after: string;
  note: string;
  /** What changes for normal input. Such a fix is never part of "fix all". */
  warning: string;
}

export interface Finding {
  id: string;
  rule_id: string;
  name: string;
  cwe: string;
  owasp: string;
  owasp_note: string;
  severity: Severity;
  severity_reason: string;
  confidence: Confidence;
  confidence_reason: string;
  file: string;
  line: number;
  column: number;
  end_line: number;
  end_column: number;
  snippet: string;
  message: string;
  path: PathStep[];
  explanation: string;
  exploit: string;
  impact: string;
  fix: string;
  vulnerable_example: string;
  fixed_example: string;
  autofix: Autofix;
  references: string[];
  hardening: boolean;
  suppressed: boolean;
  suppress_reason: string;
}

export type IssueKind = "syntax" | "unsupported" | "encoding" | "too_large" | "timeout" | "limit" | "internal";

export interface FileIssue {
  file: string;
  kind: IssueKind;
  message: string;
  line: number | null;
}

export type Summary = Record<Severity, number> & { total: number; suppressed: number };

export interface FileStat {
  file: string;
  language: Language;
  lines: number;
}

export interface ScanResult {
  scan_id: string;
  project: string;
  files_scanned: number;
  files: FileStat[];
  findings: Finding[];
  summary: Summary;
  score: number;
  grade: Grade;
  errors: FileIssue[];
  rules_run: string[];
  duration_ms: number;
}

export interface ProjectResult extends ScanResult {
  sources: Record<string, string>;
}

export interface FixOutcome {
  status: "verified" | "rejected" | "unavailable" | "not_found";
  message: string;
  finding_id: string;
  code: string;
  diff: string;
  note: string;
  warning: string;
  result: ScanResult;
}

export interface FixAllResult {
  code: string;
  diff: string;
  outcomes: FixOutcome[];
  result: ScanResult;
}

export interface Rule {
  id: string;
  name: string;
  languages: Language[];
  cwe: { id: string; url: string }[];
  owasp: { name: string; url: string; note: string };
  severity: Severity;
  severity_reason: string;
  kind: string;
  hardening: boolean;
  explanation: string;
  exploit: string;
  impact: string;
  fix: string;
  autofix: string | null;
  autofix_note: string;
  examples: { language: Language; vulnerable: string; fixed: string }[];
  references: string[];
}

export interface RuleCatalogue {
  rules: Rule[];
  severity_scale: { name: Severity; meaning: string; points: number }[];
  confidence_scale: { name: Confidence; meaning: string }[];
  formula: string;
}

export interface CompareSummary {
  before: { score: number; grade: Grade; total: number };
  after: { score: number; grade: Grade; total: number };
  fixed: number;
  remaining: number;
  new: number;
}
