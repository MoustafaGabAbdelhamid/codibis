// The JSON the Codibis API returns. Lines start at 1, columns start at 0 and count code points.

export type Severity = "Critical" | "High" | "Medium" | "Low";
export type Confidence = "High" | "Medium" | "Low";
export type Language = "python" | "c" | "javascript";
export type Grade = "A" | "B" | "C" | "D" | "F";

export interface PathStep {
  line: number;
  label: "source" | "flows" | "sink";
  code: string;
  note: string;
}

export interface TextEdit {
  line: number;
  column: number;
  end_line: number;
  end_column: number;
  replacement: string;
}

export interface Autofix {
  available: boolean;
  edits: TextEdit[];
  before: string;
  after: string;
  note: string;
  /** What changes for normal input, or "". */
  warning: string;
}

export interface Finding {
  id: string;
  name: string;
  cwe: string;
  severity: Severity;
  confidence: Confidence;
  confidence_reason: string;
  file: string;
  line: number;
  column: number;
  end_line: number;
  end_column: number;
  message: string;
  path: PathStep[];
  explanation: string;
  fix: string;
  fixed_example: string;
  autofix: Autofix;
  suppressed: boolean;
}

export interface ScanResult {
  scan_id: string;
  files_scanned: number;
  files: { file: string; score: number; grade: Grade }[];
  findings: Finding[];
  score: number;
  grade: Grade;
  errors: { file: string; message: string }[];
}

export interface FixOutcome {
  status: "verified" | "rejected" | "unavailable" | "not_found";
  message: string;
  warning: string;
}
