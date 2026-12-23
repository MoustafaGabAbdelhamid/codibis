/** Everything the app remembers: files, findings, the selection and earlier scans. */

import { gradeOf, scoreOf, summarise } from "./lib/score";
import type { FileIssue, Finding, Grade, Language, ProjectResult, ScanResult, Summary } from "./types";

export interface SourceFile {
  path: string;
  text: string;
  language: Language;
  /** Edited since the last scan of this file. */
  changed: boolean;
  /** Goes up only when the text is changed from outside the editor, for example by a fix. */
  revision: number;
}

export interface ScanRecord {
  id: string;
  project: string;
  time: number;
  score: number;
  grade: Grade;
  total: number;
}

export interface State {
  project: string;
  files: SourceFile[];
  active: string | null;
  findings: Finding[];
  issues: FileIssue[];
  rulesRun: number;
  selected: string | null;
  /** The current files have been scanned at least once. */
  scanned: boolean;
  /** Text was edited since the last scan of the whole project, so its stored report is out of date. */
  edited: boolean;
  history: ScanRecord[];
}

export const EMPTY: State = {
  project: "",
  files: [],
  active: null,
  findings: [],
  issues: [],
  rulesRun: 0,
  selected: null,
  scanned: false,
  edited: false,
  history: [],
};

export type Action =
  | { type: "scanned"; result: ProjectResult; time: number; keepPlace: boolean }
  | { type: "rescanned"; path: string; result: ScanResult }
  | { type: "fixed"; path: string; code: string; result: ScanResult }
  | { type: "edited"; path: string; text: string }
  | { type: "opened"; path: string }
  | { type: "selected"; id: string | null }
  | { type: "started"; path: string; language: Language }
  | { type: "closed" };

export function reduce(state: State, action: Action): State {
  switch (action.type) {
    case "scanned":
      return afterScan(state, action.result, action.time, action.keepPlace);
    case "rescanned":
      return replaceFindings(state, action.path, action.result);
    case "fixed": {
      const files = state.files.map((file) =>
        file.path === action.path ? { ...file, text: action.code, revision: file.revision + 1 } : file,
      );
      return { ...replaceFindings({ ...state, files }, action.path, action.result), edited: true };
    }
    case "edited": {
      const current = state.files.find((file) => file.path === action.path);
      if (current === undefined || current.text === action.text) return state;
      const files = state.files.map((file) => (file === current ? { ...file, text: action.text, changed: true } : file));
      return { ...state, files, edited: true };
    }
    case "opened":
      return { ...state, active: action.path };
    case "selected": {
      const finding = state.findings.find((item) => item.id === action.id);
      return { ...state, selected: finding?.id ?? null, active: finding?.file ?? state.active };
    }
    case "closed":
      return { ...EMPTY, history: state.history };
    case "started":
      return {
        ...EMPTY,
        history: state.history,
        project: "",
        files: [{ path: action.path, text: "", language: action.language, changed: false, revision: 1 }],
        active: action.path,
      };
  }
}

function afterScan(state: State, result: ProjectResult, time: number, keepPlace: boolean): State {
  const files = result.files
    .map((stat) => {
      const old = state.files.find((file) => file.path === stat.file);
      const text = result.sources[stat.file] ?? "";
      const revision = old === undefined ? 1 : old.text === text ? old.revision : old.revision + 1;
      return { path: stat.file, text, language: stat.language, changed: false, revision };
    })
    .sort((a, b) => a.path.localeCompare(b.path));
  const open = result.findings.filter((finding) => !finding.suppressed);
  const active = keepPlace && files.some((file) => file.path === state.active) ? state.active : (open[0]?.file ?? files[0]?.path ?? null);
  const { scan_id: id, project, score, grade } = result;
  const record: ScanRecord = { id, project, time, score, grade, total: result.summary.total };
  return {
    project,
    files,
    active,
    findings: result.findings,
    issues: result.errors,
    rulesRun: result.rules_run.length,
    selected: keepPlace ? sameFinding(state, result.findings) : null,
    scanned: true,
    edited: false,
    history: files.length > 0 ? [...state.history, record] : state.history,
  };
}

function replaceFindings(state: State, path: string, result: ScanResult): State {
  if (!state.files.some((file) => file.path === path)) return state;
  const findings = [...state.findings.filter((finding) => finding.file !== path), ...result.findings];
  return {
    ...state,
    findings,
    issues: [...state.issues.filter((issue) => issue.file !== path), ...result.errors],
    files: state.files.map((file) => (file.path === path ? { ...file, changed: false } : file)),
    rulesRun: Math.max(state.rulesRun, result.rules_run.length),
    selected: sameFinding(state, findings),
    scanned: true,
  };
}

/** Ids change when a line moves, so look for the selected finding by its code. */
function sameFinding(state: State, findings: readonly Finding[]): string | null {
  const old = state.findings.find((finding) => finding.id === state.selected);
  if (old === undefined) return null;
  const candidates = findings.filter((finding) => finding.file === old.file && finding.rule_id === old.rule_id);
  const exact = candidates.filter((finding) => finding.snippet === old.snippet);
  const nearest = (list: Finding[]) => [...list].sort((a, b) => Math.abs(a.line - old.line) - Math.abs(b.line - old.line))[0];
  return (nearest(exact) ?? candidates.find((finding) => finding.line === old.line))?.id ?? null;
}

export interface Totals {
  summary: Summary;
  score: number;
  grade: Grade;
}

export function totals(findings: readonly Finding[]): Totals {
  const summary = summarise(findings);
  const score = scoreOf(summary);
  return { summary, score, grade: gradeOf(score) };
}

/** The scan to compare the newest one with: the first of the same project, or else the one before. */
export function baseline(history: readonly ScanRecord[]): ScanRecord | null {
  const latest = history.at(-1);
  if (latest === undefined || history.length < 2) return null;
  const earlier = history.slice(0, -1);
  return earlier.find((record) => record.project === latest.project) ?? earlier.at(-1) ?? null;
}
