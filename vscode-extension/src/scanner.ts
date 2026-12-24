// Scans open documents and keeps their findings, diagnostics and the status bar up to date.

import * as vscode from "vscode";
import type { Backend } from "./backend";
import { scanLanguage } from "./files";
import { cweUrl, diagnosticLevel, diagnosticMessage, passesSeverity, statusText, STEP_WORDS } from "./format";
import type { Finding, Language, ScanResult } from "./model";
import { findingRange, splitLines, toPosition } from "./positions";
import * as settings from "./settings";

const DEBOUNCE_MS = 500;

const LEVELS = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
};

export interface Scanned {
  uri: vscode.Uri;
  /** The text that was scanned; positions are only valid for this text. */
  text: string;
  filename: string;
  language: Language;
  findings: Finding[];
  score?: Pick<ScanResult, "score" | "grade">;
  /** Stays in the Problems list after the file is closed. */
  fromWorkspace: boolean;
}

export interface ShownFinding {
  finding: Finding;
  diagnostic: vscode.Diagnostic;
}

export function languageOf(document: vscode.TextDocument): Language | undefined {
  if (document.uri.scheme !== "file" && document.uri.scheme !== "untitled") return undefined;
  return scanLanguage(document.languageId, document.uri.path);
}

/** The name sent to the backend. Finding ids depend on it, so every request uses this one. */
export function filenameOf(uri: vscode.Uri, language: Language): string {
  if (uri.scheme === "untitled") return { python: "untitled.py", c: "untitled.c", javascript: "untitled.js" }[language];
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (!vscode.workspace.getWorkspaceFolder(uri)) return uri.path.slice(uri.path.lastIndexOf("/") + 1);
  return vscode.workspace.asRelativePath(uri, folders.length > 1).replace(/\\/g, "/");
}

export class Scanner implements vscode.Disposable {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection("codibis");
  private readonly statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left);
  private readonly scanned = new Map<string, Scanned>();
  private readonly shown = new Map<string, ShownFinding[]>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly requests = new Map<string, AbortController>();

  constructor(private readonly backend: Backend) {
    this.statusBar.command = "codibis.openReport";
  }

  /** Findings of a document, or none when it changed since it was scanned. */
  findingsFor(document: vscode.TextDocument): { scanned: Scanned; shown: ShownFinding[] } | undefined {
    const key = document.uri.toString();
    const scanned = this.scanned.get(key);
    if (!scanned || scanned.text !== document.getText()) return undefined;
    return { scanned, shown: this.shown.get(key) ?? [] };
  }

  schedule(document: vscode.TextDocument): void {
    if (!languageOf(document)) return;
    const key = document.uri.toString();
    this.cancel(key);
    this.timers.set(key, setTimeout(() => void this.scan(document), DEBOUNCE_MS));
  }

  scanOpenDocuments(): void {
    for (const document of vscode.workspace.textDocuments) void this.scan(document);
  }

  async scan(document: vscode.TextDocument): Promise<void> {
    const language = languageOf(document);
    const client = language && this.backend.client();
    if (!language || !client || this.backend.isOffline) return;
    const key = document.uri.toString();
    this.cancel(key);
    const request = new AbortController();
    this.requests.set(key, request);
    const { version, uri } = document;
    const text = document.getText();
    const filename = filenameOf(uri, language);
    try {
      const result = await client.scanSnippet({ code: text, language, filename, report: false }, request.signal);
      if (request.signal.aborted || document.version !== version) return;
      this.backend.succeeded();
      const fromWorkspace = this.scanned.get(key)?.fromWorkspace ?? false;
      this.store({ uri, text, filename, language, findings: result.findings, score: result, fromWorkspace });
    } catch (error) {
      this.backend.failed(error);
    }
  }

  store(scanned: Scanned): void {
    this.scanned.set(scanned.uri.toString(), scanned);
    this.publish(scanned);
    this.updateStatus();
  }

  /** A result of the workspace scan never replaces a newer or more detailed one of the same text. */
  storeFromWorkspace(scanned: Scanned): void {
    const key = scanned.uri.toString();
    const open = vscode.workspace.textDocuments.find((document) => document.uri.toString() === key);
    // The file was edited while the workspace was being scanned.
    if (open && open.getText() !== scanned.text) return;
    const known = this.scanned.get(key);
    if (known?.score && known.text === scanned.text) known.fromWorkspace = true;
    else this.store(scanned);
  }

  refresh(): void {
    for (const scanned of this.scanned.values()) this.publish(scanned);
    this.updateStatus();
  }

  closed(document: vscode.TextDocument): void {
    const key = document.uri.toString();
    this.cancel(key);
    if (!this.scanned.get(key)?.fromWorkspace || document.uri.scheme === "untitled") this.forget(document.uri);
  }

  forget(uri: vscode.Uri): void {
    const key = uri.toString();
    this.cancel(key);
    this.scanned.delete(key);
    this.shown.delete(key);
    this.diagnostics.delete(uri);
    this.updateStatus();
  }

  updateStatus(): void {
    const document = vscode.window.activeTextEditor?.document;
    if (this.backend.isOffline) {
      this.statusBar.text = "$(shield) Codibis offline";
      this.statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
      this.statusBar.show();
      return;
    }
    this.statusBar.backgroundColor = undefined;
    if (!document || !languageOf(document)) {
      this.statusBar.hide();
      return;
    }
    this.statusBar.text = statusText(this.scanned.get(document.uri.toString())?.score);
    this.statusBar.show();
  }

  private publish(scanned: Scanned): void {
    const lines = splitLines(scanned.text);
    const minimum = settings.minimumSeverity();
    const shown = scanned.findings
      .filter((finding) => !finding.suppressed && passesSeverity(finding.severity, minimum))
      .map((finding) => ({ finding, diagnostic: toDiagnostic(scanned.uri, lines, finding) }));
    this.shown.set(scanned.uri.toString(), shown);
    this.diagnostics.set(scanned.uri, shown.map((item) => item.diagnostic));
  }

  private cancel(key: string): void {
    clearTimeout(this.timers.get(key));
    this.timers.delete(key);
    this.requests.get(key)?.abort();
    this.requests.delete(key);
  }

  dispose(): void {
    for (const key of [...this.timers.keys(), ...this.requests.keys()]) this.cancel(key);
    this.diagnostics.dispose();
    this.statusBar.dispose();
  }
}

export function toRange(range: ReturnType<typeof findingRange>): vscode.Range {
  const { start, end } = range;
  return new vscode.Range(start.line, start.character, end.line, end.character);
}

function toDiagnostic(uri: vscode.Uri, lines: string[], finding: Finding): vscode.Diagnostic {
  const level = LEVELS[diagnosticLevel(finding.severity)];
  const diagnostic = new vscode.Diagnostic(toRange(findingRange(lines, finding)), diagnosticMessage(finding), level);
  diagnostic.source = "Codibis";
  const url = cweUrl(finding.cwe);
  diagnostic.code = url ? { value: finding.cwe, target: vscode.Uri.parse(url) } : finding.cwe;
  diagnostic.relatedInformation = finding.path
    .filter((step) => step.label !== "sink")
    .map((step) => {
      const { line } = toPosition(lines, step.line, 0);
      const range = new vscode.Range(line, 0, line, (lines[line] ?? "").length);
      return new vscode.DiagnosticRelatedInformation(new vscode.Location(uri, range), `${STEP_WORDS[step.label]}: ${step.code}`);
    });
  return diagnostic;
}
