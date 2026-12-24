import * as vscode from "vscode";
import { Backend } from "./backend";
import { nextAfter } from "./positions";
import { APPLY_FIX, SUPPRESS, applyFix, codeActionProvider, hoverProvider, suppress } from "./providers";
import { languageOf, Scanner } from "./scanner";
import * as settings from "./settings";
import { Reports } from "./workspaceScan";

const DOCUMENTS = [{ scheme: "file" }, { scheme: "untitled" }];

export function activate(context: vscode.ExtensionContext): void {
  const backend = new Backend();
  const scanner = new Scanner(backend);
  const reports = new Reports(scanner, backend);

  context.subscriptions.push(
    backend,
    scanner,
    backend.onDidChange(() => scanner.updateStatus()),
    backend.onDidRestore(() => scanner.scanOpenDocuments()),
    ...documentListeners(scanner),
    vscode.languages.registerHoverProvider(DOCUMENTS, hoverProvider(scanner)),
    vscode.languages.registerCodeActionsProvider(DOCUMENTS, codeActionProvider(scanner), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }),
    vscode.commands.registerCommand(APPLY_FIX, (uri: vscode.Uri, id: string) => applyFix(scanner, backend, uri, id)),
    vscode.commands.registerCommand(SUPPRESS, (uri: vscode.Uri, id: string) => suppress(scanner, uri, id)),
    vscode.commands.registerCommand("codibis.scanWorkspace", () => reports.scanWorkspace()),
    vscode.commands.registerCommand("codibis.openReport", () => reports.open()),
    vscode.commands.registerCommand("codibis.scanFile", () => scanCurrentFile(scanner, backend)),
    vscode.commands.registerCommand("codibis.nextFinding", () => nextFinding(scanner)),
    vscode.commands.registerCommand("codibis.startBackend", () => backend.start()),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (!event.affectsConfiguration("codibis")) return;
      if (event.affectsConfiguration("codibis.backendUrl")) backend.reset();
      scanner.refresh();
      if (settings.liveMode()) scanner.scanOpenDocuments();
    }),
  );

  scanner.updateStatus();
  if (settings.liveMode()) scanner.scanOpenDocuments();
}

function documentListeners(scanner: Scanner): vscode.Disposable[] {
  return [
    vscode.workspace.onDidChangeTextDocument(({ document, contentChanges }) => {
      if (settings.liveMode() && contentChanges.length > 0) scanner.schedule(document);
    }),
    vscode.workspace.onDidOpenTextDocument((document) => {
      if (settings.liveMode()) void scanner.scan(document);
    }),
    vscode.workspace.onDidSaveTextDocument((document) => void scanner.scan(document)),
    vscode.workspace.onDidCloseTextDocument((document) => scanner.closed(document)),
    vscode.workspace.onDidDeleteFiles(({ files }) => files.forEach((uri) => scanner.forget(uri))),
    vscode.workspace.onDidRenameFiles(({ files }) => files.forEach(({ oldUri }) => scanner.forget(oldUri))),
    vscode.window.onDidChangeActiveTextEditor(() => scanner.updateStatus()),
  ];
}

async function scanCurrentFile(scanner: Scanner, backend: Backend): Promise<void> {
  const document = vscode.window.activeTextEditor?.document;
  if (!document || !languageOf(document)) {
    void vscode.window.showInformationMessage("Codibis: open a Python, C or JavaScript file to scan it.");
    return;
  }
  if (await backend.ensureOnline()) await scanner.scan(document);
}

function nextFinding(scanner: Scanner): void {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;
  const starts = scanner.findingsFor(editor.document)?.shown.map((item) => item.diagnostic.range.start) ?? [];
  const next = nextAfter(starts, editor.selection.active);
  if (!next) {
    vscode.window.setStatusBarMessage("Codibis: no findings in this file.", 3000);
    return;
  }
  const position = new vscode.Position(next.line, next.character);
  editor.selection = new vscode.Selection(position, position);
  editor.revealRange(new vscode.Range(position, position), vscode.TextEditorRevealType.InCenterIfOutsideViewport);
}
