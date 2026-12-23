// Hover text and quick fixes for the findings of a document.

import * as vscode from "vscode";
import type { Backend } from "./backend";
import { hoverMarkdown, suppression } from "./format";
import type { Finding, FixOutcome } from "./model";
import { editRange, splitLines } from "./positions";
import { Scanned, Scanner, toRange } from "./scanner";

export const APPLY_FIX = "codibis.applyFix";
export const SUPPRESS = "codibis.suppress";

export function hoverProvider(scanner: Scanner): vscode.HoverProvider {
  return {
    provideHover(document, position) {
      const current = scanner.findingsFor(document);
      const here = current?.shown.filter((item) => item.diagnostic.range.contains(position));
      if (!current || !here?.length) return undefined;
      const text = here.map((item) => hoverMarkdown(item.finding, current.scanned.language)).join("\n\n---\n\n");
      return new vscode.Hover(new vscode.MarkdownString(text));
    },
  };
}

export function codeActionProvider(scanner: Scanner): vscode.CodeActionProvider {
  return {
    provideCodeActions(document, range) {
      const current = scanner.findingsFor(document);
      if (!current) return [];
      return current.shown
        .filter((item) => item.diagnostic.range.intersection(range))
        .flatMap(({ finding, diagnostic }) => {
          const args = [document.uri, finding.id];
          const actions = [quickFix("Suppress this finding (sca-ignore)", SUPPRESS, args, diagnostic)];
          if (finding.autofix.available) {
            actions.unshift(quickFix(`Apply secure fix: ${finding.name}${finding.autofix.warning ? " (read the warning first)" : ""}`, APPLY_FIX, args, diagnostic));
          }
          return actions;
        });
    },
  };
}

function quickFix(title: string, command: string, args: unknown[], diagnostic: vscode.Diagnostic): vscode.CodeAction {
  const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
  action.command = { title, command, arguments: args };
  action.diagnostics = [diagnostic];
  return action;
}

interface Target {
  document: vscode.TextDocument;
  scanned: Scanned;
  finding: Finding;
}

async function target(scanner: Scanner, uri: vscode.Uri, findingId: string): Promise<Target | undefined> {
  const document = await vscode.workspace.openTextDocument(uri);
  const current = scanner.findingsFor(document);
  const item = current?.shown.find((candidate) => candidate.finding.id === findingId);
  if (current && item) return { document, scanned: current.scanned, finding: item.finding };
  void vscode.window.showWarningMessage("Codibis: the file changed since the last scan. Scan it again and retry.");
  return undefined;
}

export async function applyFix(scanner: Scanner, backend: Backend, uri: vscode.Uri, findingId: string): Promise<void> {
  const found = await target(scanner, uri, findingId);
  const client = found && backend.client();
  if (!found || !client) return;
  const { document, scanned, finding } = found;
  const { text, filename, language } = scanned;
  let outcome: FixOutcome;
  try {
    outcome = await client.fix({ finding_id: finding.id, code: text, language, filename });
  } catch (error) {
    backend.report(error);
    return;
  }
  backend.succeeded();
  if (document.getText() !== text) {
    void vscode.window.showWarningMessage("Codibis: the file changed while the fix was checked. Nothing was changed.");
    return;
  }
  if (outcome.status !== "verified") {
    void vscode.window.showWarningMessage(`Codibis: ${outcome.message}`);
    return;
  }
  if (outcome.warning) {
    const apply = "Apply the fix";
    const options = { modal: true, detail: outcome.warning };
    const message = "This fix changes what your program accepts.";
    if ((await vscode.window.showWarningMessage(message, options, apply)) !== apply || document.getText() !== text) return;
  }
  const lines = splitLines(text);
  const change = new vscode.WorkspaceEdit();
  for (const edit of finding.autofix.edits) change.replace(uri, toRange(editRange(lines, edit)), edit.replacement);
  if (await vscode.workspace.applyEdit(change)) await scanner.scan(document);
}

export async function suppress(scanner: Scanner, uri: vscode.Uri, findingId: string): Promise<void> {
  const found = await target(scanner, uri, findingId);
  if (!found) return;
  const { document, scanned, finding } = found;
  const line = suppression(splitLines(scanned.text), scanned.language, finding);
  if (!line) return;
  const change = new vscode.WorkspaceEdit();
  if (line.insert) {
    const newline = document.eol === vscode.EndOfLine.CRLF ? "\r\n" : "\n";
    change.insert(uri, new vscode.Position(line.line, 0), line.text + newline);
  } else {
    change.replace(uri, document.lineAt(line.line).range, line.text);
  }
  if (await vscode.workspace.applyEdit(change)) await scanner.scan(document);
}
