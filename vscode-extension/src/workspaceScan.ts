// The "Scan Workspace" command and the security report.

import * as vscode from "vscode";
import type { Backend } from "./backend";
import { ApiError, Client, UploadFile } from "./client";
import { SKIPPED_FOLDERS_GLOB, WORKSPACE_GLOB, withinLimits } from "./files";
import type { ScanResult } from "./model";
import { filenameOf, languageOf, Scanner } from "./scanner";

interface Candidate {
  uri: vscode.Uri;
  size: number;
  /** Set when the file is open, so that unsaved changes are scanned. */
  openText?: string;
}

async function candidates(): Promise<Candidate[]> {
  const uris = await vscode.workspace.findFiles(WORKSPACE_GLOB, SKIPPED_FOLDERS_GLOB);
  uris.sort((a, b) => a.path.localeCompare(b.path));
  const open = new Map(vscode.workspace.textDocuments.map((doc) => [doc.uri.toString(), doc.getText()]));
  return Promise.all(
    uris.map(async (uri) => {
      const openText = open.get(uri.toString());
      if (openText !== undefined) return { uri, openText, size: Buffer.byteLength(openText) };
      return { uri, size: (await vscode.workspace.fs.stat(uri)).size };
    }),
  );
}

export class Reports {
  private lastScanId = "";
  private panel: vscode.WebviewPanel | undefined;

  constructor(
    private readonly scanner: Scanner,
    private readonly backend: Backend,
  ) {}

  async scanWorkspace(): Promise<void> {
    if (!vscode.workspace.workspaceFolders) {
      void vscode.window.showInformationMessage("Codibis: open a folder to scan the workspace.");
      return;
    }
    const client = this.backend.client();
    if (!client || !(await this.backend.ensureOnline())) return;
    const options = { location: vscode.ProgressLocation.Notification, title: "Codibis: scanning the workspace", cancellable: true };
    try {
      await vscode.window.withProgress(options, (_progress, token) => {
        const request = new AbortController();
        token.onCancellationRequested(() => request.abort());
        return this.upload(client, request.signal);
      });
    } catch (error) {
      this.backend.report(error);
    }
  }

  private async upload(client: Client, signal: AbortSignal): Promise<void> {
    const { chosen, leftOut } = withinLimits(await candidates());
    const left = leftOut ? ` ${leftOut} files were left out (limits: 500 files, 1 MB each, 10 MB in total).` : "";
    if (chosen.length === 0) {
      void vscode.window.showInformationMessage(`Codibis: no files to scan.${left}`);
      return;
    }
    const sent = new Map<string, { uri: vscode.Uri; text: string }>();
    const files: UploadFile[] = [];
    for (const { uri, openText } of chosen) {
      const name = filenameOf(uri, uri.path.endsWith(".py") ? "python" : "c");
      const content = openText === undefined ? await vscode.workspace.fs.readFile(uri) : Buffer.from(openText);
      files.push({ name, content });
      // TextDecoder drops a byte order mark, as VS Code does.
      sent.set(name, { uri, text: openText ?? new TextDecoder().decode(content) });
    }
    const project = vscode.workspace.name ?? "workspace";
    const result = await client.scanFiles(files, project, signal);
    this.backend.succeeded();
    this.lastScanId = result.scan_id;
    this.show(result, sent);
    const issues = result.errors.length ? ` ${result.errors.length} files could not be fully analysed.` : "";
    void vscode.window.showInformationMessage(
      `Codibis scanned ${result.files_scanned} files: ${result.findings.filter((f) => !f.suppressed).length} findings, ` +
        `score ${result.score} ${result.grade}.${issues}${left}`,
    );
  }

  private show(result: ScanResult, sent: Map<string, { uri: vscode.Uri; text: string }>): void {
    for (const [filename, { uri, text }] of sent) {
      const findings = result.findings.filter((finding) => finding.file === filename);
      const language = filename.endsWith(".py") ? "python" : "c";
      const score = result.files.find((stat) => stat.file === filename);
      this.scanner.storeFromWorkspace({ uri, text, filename, language, findings, score, fromWorkspace: true });
    }
  }

  /** The report of the last workspace scan, or else of the active file. */
  async open(): Promise<void> {
    const client = this.backend.client();
    if (!client || !(await this.backend.ensureOnline())) return;
    try {
      const html = (await this.workspaceReport(client)) ?? (await this.fileReport(client));
      if (html !== undefined) this.render(html);
    } catch (error) {
      this.backend.report(error);
    }
  }

  private async workspaceReport(client: Client): Promise<string | undefined> {
    if (!this.lastScanId) return undefined;
    try {
      return await client.report(this.lastScanId);
    } catch (error) {
      // The backend no longer has that scan, for example after a restart.
      if (!(error instanceof ApiError && error.status === 404)) throw error;
      this.lastScanId = "";
      return undefined;
    }
  }

  private async fileReport(client: Client): Promise<string | undefined> {
    const document = vscode.window.activeTextEditor?.document;
    const language = document && languageOf(document);
    if (!document || !language) {
      void vscode.window.showInformationMessage("Codibis: open a Python or C file, or scan the workspace first.");
      return undefined;
    }
    const filename = filenameOf(document.uri, language);
    const result = await client.scanSnippet({ code: document.getText(), language, filename, report: true });
    return client.report(result.scan_id);
  }

  private render(html: string): void {
    if (!this.panel) {
      this.panel = vscode.window.createWebviewPanel("codibisReport", "Codibis Report", vscode.ViewColumn.Beside, {
        enableScripts: false,
        localResourceRoots: [],
      });
      this.panel.onDidDispose(() => (this.panel = undefined));
    }
    this.panel.webview.html = html;
    this.panel.reveal();
  }
}
