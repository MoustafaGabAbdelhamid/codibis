// The connection to the backend as the user sees it: status, messages and the start command.

import { homedir } from "node:os";
import * as vscode from "vscode";
import { ApiError, Client } from "./client";
import { Connection } from "./connection";
import * as settings from "./settings";

export class Backend implements vscode.Disposable {
  private readonly log = vscode.window.createOutputChannel("Codibis");
  private readonly changed = new vscode.EventEmitter<void>();
  private readonly restored = new vscode.EventEmitter<void>();
  readonly onDidChange = this.changed.event;
  readonly onDidRestore = this.restored.event;

  private readonly connection = new Connection(async () => (await settings.client()?.isHealthy()) ?? false, {
    lost: () => {
      this.changed.fire();
      void this.showOfflineMessage();
    },
    restored: () => {
      this.changed.fire();
      this.restored.fire();
    },
  });

  get isOffline(): boolean {
    return this.connection.isOffline;
  }

  /** The client for the configured address; tells the user when that address is not allowed. */
  client(): Client | undefined {
    const client = settings.client();
    if (!client) void vscode.window.showErrorMessage("Codibis: the backend URL must be an http or https address.");
    return client;
  }

  succeeded(): void {
    this.connection.succeeded();
  }

  failed(error: unknown): void {
    if (error instanceof ApiError && error.kind === "cancelled") return;
    this.log.appendLine(error instanceof Error ? error.message : String(error));
    if (error instanceof ApiError && error.kind === "offline") this.connection.failed();
  }

  /** For things the user asked for: says why nothing happened. */
  report(error: unknown): void {
    this.failed(error);
    if (!(error instanceof ApiError)) void vscode.window.showErrorMessage(`Codibis: ${String(error)}`);
    else if (error.kind === "offline") this.showStillOffline();
    else if (error.kind !== "cancelled") void vscode.window.showErrorMessage(`Codibis: ${error.message}`);
  }

  /** Checks once more before a command gives up. */
  async ensureOnline(): Promise<boolean> {
    if (this.isOffline) await this.connection.retry();
    if (this.isOffline) this.showStillOffline();
    return !this.isOffline;
  }

  reset(): void {
    this.connection.reset();
    this.changed.fire();
  }

  start(): void {
    const command = settings.startCommand();
    // The home folder, so that a file in the workspace cannot stand in for the command.
    const terminal = vscode.window.createTerminal({ name: "Codibis backend", cwd: homedir() });
    terminal.show();
    terminal.sendText(command);
  }

  private showStillOffline(): void {
    vscode.window.setStatusBarMessage("Codibis cannot reach its backend.", 5000);
  }

  private async showOfflineMessage(): Promise<void> {
    const message = `Codibis cannot reach its backend at ${settings.backendUrl()}. Start it with: ${settings.startCommand()}`;
    const choice = await vscode.window.showWarningMessage(message, "Start backend", "Retry");
    if (choice === "Start backend") this.start();
    if (choice === "Retry") await this.ensureOnline();
  }

  dispose(): void {
    this.connection.reset();
    this.log.dispose();
    this.changed.dispose();
    this.restored.dispose();
  }
}
