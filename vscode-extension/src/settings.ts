import * as vscode from "vscode";
import { Client, normalizeBackendUrl } from "./client";
import type { Severity } from "./model";

function setting<T>(name: string, fallback: T): T {
  return vscode.workspace.getConfiguration("codibis").get<T>(name, fallback);
}

export const liveMode = (): boolean => setting("liveMode", true);
export const minimumSeverity = (): Severity => setting<Severity>("minimumSeverity", "Low");
export const startCommand = (): string => setting("startCommand", "sca serve");
export const backendUrl = (): string => setting("backendUrl", "http://127.0.0.1:8000");

/** Undefined when the configured address is not allowed; nothing is sent then. */
export function client(): Client | undefined {
  const url = normalizeBackendUrl(backendUrl());
  return url === undefined ? undefined : new Client(url);
}
