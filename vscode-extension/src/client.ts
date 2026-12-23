// Calls to the Codibis backend.

import type { FixOutcome, Language, ScanResult } from "./model";

export const SNIPPET_TIMEOUT_MS = 15_000;
export const WORKSPACE_TIMEOUT_MS = 60_000;
const HEALTH_TIMEOUT_MS = 5_000;

export type ApiErrorKind = "offline" | "timeout" | "cancelled" | "http" | "badAnswer";

export class ApiError extends Error {
  constructor(
    readonly kind: ApiErrorKind,
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

/** Returns the address without a trailing slash, or undefined when it is not a plain http(s) URL. */
export function normalizeBackendUrl(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return undefined;
  }
  const isHttp = url.protocol === "http:" || url.protocol === "https:";
  if (!isHttp || url.username || url.password || url.search || url.hash) return undefined;
  return url.href.replace(/\/+$/, "");
}

export interface SnippetRequest {
  code: string;
  language: Language;
  filename: string;
  report: boolean;
}

export interface FixRequest {
  finding_id: string;
  code: string;
  language: Language;
  filename: string;
}

export interface UploadFile {
  name: string;
  content: Uint8Array;
}

interface Call {
  init?: RequestInit;
  timeoutMs: number;
  signal?: AbortSignal;
}

export class Client {
  constructor(private readonly baseUrl: string) {}

  async isHealthy(timeoutMs = HEALTH_TIMEOUT_MS): Promise<boolean> {
    try {
      const answer = await this.json<{ status?: string; tool?: string }>("/api/health", { timeoutMs });
      return answer.status === "ok" && answer.tool === "Codibis";
    } catch {
      return false;
    }
  }

  async scanSnippet(request: SnippetRequest, signal?: AbortSignal, timeoutMs = SNIPPET_TIMEOUT_MS): Promise<ScanResult> {
    const answer = await this.json<ScanResult>("/api/analyze/snippet", { init: jsonPost(request), timeoutMs, signal });
    return checkedScan(answer);
  }

  async scanFiles(files: UploadFile[], project: string, signal?: AbortSignal): Promise<ScanResult> {
    const form = new FormData();
    for (const file of files) form.append("files", new Blob([new Uint8Array(file.content)]), file.name);
    form.append("language", "auto");
    form.append("project", project);
    const init = { method: "POST", body: form };
    return checkedScan(await this.json<ScanResult>("/api/analyze", { init, timeoutMs: WORKSPACE_TIMEOUT_MS, signal }));
  }

  async fix(request: FixRequest): Promise<FixOutcome> {
    const call = { init: jsonPost(request), timeoutMs: SNIPPET_TIMEOUT_MS };
    const answer = await this.json<FixOutcome>("/api/fix", call);
    if (typeof answer.status !== "string") throw unexpectedAnswer();
    return answer;
  }

  report(scanId: string): Promise<string> {
    const path = `/api/report/${encodeURIComponent(scanId)}?format=html`;
    return this.text(path, { timeoutMs: WORKSPACE_TIMEOUT_MS });
  }

  private async json<T>(path: string, call: Call): Promise<T> {
    const body = await this.text(path, call);
    let answer: unknown;
    try {
      answer = JSON.parse(body);
    } catch {
      throw unexpectedAnswer();
    }
    if (typeof answer !== "object" || answer === null) throw unexpectedAnswer();
    return answer as T;
  }

  private async text(path: string, { init, timeoutMs, signal }: Call): Promise<string> {
    const timeout = AbortSignal.timeout(timeoutMs);
    let response: Response;
    let body: string;
    try {
      response = await fetch(this.baseUrl + path, {
        ...init,
        // A redirect could send the user's code to another server.
        redirect: "error",
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      });
      body = await response.text();
    } catch {
      if (signal?.aborted) throw new ApiError("cancelled", "The request was cancelled.");
      if (timeout.aborted) throw new ApiError("timeout", "The backend took too long to answer.");
      throw new ApiError("offline", "The backend cannot be reached.");
    }
    if (!response.ok) throw new ApiError("http", errorDetail(body, response.status), response.status);
    return body;
  }
}

function jsonPost(body: object): RequestInit {
  return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
}

function errorDetail(body: string, status: number): string {
  try {
    const { detail } = JSON.parse(body) as { detail?: unknown };
    if (typeof detail === "string") return detail;
  } catch {
    // Not JSON: the status code is all there is to report.
  }
  return `The backend answered with HTTP ${status}.`;
}

function unexpectedAnswer(): ApiError {
  return new ApiError("badAnswer", "The backend sent an answer that Codibis does not understand.");
}

function checkedScan(answer: ScanResult): ScanResult {
  if (!Array.isArray(answer.findings) || !Array.isArray(answer.errors)) throw unexpectedAnswer();
  return answer;
}
