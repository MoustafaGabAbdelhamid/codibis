/** Typed client for the Codibis API. */

import type { CompareSummary, FixAllResult, FixOutcome, LanguageChoice, ProjectResult, RuleCatalogue, ScanResult } from "./types";

export class ApiError extends Error {
  /** HTTP status, or 0 when the backend did not answer at all. */
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = "ApiError";
  }

  get offline(): boolean {
    return this.status === 0;
  }
}

const OFFLINE = "The backend does not answer. Start it with: sca serve";

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, init);
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(OFFLINE, 0);
  }
  // A development proxy answers 502 to 504 when the API behind it is down.
  if (response.status >= 502 && response.status <= 504) throw new ApiError(OFFLINE, 0);
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = (body as { detail?: unknown } | null)?.detail;
    throw new ApiError(typeof detail === "string" ? detail : `The server answered with error ${response.status}.`, response.status);
  }
  return body as T;
}

function post<T>(path: string, data: object, signal?: AbortSignal): Promise<T> {
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
    signal: signal ?? null,
  });
}

export interface NamedFile {
  name: string;
  content: Blob;
}

export const api = {
  health: () => request<{ status: string; version: string }>("/health"),

  analyze(files: NamedFile[], language: LanguageChoice, project = ""): Promise<ProjectResult> {
    const form = new FormData();
    for (const file of files) form.append("files", file.content, file.name);
    form.append("language", language);
    form.append("project", project);
    return request<ProjectResult>("/analyze", { method: "POST", body: form });
  },

  snippet: (code: string, language: LanguageChoice, filename: string, signal?: AbortSignal) =>
    post<ScanResult>("/analyze/snippet", { code, language, filename }, signal),

  fix: (findingId: string, code: string, language: LanguageChoice, filename: string) =>
    post<FixOutcome>("/fix", { finding_id: findingId, code, language, filename }),

  fixAll: (code: string, language: LanguageChoice, filename: string) =>
    post<FixAllResult>("/fix/all", { code, language, filename }),

  rules: () => request<RuleCatalogue>("/rules"),

  compare: (before: string, after: string) =>
    request<CompareSummary>(`/report/compare/summary?before=${encodeURIComponent(before)}&after=${encodeURIComponent(after)}`),

  reportUrl: (scanId: string, format: "html" | "json" | "sarif", download = false) =>
    `/api/report/${encodeURIComponent(scanId)}?format=${format}${download ? "&download=true" : ""}`,

  compareUrl: (before: string, after: string, download = false) =>
    `/api/report/compare?before=${encodeURIComponent(before)}&after=${encodeURIComponent(after)}${download ? "&download=true" : ""}`,
};
