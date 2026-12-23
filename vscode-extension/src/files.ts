// Which files can be scanned, and which of them fit into one workspace scan.

import type { Language } from "./model";

export const WORKSPACE_GLOB = "**/*.{py,c,h}";
export const SKIPPED_FOLDERS_GLOB = "**/{node_modules,.git,venv,.venv,__pycache__,dist,build}/**";

export const MAX_FILES = 500;
export const MAX_FILE_BYTES = 1_000_000;
export const MAX_TOTAL_BYTES = 10_000_000;

/** VS Code often opens .h files as C++, so the file name decides for them. */
export function scanLanguage(languageId: string, path: string): Language | undefined {
  if (path.toLowerCase().endsWith(".h")) return "c";
  return languageId === "python" || languageId === "c" ? languageId : undefined;
}

export function withinLimits<T extends { size: number }>(files: T[]): { chosen: T[]; leftOut: number } {
  const chosen: T[] = [];
  let total = 0;
  for (const file of files) {
    const fits =
      chosen.length < MAX_FILES && file.size <= MAX_FILE_BYTES && total + file.size <= MAX_TOTAL_BYTES;
    if (!fits) continue;
    chosen.push(file);
    total += file.size;
  }
  return { chosen, leftOut: files.length - chosen.length };
}
