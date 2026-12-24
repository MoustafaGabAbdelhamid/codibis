/** Reads dropped files and folders. */

import type { NamedFile } from "../api";

export const ACCEPTED = ".py,.c,.h,.js,.mjs,.cjs,.jsx,.zip";
export const UNTITLED = { python: "untitled.py", c: "untitled.c", javascript: "untitled.js" } as const;
export const MAX_UPLOAD = 10_000_000;
export const MAX_FILES = 500;
const IGNORED = new Set(["node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build"]);

function readAll(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
  return new Promise((resolve, reject) => {
    const found: FileSystemEntry[] = [];
    const next = () =>
      reader.readEntries((entries) => {
        if (entries.length === 0) return resolve(found);
        found.push(...entries);
        next();
      }, reject);
    next();
  });
}

async function walk(entry: FileSystemEntry, found: NamedFile[]): Promise<void> {
  if (found.length > MAX_FILES) return;
  if (entry.isFile) {
    const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
    found.push({ name: entry.fullPath.replace(/^\//, ""), content: file });
  } else if (!IGNORED.has(entry.name)) {
    for (const child of await readAll((entry as FileSystemDirectoryEntry).createReader())) await walk(child, found);
  }
}

export async function droppedFiles(transfer: DataTransfer): Promise<NamedFile[]> {
  // Entries must be taken before the first await, because the list is emptied afterwards.
  const entries = [...transfer.items].map((item) => item.webkitGetAsEntry()).filter((entry) => entry !== null);
  const found: NamedFile[] = [];
  for (const entry of entries) await walk(entry, found);
  return found.length > 0 ? found : [...transfer.files].map((file) => ({ name: file.name, content: file }));
}

/** Tells the user early why an upload cannot work. The server checks the same limits again. */
export function uploadProblem(files: readonly NamedFile[]): string | null {
  if (files.length === 0) return "No files were found in what you dropped.";
  if (files.length > MAX_FILES) return `The project has more than ${MAX_FILES} files. Leave out folders such as node_modules.`;
  const size = files.reduce((sum, file) => sum + file.content.size, 0);
  if (size > MAX_UPLOAD) return `The upload is ${(size / 1e6).toFixed(1)} MB. The limit is ${MAX_UPLOAD / 1e6} MB.`;
  return null;
}
