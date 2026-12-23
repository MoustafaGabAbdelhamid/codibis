import { useMemo } from "react";
import type { SourceFile } from "../state";
import { SEVERITIES, type Finding } from "../types";

interface Folder {
  name: string;
  folders: Map<string, Folder>;
  files: SourceFile[];
}

interface Props {
  files: SourceFile[];
  findings: Finding[];
  active: string | null;
  onOpen: (path: string) => void;
  onClose: () => void;
}

function build(files: readonly SourceFile[]): Folder {
  const root: Folder = { name: "", folders: new Map(), files: [] };
  for (const file of files) {
    let folder = root;
    for (const part of file.path.split("/").slice(0, -1)) {
      let next = folder.folders.get(part);
      if (next === undefined) {
        next = { name: part, folders: new Map(), files: [] };
        folder.folders.set(part, next);
      }
      folder = next;
    }
    folder.files.push(file);
  }
  return root;
}

/** Project files with the number of problems, coloured by the worst one. */
export function FileTree({ files, findings, active, onOpen, onClose }: Props) {
  const root = useMemo(() => build(files), [files]);
  const byFile = useMemo(() => Map.groupBy(findings, (finding) => finding.file), [findings]);

  const showFile = (file: SourceFile) => {
    const own = byFile.get(file.path) ?? [];
    const worst = SEVERITIES.find((severity) => own.some((finding) => finding.severity === severity));
    return (
      <li key={file.path}>
        <button type="button" className="file" aria-current={file.path === active ? "true" : undefined} onClick={() => onOpen(file.path)}>
          <span className="file-name">
            {file.path.split("/").at(-1)}
            {file.changed && <span title="Edited since the last scan"> *</span>}
          </span>
          {own.length > 0 && (
            <span className="count" aria-label={`${own.length} ${own.length === 1 ? "problem" : "problems"}, worst ${worst}`}>
              <span className={`dot fill-${worst?.toLowerCase()}`} />
              {own.length}
            </span>
          )}
        </button>
      </li>
    );
  };

  const showFolder = (folder: Folder) => (
    <>
      {[...folder.folders.values()].map((child) => (
        <li key={`folder ${child.name}`}>
          <details open>
            <summary>{child.name}</summary>
            <ul>{showFolder(child)}</ul>
          </details>
        </li>
      ))}
      {folder.files.map(showFile)}
    </>
  );

  return (
    <nav className="files" aria-label="Project files">
      <p className="files-head">
        {files.length === 1 ? "1 file" : `${files.length} files`}
        <button type="button" className="link" onClick={onClose}>
          Close all
        </button>
      </p>
      <ul>{showFolder(root)}</ul>
    </nav>
  );
}
