import { useEffect, useRef } from "react";

export interface Proposal {
  title: string;
  explanation: string;
  diff: string;
  note: string;
  warning: string;
  accept: string;
}

interface Line {
  kind: "same" | "old" | "new" | "gap";
  number: number | null;
  text: string;
}

/** Reads a unified diff. Line numbers count in the new file, removed lines in the old one. */
export function parseDiff(diff: string): Line[] {
  const lines: Line[] = [];
  let before = 0;
  let after = 0;
  for (const text of diff.split("\n")) {
    if (text.startsWith("--- ") || text.startsWith("+++ ")) continue;
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(text);
    if (hunk) {
      before = Number(hunk[1]);
      after = Number(hunk[2]);
      if (lines.length > 0) lines.push({ kind: "gap", number: null, text: "" });
    } else if (text.startsWith("-")) {
      lines.push({ kind: "old", number: before, text: text.slice(1) });
      before += 1;
    } else if (text.startsWith("+")) {
      lines.push({ kind: "new", number: after, text: text.slice(1) });
      after += 1;
    } else {
      lines.push({ kind: "same", number: after, text: text.slice(1) });
      before += 1;
      after += 1;
    }
  }
  return lines;
}

const MARK = { same: " ", old: "-", new: "+", gap: "" } as const;
const SPOKEN = { same: "", old: "removed: ", new: "added: ", gap: "" } as const;

/** Shows a verified fix. Nothing changes until the developer accepts it. */
export function DiffView({ proposal, onAccept, onCancel }: { proposal: Proposal; onAccept: () => void; onCancel: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const apply = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    dialog.current?.showModal();
    apply.current?.focus();
  }, []);
  return (
    <dialog ref={dialog} className="diff-dialog" aria-labelledby="diff-title" onCancel={onCancel}>
      <h2 id="diff-title">{proposal.title}</h2>
      <p className="verified">{proposal.explanation}</p>
      <div className="diff" role="group" aria-label="Changes" tabIndex={0}>
        {parseDiff(proposal.diff).map((line, index) => (
          <div key={index} className={`diff-line diff-${line.kind}`}>
            <span className="diff-number">{line.number ?? "⋯"}</span>
            <span className="diff-mark" aria-hidden="true">
              {MARK[line.kind]}
            </span>
            <pre>
              <span className="hidden">{SPOKEN[line.kind]}</span>
              {line.text}
            </pre>
          </div>
        ))}
      </div>
      {proposal.warning && (
        <p className="caution">
          <b>Read this first: the program will accept different input.</b> {proposal.warning}
        </p>
      )}
      {proposal.note && <p className="quiet">{proposal.note}</p>}
      <div className="actions">
        <button type="button" className="primary" ref={apply} onClick={onAccept}>
          {proposal.accept}
        </button>
        <button type="button" onClick={onCancel}>
          Keep my code
        </button>
      </div>
    </dialog>
  );
}
