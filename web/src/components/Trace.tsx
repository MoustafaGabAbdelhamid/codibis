import type { Finding } from "../types";

const WORDS = { source: "comes in", flows: "is passed on", sink: "does damage" } as const;

/** The attack path as one connected line. Each step jumps to its line in the editor. */
export function Trace({ finding, onStep }: { finding: Finding; onStep: (line: number) => void }) {
  return (
    <ol className={`trace trace-${finding.severity.toLowerCase()}`}>
      {finding.path.map((step, index) => (
        <li key={index}>
          <button type="button" onClick={() => onStep(step.line)}>
            <span className="trace-word">{WORDS[step.label]}</span>
            <span className="trace-at">line {step.line}</span>
            <code>{step.code}</code>
            {step.note && <span className="trace-note">{step.note}</span>}
          </button>
        </li>
      ))}
    </ol>
  );
}
