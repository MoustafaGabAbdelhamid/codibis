import type { State, Totals } from "../state";
import type { CompareSummary, Finding } from "../types";
import { Ledger } from "./ScoreBadge";
import { Severity } from "./Severity";

interface Props {
  state: State;
  totals: Totals;
  comparison: CompareSummary | null;
  /** Problems in the open file, and how many of them have a fix that keeps the program as it is. */
  inFile: number;
  fixable: number;
  busy: boolean;
  onSelect: (id: string) => void;
  onFixAll: () => void;
  onDownload: () => void;
}

function worstOfEachKind(findings: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => !finding.suppressed && !seen.has(finding.rule_id) && seen.add(finding.rule_id)).slice(0, 3);
}

/** The panel on the right while no finding is selected: how bad it is and where to start. */
export function Overview({ state, totals, comparison, inFile, fixable, busy, onSelect, onFixAll, onDownload }: Props) {
  const { summary, score, grade } = totals;
  const top = worstOfEachKind(state.findings);
  return (
    <div className="overview">
      <h2>{summary.total === 0 ? "No problems found" : `${summary.total} ${summary.total === 1 ? "problem" : "problems"}`}</h2>
      {comparison && (
        <p className="progress">
          <strong>
            From {comparison.before.score} to {comparison.after.score} points
          </strong>
          {comparison.fixed} fixed, {comparison.remaining} still open, {comparison.new} new.{" "}
          <a href="#/report/compare">Open the before and after report</a>
        </p>
      )}
      <p className="big-score">
        <strong>{score}</strong>
        <span>out of 100, grade {grade}</span>
      </p>
      <Ledger totals={totals} />
      <p className="quiet">You start with 100 points. Each problem takes some away: Critical 25, High 15, Medium 8, Low 3.</p>

      {summary.total === 0 ? (
        <p>
          {state.rulesRun} rules ran. That does not prove the code is secure: data is followed inside one function at a time, and only the
          problems on the Rules page are checked.
        </p>
      ) : (
        <section>
          <h3>Fix these first</h3>
          <ul className="first">
            {top.map((finding) => (
              <li key={finding.id}>
                <button type="button" onClick={() => onSelect(finding.id)}>
                  <Severity level={finding.severity} />
                  <strong>{finding.name}</strong>
                  <span className="code quiet">
                    {finding.file}:{finding.line}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <div className="actions">
        {fixable > 0 && (
          <button type="button" className="primary" disabled={busy} onClick={onFixAll}>
            {busy ? "Checking the fixes…" : `Fix ${fixable} of ${inFile} in ${state.active?.split("/").at(-1) ?? "this file"}`}
          </button>
        )}
        <button type="button" onClick={onDownload}>
          Download {state.files.length > 1 ? "the files" : "the file"}
        </button>
      </div>
    </div>
  );
}
