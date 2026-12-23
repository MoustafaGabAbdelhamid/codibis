import { ledger } from "../lib/score";
import type { Totals } from "../state";

/** The points bar: what is left of 100 points, and which severity took the rest. */
export function Ledger({ totals }: { totals: Totals }) {
  return (
    <span className="ledger" role="img" aria-label={`${totals.score} of 100 points left`}>
      {totals.score > 0 && <span className="fill-clean" style={{ width: `${totals.score}%` }} />}
      {ledger(totals.summary).map((part) => (
        <span key={part.name} className={`fill-${part.name.toLowerCase()}`} style={{ width: `${part.width}%` }} />
      ))}
    </span>
  );
}

export function ScoreBadge({ totals }: { totals: Totals }) {
  return (
    <div className="score-badge" title="100 points, minus 25 for each Critical problem, 15 for High, 8 for Medium and 3 for Low">
      <span className="score-number">
        {totals.score}
        <small>/100</small>
      </span>
      <span className="score-side">
        <span className="score-grade">Grade {totals.grade}</span>
        <Ledger totals={totals} />
      </span>
    </div>
  );
}
