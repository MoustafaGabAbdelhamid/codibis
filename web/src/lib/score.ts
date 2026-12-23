/** Same formula as engine/scoring.py, for live mode, where only one file is scanned again. */

import { SEVERITIES, type Finding, type Grade, type Severity, type Summary } from "../types";

export const PENALTY: Record<Severity, number> = { Critical: 25, High: 15, Medium: 8, Low: 3 };

const GRADES: readonly [number, Grade][] = [
  [90, "A"],
  [75, "B"],
  [60, "C"],
  [40, "D"],
  [0, "F"],
];

export function gradeOf(score: number): Grade {
  return GRADES.find(([minimum]) => score >= minimum)?.[1] ?? "F";
}

export function summarise(findings: readonly Finding[]): Summary {
  const summary: Summary = { Critical: 0, High: 0, Medium: 0, Low: 0, total: 0, suppressed: 0 };
  for (const finding of findings) {
    if (finding.suppressed) {
      summary.suppressed += 1;
    } else {
      summary[finding.severity] += 1;
      summary.total += 1;
    }
  }
  return summary;
}

export function scoreOf(summary: Summary): number {
  return Math.max(0, 100 - lostPoints(summary));
}

export function lostPoints(summary: Summary): number {
  return SEVERITIES.reduce((sum, name) => sum + summary[name] * PENALTY[name], 0);
}

/** How the 100 points were used: widths in percent for the points bar. */
export function ledger(summary: Summary): { name: Severity; width: number }[] {
  const lost = lostPoints(summary);
  const scale = lost > 100 ? 100 / lost : 1;
  return SEVERITIES.filter((name) => summary[name] > 0).map((name) => ({ name, width: summary[name] * PENALTY[name] * scale }));
}
