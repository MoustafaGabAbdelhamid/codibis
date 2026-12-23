import { useMemo, useState } from "react";
import type { Totals } from "../state";
import { CONFIDENCES, SEVERITIES, type Confidence, type Finding, type Severity as Level } from "../types";
import { Severity } from "./Severity";

type Column = "severity" | "name" | "file" | "line" | "confidence";

interface Props {
  findings: Finding[];
  totals: Totals;
  selected: string | null;
  /** False until the first scan, when "nothing found" would be a false promise. */
  scanned: boolean;
  onSelect: (id: string) => void;
}

const HEADINGS: { key: Column; title: string }[] = [
  { key: "severity", title: "Severity" },
  { key: "name", title: "Problem" },
  { key: "file", title: "File" },
  { key: "line", title: "Line" },
  { key: "confidence", title: "Confidence" },
];
const MAX_ROWS = 400;

function compare(a: Finding, b: Finding, column: Column): number {
  switch (column) {
    case "severity":
      return SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);
    case "confidence":
      return CONFIDENCES.indexOf(a.confidence) - CONFIDENCES.indexOf(b.confidence);
    case "line":
      return a.line - b.line;
    default:
      return a[column].localeCompare(b[column]);
  }
}

export function FindingsTable({ findings, totals, selected, scanned, onSelect }: Props) {
  const [hidden, setHidden] = useState<ReadonlySet<Level>>(new Set());
  const [rule, setRule] = useState("");
  const [file, setFile] = useState("");
  const [confidence, setConfidence] = useState<Confidence | "">("");
  const [sort, setSort] = useState<{ column: Column; down: boolean }>({ column: "severity", down: false });

  const rules = useMemo(() => [...new Map(findings.map((f) => [f.rule_id, f.name]))].sort((a, b) => a[1].localeCompare(b[1])), [findings]);
  const files = useMemo(() => [...new Set(findings.map((f) => f.file))].sort(), [findings]);
  const rows = useMemo(() => {
    const kept = findings.filter(
      (f) =>
        !hidden.has(f.severity) && (!rule || f.rule_id === rule) && (!file || f.file === file) && (!confidence || f.confidence === confidence),
    );
    const direction = sort.down ? -1 : 1;
    return kept.sort(
      (a, b) =>
        direction * compare(a, b, sort.column) || compare(a, b, "severity") || compare(a, b, "confidence") || a.file.localeCompare(b.file) || a.line - b.line,
    );
  }, [findings, hidden, rule, file, confidence, sort]);

  const toggle = (level: Level) => {
    const next = new Set(hidden);
    if (!next.delete(level)) next.add(level);
    setHidden(next);
  };
  const reset = () => {
    setHidden(new Set());
    setRule("");
    setFile("");
    setConfidence("");
  };

  if (scanned && findings.length === 0) {
    return (
      <section className="findings" aria-label="Problems">
        <p className="none">No problems in these files.</p>
      </section>
    );
  }
  return (
    <section className="findings" aria-label="Problems">
      <div className="filters">
        {SEVERITIES.map((level) => (
          <button key={level} type="button" className="chip" aria-pressed={!hidden.has(level)} onClick={() => toggle(level)}>
            <span className={`dot fill-${level.toLowerCase()}`} aria-hidden="true" />
            <b>{totals.summary[level]}</b> {level}
          </button>
        ))}
        <span className="filter-space" />
        <select aria-label="Filter by problem" value={rule} onChange={(event) => setRule(event.target.value)}>
          <option value="">Problem</option>
          {rules.map(([id, name]) => (
            <option key={id} value={id}>
              {name}
              {id.startsWith("C-") ? " (C)" : ""}
            </option>
          ))}
        </select>
        {files.length > 1 && (
          <select aria-label="Filter by file" value={file} onChange={(event) => setFile(event.target.value)}>
            <option value="">File</option>
            {files.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </select>
        )}
        <select aria-label="Filter by confidence" value={confidence} onChange={(event) => setConfidence(event.target.value as Confidence | "")}>
          <option value="">Confidence</option>
          {CONFIDENCES.map((level) => (
            <option key={level} value={level}>
              {level}
            </option>
          ))}
        </select>
      </div>

      <div className="rows">
        <table>
          <thead>
            <tr>
              {HEADINGS.map(({ key, title }) => (
                <th key={key} aria-sort={sort.column === key ? (sort.down ? "descending" : "ascending") : undefined}>
                  <button type="button" onClick={() => setSort({ column: key, down: sort.column === key && !sort.down })}>
                    {title}
                    <span aria-hidden="true">{sort.column === key ? (sort.down ? " ↓" : " ↑") : ""}</span>
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, MAX_ROWS).map((finding) => (
              <tr key={finding.id} className={finding.id === selected ? "on" : undefined} onClick={() => onSelect(finding.id)}>
                <td>
                  <Severity level={finding.severity} />
                </td>
                <td>
                  <button type="button" className="row-button" aria-current={finding.id === selected ? "true" : undefined}>
                    {finding.name}
                  </button>
                  <span className="quiet"> {finding.cwe}</span>
                </td>
                <td className="code">{finding.file}</td>
                <td className="number">{finding.line}</td>
                <td>{finding.confidence.toLowerCase()}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && (
          <p className="none">
            {scanned ? "No problem matches these filters." : "Nothing scanned yet."}{" "}
            {findings.length > 0 && (
              <button type="button" className="link" onClick={reset}>
                Clear filters
              </button>
            )}
          </p>
        )}
        {rows.length > MAX_ROWS && <p className="none">Only the first {MAX_ROWS} rows are shown. Use the filters to see the rest.</p>}
      </div>
    </section>
  );
}
