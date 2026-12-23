import { useState } from "react";
import { api } from "../api";
import { baseline, type ScanRecord, type State } from "../state";

interface Props {
  state: State;
  compare: boolean;
  scanning: boolean;
  large: boolean;
  onScan: () => void;
}

function label(record: ScanRecord): string {
  const time = new Date(record.time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return `${record.project || "Scan"}, ${time}, ${record.score} points (${record.grade})`;
}

/** The stored report of the newest scan, or a comparison of two scans, inside a sandboxed frame. */
export function Report({ state, compare, scanning, large, onScan }: Props) {
  const latest = state.history.at(-1) ?? null;
  const suggested = baseline(state.history);
  const [chosen, setChosen] = useState<string | null>(null);
  const [tracked, setTracked] = useState(latest?.id);
  if (tracked !== latest?.id) {
    setTracked(latest?.id); // a new scan: go back to the suggested comparison
    setChosen(null);
  }

  if (latest === null) {
    return (
      <main className="message-page">
        <h1>No report yet</h1>
        <p>The report of your latest scan appears here. You can save it as HTML, JSON or SARIF.</p>
        {state.files.length > 0 ? (
          <button type="button" className="primary" disabled={scanning} onClick={onScan}>
            {scanning ? "Scanning…" : "Scan and make the report"}
          </button>
        ) : (
          <a className="button" href="#/scan">
            Choose code to scan
          </a>
        )}
      </main>
    );
  }

  const before = state.history.find((record) => record.id === chosen) ?? suggested;
  const comparing = compare && before !== null;
  const source = comparing ? api.compareUrl(before.id, latest.id) : api.reportUrl(latest.id, "html");
  return (
    <main className="report">
      <div className="report-bar">
        <div className="tabs" role="group" aria-label="Kind of report">
          <a href="#/report" aria-current={!comparing ? "page" : undefined}>
            Security report
          </a>
          {suggested && (
            <a href="#/report/compare" aria-current={comparing ? "page" : undefined}>
              Before and after
            </a>
          )}
        </div>
        {comparing && (
          <label>
            Compare with
            <select value={before.id} onChange={(event) => setChosen(event.target.value)}>
              {state.history.slice(0, -1).map((record) => (
                <option key={record.id} value={record.id}>
                  {label(record)}
                </option>
              ))}
            </select>
          </label>
        )}
        <span className="filter-space" />
        <a className="button" href={source} target="_blank" rel="noopener noreferrer">
          Open to print or save as PDF
        </a>
        {comparing ? (
          <a className="button" href={api.compareUrl(before.id, latest.id, true)}>
            HTML
          </a>
        ) : (
          (["html", "json", "sarif"] as const).map((format) => (
            <a key={format} className="button" href={api.reportUrl(latest.id, format, true)}>
              {format.toUpperCase()}
            </a>
          ))
        )}
      </div>
      {state.edited && (
        <p className="issues" role="status">
          The code was changed after this report was made.{" "}
          <button type="button" className="link" disabled={scanning} onClick={onScan}>
            Scan again to update it
          </button>
        </p>
      )}
      <iframe key={source} title={comparing ? "Before and after report" : "Security report"} src={large ? `${source}&large=true` : source} sandbox="allow-popups allow-popups-to-escape-sandbox" />
    </main>
  );
}
