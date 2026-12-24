import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { Severity } from "../components/Severity";
import type { Language, Rule, RuleCatalogue } from "../types";

const NAMES: Record<Language, string> = { python: "Python", c: "C", javascript: "JavaScript" };

function matches(rule: Rule, words: readonly string[]): boolean {
  const text = [rule.id, rule.name, rule.severity, rule.explanation, rule.owasp.name, ...rule.cwe.map((cwe) => cwe.id)].join(" ").toLowerCase();
  return words.every((word) => text.includes(word));
}

/** All rules with their explanation and examples. Also useful to learn from. */
export function Rules({ report }: { report: (error: unknown) => void }) {
  const [catalogue, setCatalogue] = useState<RuleCatalogue | null>(null);
  const [query, setQuery] = useState("");
  const [language, setLanguage] = useState<Language | "">("");

  useEffect(() => {
    api.rules().then(setCatalogue, report);
  }, [report]);

  const shown = useMemo(() => {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    return (catalogue?.rules ?? []).filter((rule) => (!language || rule.languages.includes(language)) && matches(rule, words));
  }, [catalogue, query, language]);
  const main = shown.filter((rule) => !rule.hardening);
  const notes = shown.filter((rule) => rule.hardening);

  if (catalogue === null) {
    return (
      <main className="message-page">
        <p role="status">Loading the rules…</p>
      </main>
    );
  }
  return (
    <main className="rules">
      <header>
        <h1>Rules</h1>
        <p>
          Codibis has {catalogue.rules.length} rules: {catalogue.rules.filter((rule) => !rule.hardening).length} main rules and{" "}
          {catalogue.rules.filter((rule) => rule.hardening).length} hardening notes. Open one to see why it matters and what the secure version
          looks like.
        </p>
        <div className="rule-search">
          <input type="search" aria-label="Search the rules" placeholder="Search by name, CWE or word" value={query} onChange={(event) => setQuery(event.target.value)} />
          <select aria-label="Language" value={language} onChange={(event) => setLanguage(event.target.value as Language | "")}>
            <option value="">All languages</option>
            <option value="python">Python</option>
            <option value="c">C</option>
            <option value="javascript">JavaScript</option>
          </select>
        </div>
      </header>
      {shown.length === 0 && <p>No rule matches. Try another word, for example "injection" or "CWE-22".</p>}
      {main.map((rule) => (
        <RuleCard key={rule.id} rule={rule} />
      ))}
      {notes.length > 0 && <h2>Hardening notes</h2>}
      {notes.length > 0 && <p className="quiet">Small settings that are worth fixing. They all have low severity.</p>}
      {notes.map((rule) => (
        <RuleCard key={rule.id} rule={rule} />
      ))}
      <h2>How problems are rated</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Meaning</th>
            <th className="number">Points</th>
          </tr>
        </thead>
        <tbody>
          {catalogue.severity_scale.map((row) => (
            <tr key={row.name}>
              <td>
                <Severity level={row.name} />
              </td>
              <td>{row.meaning}</td>
              <td className="number">{row.points}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="quiet">Score: {catalogue.formula}.</p>
      <table>
        <thead>
          <tr>
            <th>Confidence</th>
            <th>Meaning</th>
          </tr>
        </thead>
        <tbody>
          {catalogue.confidence_scale.map((row) => (
            <tr key={row.name}>
              <td>
                <b>{row.name}</b>
              </td>
              <td>{row.meaning}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}

function RuleCard({ rule }: { rule: Rule }) {
  return (
    <details className="rule">
      <summary>
        <span className="rule-name">{rule.name}</span>
        <Severity level={rule.severity} />
        <span className="quiet">{rule.languages.map((item) => NAMES[item]).join(", ")}</span>
        <span className="quiet">{rule.cwe.map((cwe) => cwe.id).join(", ")}</span>
        <span className="quiet code">{rule.id}</span>
      </summary>
      <div className="rule-body">
        <p>{rule.explanation}</p>
        <dl className="rating">
          <dt>Example attack</dt>
          <dd>{rule.exploit}</dd>
          <dt>Impact</dt>
          <dd>{rule.impact}</dd>
          <dt>How to fix it</dt>
          <dd>{rule.fix}</dd>
          <dt>Why {rule.severity}</dt>
          <dd>{rule.severity_reason}</dd>
          <dt>Automatic fix</dt>
          <dd>{rule.autofix ? `Yes, for problems with high confidence. ${rule.autofix_note}` : "No. The change depends on what the program should do."}</dd>
          <dt>Category</dt>
          <dd>
            <a href={rule.owasp.url} target="_blank" rel="noopener noreferrer">
              OWASP {rule.owasp.name}
            </a>
            {rule.owasp.note && ` ${rule.owasp.note}`}
          </dd>
        </dl>
        {rule.examples.map((example) => (
          <div className="pair" key={example.language}>
            <figure>
              <figcaption>Vulnerable {rule.examples.length > 1 ? NAMES[example.language] : ""}</figcaption>
              <pre>{example.vulnerable}</pre>
            </figure>
            <figure className="after">
              <figcaption>Secure {rule.examples.length > 1 ? NAMES[example.language] : ""}</figcaption>
              <pre>{example.fixed}</pre>
            </figure>
          </div>
        ))}
        <ul className="references">
          {rule.references.map((link) => (
            <li key={link}>
              <a href={link} target="_blank" rel="noopener noreferrer">
                {link.replace("https://", "")}
              </a>
            </li>
          ))}
        </ul>
      </div>
    </details>
  );
}
