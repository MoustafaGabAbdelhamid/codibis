import type { Finding } from "../types";
import { Severity } from "./Severity";
import { Trace } from "./Trace";

interface Props {
  finding: Finding;
  fixing: boolean;
  onFix: (finding: Finding) => void;
  onStep: (line: number) => void;
  onClose: () => void;
}

function OwaspLink({ category }: { category: string }) {
  const page = category.slice(0, 3) + "_2025-" + category.slice(9).replaceAll(" ", "_");
  return (
    <a href={`https://top10.owasp.org/2025/${page}/`} target="_blank" rel="noopener noreferrer">
      OWASP {category}
    </a>
  );
}

/** Explain, show, fix: everything a developer needs to understand one problem. */
export function FindingDetail({ finding, fixing, onFix, onStep, onClose }: Props) {
  const own = finding.autofix.after !== "";
  const number = finding.cwe.replace("CWE-", "");
  return (
    <article className="detail" aria-label="Selected problem">
      <header>
        <div className="detail-top">
          <Severity level={finding.severity} />
          <span className="quiet">Confidence: {finding.confidence.toLowerCase()}</span>
          <button type="button" className="ghost close" onClick={onClose}>
            All problems
          </button>
        </div>
        <h2>{finding.name}</h2>
        <p className="links">
          <button type="button" className="link code" onClick={() => onStep(finding.line)}>
            {finding.file}:{finding.line}
          </button>
          <a href={`https://cwe.mitre.org/data/definitions/${number}.html`} target="_blank" rel="noopener noreferrer">
            {finding.cwe}
          </a>
          <OwaspLink category={finding.owasp} />
        </p>
      </header>

      <p className="message">{finding.message}</p>

      {finding.path.length > 1 && (
        <section>
          <h3>Attack path</h3>
          <Trace finding={finding} onStep={onStep} />
        </section>
      )}

      <section className="remedy">
        <h3>How to fix it</h3>
        <p>{finding.fix}</p>
        <div className="pair">
          <figure>
            <figcaption>{own ? "Your code" : "Vulnerable example"}</figcaption>
            <pre>{finding.vulnerable_example}</pre>
          </figure>
          <figure className="after">
            <figcaption>{own ? "Your code, fixed" : "Secure example"}</figcaption>
            <pre>{finding.fixed_example}</pre>
          </figure>
        </div>
        {finding.autofix.note && <p className="quiet">{finding.autofix.note}</p>}
        {finding.autofix.warning && (
          <p className="caution">
            <b>This fix changes what your program accepts.</b> {finding.autofix.warning}
          </p>
        )}
      </section>

      <section>
        <h3>Why it is dangerous</h3>
        <p>{finding.explanation}</p>
        <p>{finding.exploit}</p>
        <p>{finding.impact}</p>
      </section>

      <section>
        <h3>Why this rating</h3>
        <dl className="rating">
          <dt>{finding.severity}</dt>
          <dd>{finding.severity_reason}</dd>
          <dt>Confidence: {finding.confidence.toLowerCase()}</dt>
          <dd>{finding.confidence_reason}</dd>
          {finding.owasp_note && (
            <>
              <dt>{finding.owasp}</dt>
              <dd>{finding.owasp_note}</dd>
            </>
          )}
        </dl>
      </section>

      <section>
        <h3>Read more</h3>
        <ul className="references">
          {finding.references.map((link) => (
            <li key={link}>
              <a href={link} target="_blank" rel="noopener noreferrer">
                {link.replace("https://", "")}
              </a>
            </li>
          ))}
        </ul>
      </section>

      {finding.autofix.available && (
        <footer>
          <button type="button" className="primary fix" disabled={fixing} onClick={() => onFix(finding)}>
            {fixing ? "Checking the fix…" : "Fix it"}
          </button>
        </footer>
      )}
    </article>
  );
}
