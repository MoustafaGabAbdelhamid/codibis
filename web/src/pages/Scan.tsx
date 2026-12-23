import { lazy, Suspense, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, type NamedFile } from "../api";
import { DiffView, type Proposal } from "../components/DiffView";
import type { Jump } from "../components/Editor";
import { FileTree } from "../components/FileTree";
import { FindingDetail } from "../components/FindingDetail";
import { FindingsTable } from "../components/FindingsTable";
import { Overview } from "../components/Overview";
import { Severity } from "../components/Severity";
import { ACCEPTED, droppedFiles, UNTITLED, uploadProblem } from "../lib/files";
import { download, makeZip } from "../lib/zip";
import { baseline, type Action, type State, type Totals } from "../state";
import type { CompareSummary, FileIssue, Finding, FixOutcome, Language, LanguageChoice, ScanResult } from "../types";

const Editor = lazy(() => import("../components/Editor").then((module) => ({ default: module.Editor })));

const LIVE_DELAY = 500;
const ISSUE_TITLES: Record<FileIssue["kind"], string> = {
  syntax: "Partial result",
  unsupported: "Skipped",
  encoding: "Encoding",
  too_large: "Too large",
  timeout: "Took too long",
  limit: "List shortened",
  internal: "Not analysed",
};

export interface Controls {
  language: LanguageChoice;
  live: boolean;
}

interface Props {
  state: State;
  totals: Totals;
  dispatch: (action: Action) => void;
  controls: Controls;
  dark: boolean;
  large: boolean;
  scanning: boolean;
  /** The page stays loaded while another page is shown, so the editor keeps its undo history. */
  visible: boolean;
  upload: (files: NamedFile[]) => void;
  report: (error: unknown) => void;
  say: (message: string) => void;
}

interface Pending {
  proposal: Proposal;
  path: string;
  code: string;
  result: ScanResult;
  done: string;
}

export function Scan(props: Props) {
  const { state, totals, dispatch, controls, visible, upload, report, say } = props;
  const [jump, setJump] = useState<Jump | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const [fixing, setFixing] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [comparison, setComparison] = useState<CompareSummary | null>(null);
  const picker = useRef<HTMLInputElement>(null);

  const open = useMemo(() => state.findings.filter((finding) => !finding.suppressed), [state.findings]);
  const active = state.files.find((file) => file.path === state.active) ?? null;
  const activeFindings = useMemo(() => open.filter((finding) => finding.file === state.active), [open, state.active]);
  const selected = open.find((finding) => finding.id === state.selected) ?? null;
  const shownFindings = useDeferredValue(open);

  const goTo = useCallback((line: number) => setJump((old) => ({ line, request: (old?.request ?? 0) + 1 })), []);
  const select = useCallback(
    (id: string) => {
      const finding = state.findings.find((item) => item.id === id);
      dispatch({ type: "selected", id });
      if (finding) goTo(finding.line);
    },
    [dispatch, goTo, state.findings],
  );

  // Live mode: wait until typing stops, then scan the open file. A newer request cancels the older one.
  const text = active?.text;
  const path = active?.path;
  const changed = active?.changed ?? false;
  const fileLanguage = active?.language ?? "python";
  useEffect(() => {
    if (!controls.live || !changed || path === undefined || text === undefined) return;
    const abort = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const result = await api.snippet(text, fileLanguage, path, abort.signal);
        if (!abort.signal.aborted) dispatch({ type: "rescanned", path, result });
      } catch (error) {
        if (!abort.signal.aborted) report(error);
      }
    }, LIVE_DELAY);
    return () => {
      clearTimeout(timer);
      abort.abort();
    };
  }, [controls.live, changed, path, text, fileLanguage, dispatch, report]);

  // F8 and Shift+F8 walk through the findings, as in VS Code.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "F8" || open.length === 0 || pending || !visible) return;
      event.preventDefault();
      const ordered = [...open].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
      const index = ordered.findIndex((finding) => finding.id === state.selected);
      const next = event.shiftKey ? (index <= 0 ? ordered.length - 1 : index - 1) : (index + 1) % ordered.length;
      const finding = ordered[next];
      if (finding) select(finding.id);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, state.selected, select, pending, visible]);

  // Files can be dropped anywhere on the page.
  useEffect(() => {
    let depth = 0;
    const carriesFiles = (event: DragEvent) => event.dataTransfer?.types.includes("Files") ?? false;
    const enter = (event: DragEvent) => {
      if (!carriesFiles(event)) return;
      event.preventDefault();
      depth += 1;
      setDragging(true);
    };
    const leave = () => {
      depth = Math.max(0, depth - 1);
      if (depth === 0) setDragging(false);
    };
    const over = (event: DragEvent) => {
      if (carriesFiles(event)) event.preventDefault();
    };
    const drop = async (event: DragEvent) => {
      if (!carriesFiles(event) || !event.dataTransfer) return;
      event.preventDefault();
      event.stopPropagation();
      depth = 0;
      setDragging(false);
      const files = await droppedFiles(event.dataTransfer);
      const problem = uploadProblem(files);
      if (problem) say(problem);
      else upload(files);
    };
    window.addEventListener("dragenter", enter);
    window.addEventListener("dragleave", leave);
    window.addEventListener("dragover", over);
    window.addEventListener("drop", drop, true);
    return () => {
      window.removeEventListener("dragenter", enter);
      window.removeEventListener("dragleave", leave);
      window.removeEventListener("dragover", over);
      window.removeEventListener("drop", drop, true);
    };
  }, [upload, say]);

  // After a second scan of a project, show what has changed since the first one.
  const first = baseline(state.history)?.id;
  const latest = state.history.at(-1)?.id;
  useEffect(() => {
    setComparison(null);
    if (!first || !latest) return;
    let current = true;
    api.compare(first, latest).then((summary) => current && setComparison(summary), () => undefined);
    return () => {
      current = false;
    };
  }, [first, latest]);

  const fix = async (finding: Finding) => {
    const file = state.files.find((item) => item.path === finding.file);
    if (!file || fixing) return;
    setFixing(true);
    try {
      const outcome: FixOutcome = await api.fix(finding.id, file.text, file.language, file.path);
      if (outcome.status !== "verified") {
        say(outcome.message);
        if (outcome.status === "not_found") dispatch({ type: "rescanned", path: file.path, result: outcome.result });
        return;
      }
      setPending({
        path: file.path,
        code: outcome.code,
        result: outcome.result,
        done: `Fixed: ${finding.name} in ${file.path}.`,
        proposal: {
          title: `Fix ${finding.name}`,
          explanation: "Checked: the new file was scanned again. This problem is gone and no new problem appeared.",
          diff: outcome.diff,
          note: outcome.note,
          warning: outcome.warning,
          accept: "Apply the fix",
        },
      });
    } catch (error) {
      report(error);
    } finally {
      setFixing(false);
    }
  };

  const fixAll = async () => {
    if (!active || fixing) return;
    setFixing(true);
    try {
      const { code, diff, outcomes, result } = await api.fixAll(active.text, active.language, active.path);
      const verified = outcomes.filter((outcome) => outcome.status === "verified");
      if (verified.length === 0) {
        say("No fix could be verified for this file. Follow the written advice.");
        return;
      }
      const left = result.findings.filter((finding) => !finding.suppressed).length;
      setPending({
        path: active.path,
        code,
        result,
        done: `${verified.length} fixes applied to ${active.path}.`,
        proposal: {
          title: `Fix ${verified.length} ${verified.length === 1 ? "problem" : "problems"} in ${active.path}`,
          explanation: `Checked: every change got its own scan. ${stillOpen(left)}`,
          diff,
          note: [...new Set(verified.map((outcome) => outcome.note).filter(Boolean))].join(" "),
          warning: "",
          accept: "Apply all fixes",
        },
      });
    } catch (error) {
      report(error);
    } finally {
      setFixing(false);
    }
  };

  const accept = () => {
    if (!pending) return;
    dispatch({ type: "fixed", path: pending.path, code: pending.code, result: pending.result });
    say(pending.done);
    setPending(null);
  };

  const close = () => {
    if (state.edited && !confirm("Close the files? Your changes are not saved anywhere else.")) return;
    dispatch({ type: "closed" });
  };

  const save = () => {
    const [only] = state.files;
    if (state.files.length === 1 && only) download(only.path.split("/").at(-1) ?? "code.py", new Blob([only.text]));
    else download(`${state.project || "project"}.zip`, makeZip(state.files));
  };

  const hiddenInput = (
    <input
      ref={picker}
      type="file"
      multiple
      hidden
      accept={ACCEPTED}
      onChange={(event) => {
        const files = [...(event.target.files ?? [])].map((file) => ({ name: file.name, content: file }));
        event.target.value = "";
        const problem = uploadProblem(files);
        if (problem) say(problem);
        else upload(files);
      }}
    />
  );

  if (state.files.length === 0) {
    const demo = async () => {
      try {
        const response = await fetch("/demo/corner-shop.zip");
        upload([{ name: "corner-shop.zip", content: await response.blob() }]);
      } catch {
        report(new ApiError("The demo project could not be loaded.", 0));
      }
    };
    const start = (language: Language) => {
      dispatch({ type: "started", path: UNTITLED[language], language });
    };
    return (
      <main className="start">
        <div className="start-text">
          <h1>Find the security problems in your code, and see how to fix them.</h1>
          <p>
            Give Codibis Python, C or JavaScript files. It follows data from where it enters to where it can do damage, explains each problem, and
            offers a fix that it has checked.
          </p>
          <div className="actions">
            <button type="button" className="primary" disabled={props.scanning} onClick={() => picker.current?.click()}>
              {props.scanning ? "Scanning…" : "Choose files"}
            </button>
            <button type="button" disabled={props.scanning} onClick={demo}>
              Open the demo project
            </button>
          </div>
          <p>
            Or write{" "}
            <button type="button" className="link" aria-label="Write Python" onClick={() => start("python")}>
              Python
            </button>
            ,{" "}
            <button type="button" className="link" aria-label="Write C" onClick={() => start("c")}>
              C
            </button>{" "}
            or{" "}
            <button type="button" className="link" aria-label="Write JavaScript" onClick={() => start("javascript")}>
              JavaScript
            </button>{" "}
            here, or drop files, a folder or a .zip on this page.
          </p>
          <p className="quiet">Code is only read, never run, and never saved to disk.</p>
          <Issues issues={state.issues} />
        </div>
        <Specimen />
        {hiddenInput}
        {dragging && <Drop />}
      </main>
    );
  }

  return (
    <main className="workspace">
      <FileTree files={state.files} findings={open} active={state.active} onOpen={(target) => dispatch({ type: "opened", path: target })} onClose={close} />
      <div className="centre">
        <Issues issues={state.issues.filter((issue) => issue.kind === "unsupported" || issue.file === state.active || issue.kind !== "syntax")} />
        <div className="editor-box">
          <Suspense fallback={<p className="none">Loading the editor…</p>}>
            {active && (
              <Editor
                files={state.files}
                active={active.path}
                findings={activeFindings}
                selected={selected}
                dark={props.dark}
                large={props.large}
                jump={jump}
                onEdit={(target, value) => dispatch({ type: "edited", path: target, text: value })}
                onSelect={select}
                onFix={fix}
              />
            )}
          </Suspense>
        </div>
        <FindingsTable findings={shownFindings} totals={totals} selected={state.selected} scanned={state.scanned} onSelect={select} />
      </div>
      <aside className="panel" aria-label="Details">
        {!state.scanned ? (
          <div className="overview">
            <h2>Nothing scanned yet</h2>
            <p>{controls.live ? "Start typing. The code is scanned when you pause." : "Press Scan when you are ready."}</p>
          </div>
        ) : selected ? (
          <FindingDetail
            key={selected.rule_id + selected.file}
            finding={selected}
            fixing={fixing}
            onFix={fix}
            onStep={(line) => {
              dispatch({ type: "opened", path: selected.file });
              goTo(line);
            }}
            onClose={() => dispatch({ type: "selected", id: null })}
          />
        ) : (
          <Overview
            state={state}
            totals={totals}
            comparison={comparison}
            inFile={activeFindings.length}
            fixable={activeFindings.filter((finding) => finding.autofix.available && !finding.autofix.warning).length}
            busy={fixing}
            onSelect={select}
            onFixAll={fixAll}
            onDownload={save}
          />
        )}
      </aside>
      {hiddenInput}
      {dragging && <Drop />}
      {pending && <DiffView proposal={pending.proposal} onAccept={accept} onCancel={() => setPending(null)} />}
    </main>
  );
}

function stillOpen(count: number): string {
  if (count === 0) return "Nothing is left to fix in this file.";
  return count === 1 ? "1 problem is left for you to decide." : `${count} problems are left for you to decide.`;
}

function Issues({ issues }: { issues: FileIssue[] }) {
  if (issues.length === 0) return null;
  const skipped = issues.filter((issue) => issue.kind === "unsupported");
  const others = issues.filter((issue) => issue.kind !== "unsupported");
  return (
    <div className="issues" role="status">
      {others.slice(0, 4).map((issue) => (
        <p key={issue.file + issue.kind + issue.message}>
          <b>{ISSUE_TITLES[issue.kind]}:</b> {issue.file && <span className="code">{issue.file}</span>} {issue.message}
        </p>
      ))}
      {skipped.length > 0 && (
        <p>
          <b>Not scanned:</b> {skipped.slice(0, 3).map((issue) => issue.file).join(", ")}
          {skipped.length > 3 && ` and ${skipped.length - 3} more`}. Codibis reads only Python, C and JavaScript files.
        </p>
      )}
    </div>
  );
}

const EXAMPLE = ['uid = request.args["id"]', 'query = "SELECT * FROM users WHERE id=" + uid', "cursor.execute(query)"];

/** One real problem, small enough to read at a glance. */
function Specimen() {
  return (
    <figure className="specimen">
      <div className="specimen-code">
        {EXAMPLE.map((code, index) => (
          <div className="specimen-line" key={code}>
            <i>{index + 8}</i>
            <b />
            <pre>{code}</pre>
          </div>
        ))}
      </div>
      <figcaption className="specimen-note">
        <Severity level="Critical" /> SQL Injection. What the visitor sends on line 8 becomes part of the command that the database runs on line 10.
      </figcaption>
      <div className="specimen-code specimen-fixed">
        <div className="specimen-line">
          <i>10</i>
          <span />
          <pre>{'cursor.execute("SELECT * FROM users WHERE id=?", (uid,))'}</pre>
        </div>
      </div>
      <figcaption className="specimen-note">The fix, checked with a second scan.</figcaption>
    </figure>
  );
}

function Drop() {
  return (
    <div className="drop" aria-hidden="true">
      <p>Drop to scan</p>
    </div>
  );
}
