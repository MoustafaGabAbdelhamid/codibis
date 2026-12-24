import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import { api, ApiError, type NamedFile } from "./api";
import { ScoreBadge } from "./components/ScoreBadge";
import { ACCEPTED, uploadProblem } from "./lib/files";
import { Report } from "./pages/Report";
import { Rules } from "./pages/Rules";
import { Scan, type Controls } from "./pages/Scan";
import { EMPTY, reduce, totals } from "./state";
import type { LanguageChoice } from "./types";

const PAGES = [
  ["scan", "Scan"],
  ["report", "Report"],
  ["rules", "Rules"],
] as const;
const RETRY = 4000;

function useRoute(): string {
  const [route, setRoute] = useState(() => location.hash.slice(2) || "scan");
  useEffect(() => {
    const update = () => setRoute(location.hash.slice(2) || "scan");
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return route;
}

function useSetting(key: string, initial: () => boolean): [boolean, () => void] {
  const [value, setValue] = useState(() => {
    const saved = localStorage.getItem(key);
    return saved === null ? initial() : saved === "1";
  });
  const toggle = useCallback(() => {
    setValue((old) => {
      localStorage.setItem(key, old ? "0" : "1");
      return !old;
    });
  }, [key]);
  return [value, toggle];
}

export function App() {
  const route = useRoute();
  const page = route.split("/")[0];
  const [state, dispatch] = useReducer(reduce, EMPTY);
  const [controls, setControls] = useState<Controls>({ language: "auto", live: true });
  const [scanning, setScanning] = useState(false);
  const [offline, setOffline] = useState(false);
  const [message, setMessage] = useState<{ text: string; key: number } | null>(null);
  const [dark, toggleDark] = useSetting("codibis.dark", () => matchMedia("(prefers-color-scheme: dark)").matches);
  const [large, toggleLarge] = useSetting("codibis.large", () => false);
  const picker = useRef<HTMLInputElement>(null);
  const overall = useMemo(() => totals(state.findings), [state.findings]);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    document.documentElement.dataset.size = large ? "large" : "normal";
  }, [dark, large]);

  const say = useCallback((text: string) => setMessage((old) => ({ text, key: (old?.key ?? 0) + 1 })), []);
  const report = useCallback(
    (error: unknown) => {
      if (error instanceof ApiError && error.offline) setOffline(true);
      else say(error instanceof Error ? error.message : "Something went wrong.");
    },
    [say],
  );

  useEffect(() => {
    if (message === null) return;
    const timer = setTimeout(() => setMessage(null), 6000);
    return () => clearTimeout(timer);
  }, [message]);

  // Notice a missing backend at the start, and notice when it is back.
  useEffect(() => {
    if (!offline) {
      api.health().catch(report);
      return;
    }
    const timer = setInterval(() => {
      api.health().then(
        () => {
          setOffline(false);
          say("The backend is back.");
        },
        () => undefined,
      );
    }, RETRY);
    return () => clearInterval(timer);
  }, [offline, report, say]);

  const run = useCallback(
    async (files: NamedFile[], language: LanguageChoice, project: string, keepPlace: boolean) => {
      setScanning(true);
      setMessage(null); // what it said was about the code before
      try {
        const result = await api.analyze(files, language, project);
        dispatch({ type: "scanned", result, time: Date.now(), keepPlace });
        if (result.files_scanned === 0) say("None of these files could be scanned. Only Python (.py), C (.c, .h) and JavaScript (.js, .mjs, .cjs, .jsx) are supported.");
      } catch (error) {
        report(error);
      } finally {
        setScanning(false);
      }
    },
    [report, say],
  );

  const upload = useCallback(
    (files: NamedFile[]) => {
      if (state.edited && !confirm("Replace the code in the editor? Your changes are not saved anywhere else.")) return;
      location.hash = "#/scan";
      void run(files, controls.language, "", false);
    },
    [controls.language, run, state.edited],
  );

  const scanAgain = useCallback(() => {
    const files = state.files.map((file) => ({ name: file.path, content: new Blob([file.text]) }));
    if (files.length > 0) void run(files, "auto", state.project, true);
  }, [run, state.files, state.project]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        event.stopPropagation();
        scanAgain();
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [scanAgain]);

  const working = state.files.length > 0;
  return (
    <div className="app">
      <header className="bar">
        <a className="brand" href="#/scan">
          <img src="/icon.svg" alt="" width="28" height="28" />
          Codibis
        </a>
        <nav aria-label="Pages">
          {PAGES.map(([key, title]) => (
            <a key={key} href={`#/${key}`} aria-current={page === key ? "page" : undefined}>
              {title}
            </a>
          ))}
        </nav>
        {page === "scan" && working && (
          <div className="controls">
            <button type="button" disabled={scanning} onClick={() => picker.current?.click()}>
              Upload
            </button>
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
            <select
              aria-label="Language"
              value={controls.language}
              onChange={(event) => setControls({ ...controls, language: event.target.value as LanguageChoice })}
            >
              <option value="auto">Auto language</option>
              <option value="python">Python</option>
              <option value="c">C</option>
              <option value="javascript">JavaScript</option>
            </select>
            <button type="button" className="primary" disabled={scanning} aria-busy={scanning} onClick={scanAgain} title="Ctrl+Enter">
              {scanning && <span className="spinner" aria-hidden="true" />}
              {scanning ? "Scanning" : "Scan"}
            </button>
            <label className="switch">
              <input type="checkbox" role="switch" checked={controls.live} onChange={() => setControls({ ...controls, live: !controls.live })} />
              Scan while typing
            </label>
          </div>
        )}
        <span className="bar-space" />
        {state.scanned && working && <ScoreBadge totals={overall} />}
        <button type="button" className="ghost" aria-pressed={large} onClick={toggleLarge} title="Larger text for a projector">
          Large text
        </button>
        <button type="button" className="ghost" onClick={toggleDark}>
          {dark ? "Light" : "Dark"}
        </button>
      </header>

      {offline && (
        <p className="offline" role="alert">
          <b>The backend is not running.</b> Start it with <code>sca serve</code>. This page connects again by itself, and your code stays here.
        </p>
      )}

      {page === "report" && <Report state={state} compare={route === "report/compare"} scanning={scanning} large={large} onScan={scanAgain} />}
      {page === "rules" && <Rules report={report} />}
      <div className="page" hidden={page === "report" || page === "rules"}>
        <Scan
          state={state}
          totals={overall}
          dispatch={dispatch}
          controls={controls}
          dark={dark}
          large={large}
          scanning={scanning}
          visible={page !== "report" && page !== "rules"}
          upload={upload}
          report={report}
          say={say}
        />
      </div>

      <div className="toasts" role="status" aria-live="polite">
        {message && (
          <p key={message.key} className="toast">
            {message.text}
          </p>
        )}
      </div>
    </div>
  );
}
