import { useEffect, useRef } from "react";
import { findingDecorations, rangeOf, traceDecorations } from "../lib/decorations";
import { EDITOR_LANGUAGE, monaco } from "../lib/monaco";
import type { SourceFile } from "../state";
import type { Finding } from "../types";

export interface Jump {
  line: number;
  /** Changes with every request, so the same line can be asked for twice. */
  request: number;
}

interface Props {
  files: SourceFile[];
  active: string;
  findings: Finding[];
  selected: Finding | null;
  dark: boolean;
  large: boolean;
  jump: Jump | null;
  onEdit: (path: string, text: string) => void;
  onSelect: (id: string) => void;
  onFix: (finding: Finding) => void;
}

/** The code editor. One Monaco instance; every file keeps its own model and undo history. */
export function Editor(props: Props) {
  const host = useRef<HTMLDivElement>(null);
  const editor = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const models = useRef(new Map<string, { model: monaco.editor.ITextModel; revision: number }>());
  const marks = useRef<monaco.editor.IEditorDecorationsCollection | null>(null);
  const trace = useRef<monaco.editor.IEditorDecorationsCollection | null>(null);
  /** True while this component itself writes into a model, so the change is not taken for typing. */
  const syncing = useRef(false);
  const latest = useRef(props);
  latest.current = props;

  useEffect(() => {
    const instance = monaco.editor.create(host.current!, {
      model: null,
      ariaLabel: "Source code",
      automaticLayout: true,
      glyphMargin: true,
      lineDecorationsWidth: 22,
      fontFamily: '"Atkinson Hyperlegible Mono Variable", "Cascadia Mono", Consolas, monospace',
      minimap: { enabled: false },
      scrollBeyondLastLine: false,
      padding: { top: 12, bottom: 32 },
      scrollbar: { horizontalScrollbarSize: 8, verticalScrollbarSize: 10, useShadows: false },
      renderLineHighlight: "line",
      overviewRulerBorder: false,
      fixedOverflowWidgets: true,
      hover: { delay: 200 },
      stickyScroll: { enabled: false },
      wordBasedSuggestions: "off",
      quickSuggestions: false,
    });
    editor.current = instance;
    marks.current = instance.createDecorationsCollection();
    trace.current = instance.createDecorationsCollection();

    const findingAt = (position: monaco.Position | null) => {
      const model = instance.getModel();
      if (!position || !model) return undefined;
      const here = latest.current.findings.filter((finding) => finding.line === position.lineNumber);
      return here.find((finding) => rangeOf(model, finding).containsPosition(position)) ?? here[0];
    };
    instance.onMouseDown((event) => {
      const { type, position } = event.target;
      const onGlyph = type === monaco.editor.MouseTargetType.GUTTER_GLYPH_MARGIN;
      const model = instance.getModel();
      if (!position || !model) return;
      const finding = findingAt(position);
      if (finding && (onGlyph || rangeOf(model, finding).containsPosition(position))) latest.current.onSelect(finding.id);
    });
    instance.onDidChangeModelContent(() => {
      if (syncing.current) return;
      const model = instance.getModel();
      const path = [...models.current].find(([, entry]) => entry.model === model)?.[0];
      if (model && path !== undefined) latest.current.onEdit(path, model.getValue());
    });
    instance.addAction({
      id: "codibis.fix",
      label: "Codibis: fix this problem",
      contextMenuGroupId: "navigation",
      keybindings: [monaco.KeyMod.CtrlCmd | monaco.KeyCode.Period],
      run: () => {
        const finding = findingAt(instance.getPosition());
        if (finding) latest.current.onFix(finding);
      },
    });
    const owned = models.current;
    return () => {
      instance.dispose();
      owned.forEach(({ model }) => model.dispose());
      owned.clear();
    };
  }, []);

  // Keep one model per file and copy outside changes, such as an applied fix, into it.
  // The revision tells them apart from typing, so a fast keystroke can never be overwritten.
  useEffect(() => {
    const known = models.current;
    for (const [path, { model }] of known) {
      if (!props.files.some((file) => file.path === path)) {
        model.dispose();
        known.delete(path);
      }
    }
    for (const file of props.files) {
      const entry = known.get(file.path);
      if (entry === undefined) {
        const model = monaco.editor.createModel(file.text, EDITOR_LANGUAGE[file.language]);
        known.set(file.path, { model, revision: file.revision });
      } else if (entry.revision !== file.revision) {
        entry.revision = file.revision;
        monaco.editor.setModelLanguage(entry.model, EDITOR_LANGUAGE[file.language]);
        syncing.current = true;
        entry.model.pushEditOperations([], [{ range: entry.model.getFullModelRange(), text: file.text }], () => null);
        syncing.current = false;
      }
    }
    const wanted = known.get(props.active)?.model ?? null;
    if (editor.current?.getModel() !== wanted) {
      editor.current?.setModel(wanted);
      if (wanted?.getValueLength() === 0) editor.current?.focus(); // a new file: ready to type
    }
  }, [props.files, props.active]);

  useEffect(() => {
    const model = editor.current?.getModel();
    if (!model) return;
    marks.current?.set(findingDecorations(model, props.findings, props.selected?.id ?? null, props.dark));
    trace.current?.set(traceDecorations(model, props.selected?.file === props.active ? props.selected : null));
  }, [props.findings, props.selected, props.active, props.files, props.dark]);

  useEffect(() => {
    monaco.editor.setTheme(props.dark ? "codibis-dark" : "codibis-light");
  }, [props.dark]);

  useEffect(() => {
    editor.current?.updateOptions(props.large ? { fontSize: 20, lineHeight: 32 } : { fontSize: 15, lineHeight: 24 });
  }, [props.large]);

  useEffect(() => {
    const instance = editor.current;
    if (!instance?.getModel() || props.jump === null) return;
    instance.revealLineInCenterIfOutsideViewport(props.jump.line, monaco.editor.ScrollType.Smooth);
    instance.setPosition({ lineNumber: props.jump.line, column: 1 });
  }, [props.jump]);

  return <div className="editor" ref={host} />;
}
