/** Monaco with only the parts this app uses: three languages and the everyday editing features. */

import "monaco-editor/features/bracketMatching/register.js";
import "monaco-editor/features/caretOperations/register.js";
import "monaco-editor/features/clipboard/register.js";
import "monaco-editor/features/codicon/register.js";
import "monaco-editor/features/comment/register.js";
import "monaco-editor/features/contextmenu/register.js";
import "monaco-editor/features/cursorUndo/register.js";
import "monaco-editor/features/find/register.js";
import "monaco-editor/features/folding/register.js";
import "monaco-editor/features/gotoLine/register.js";
import "monaco-editor/features/hover/register.js";
import "monaco-editor/features/indentation/register.js";
import "monaco-editor/features/linesOperations/register.js";
import "monaco-editor/features/multicursor/register.js";
import "monaco-editor/features/unicodeHighlighter/register.js";
import "monaco-editor/features/wordHighlighter/register.js";
import "monaco-editor/features/wordOperations/register.js";
import "monaco-editor/languages/definitions/cpp/register.js";
import "monaco-editor/languages/definitions/javascript/register.js";
import "monaco-editor/languages/definitions/python/register.js";
import * as monaco from "monaco-editor/editor.js";
import EditorWorker from "monaco-editor/editor/editor.worker.js?worker";

self.MonacoEnvironment = { getWorker: () => new EditorWorker() };

monaco.editor.defineTheme("codibis-light", {
  base: "vs",
  inherit: true,
  rules: [
    { token: "comment", foreground: "5d6b66", fontStyle: "italic" },
    { token: "string", foreground: "0a6b53" },
    { token: "keyword", foreground: "6b2f8a" },
    { token: "number", foreground: "8a4b00" },
  ],
  colors: {
    "editor.background": "#ffffff",
    "editor.foreground": "#14201d",
    "editorLineNumber.foreground": "#5d6b66",
    "editorLineNumber.activeForeground": "#14201d",
    "editor.lineHighlightBackground": "#f4f7f6",
    "editor.lineHighlightBorder": "#00000000",
    "editor.selectionBackground": "#cde6de",
    "editorHoverWidget.background": "#ffffff",
    "editorHoverWidget.border": "#c8d3cf",
  },
});

monaco.editor.defineTheme("codibis-dark", {
  base: "vs-dark",
  inherit: true,
  rules: [
    { token: "comment", foreground: "8d9c96", fontStyle: "italic" },
    { token: "string", foreground: "7fd6b8" },
    { token: "keyword", foreground: "cfa6ea" },
    { token: "number", foreground: "e8b77a" },
  ],
  colors: {
    "editor.background": "#161e1b",
    "editor.foreground": "#e8efec",
    "editorLineNumber.foreground": "#6f7e78",
    "editorLineNumber.activeForeground": "#e8efec",
    "editor.lineHighlightBackground": "#1c2622",
    "editor.lineHighlightBorder": "#00000000",
    "editor.selectionBackground": "#28493e",
    "editorHoverWidget.background": "#1f2925",
    "editorHoverWidget.border": "#33413b",
  },
});

export { monaco };
export const EDITOR_LANGUAGE = { python: "python", c: "c", javascript: "javascript" } as const;
