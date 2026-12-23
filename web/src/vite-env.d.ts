/// <reference types="vite/client" />

interface Window {
  MonacoEnvironment?: { getWorker: () => Worker };
}

declare module "monaco-editor/editor/editor.worker.js?worker" {
  const WorkerFactory: new () => Worker;
  export default WorkerFactory;
}
