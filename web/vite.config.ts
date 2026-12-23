import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

/**
 * Monaco carries its own copy of DOMPurify, which `npm audit` cannot update.
 * This makes the build use the package from package.json instead.
 */
function currentDompurify(): Plugin {
  return {
    name: "current-dompurify",
    enforce: "pre",
    resolveId(source, importer) {
      return source.endsWith("/dompurify/dompurify.js") ? this.resolve("dompurify", importer, { skipSelf: true }) : null;
    },
  };
}

// In development the API runs on port 8000. In production the API serves this app itself.
export default defineConfig({
  plugins: [currentDompurify(), react()],
  server: { host: "127.0.0.1", port: 5173, proxy: { "/api": "http://127.0.0.1:8000" } },
  build: { target: "es2022", chunkSizeWarningLimit: 4000 },
  test: { include: ["test/**/*.test.ts"] }, // the browser tests in e2e/ run with "npm run e2e"
});
