import { defineConfig } from "vite"

declare const process: { env: Record<string, string | undefined> }  // Node global; no @types/node needed

// The dev server forwards /api to the backend. Override with VITE_API_PROXY, e.g. to point at a
// second backend on another port: VITE_API_PROXY=http://127.0.0.1:8001 npm run dev
export default defineConfig({
  server: { proxy: { "/api": process.env.VITE_API_PROXY ?? "http://127.0.0.1:8000" } },
})
