import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { demo } from "./demo/demo.mjs";

export default defineConfig({
  // "npm run demo" shows made-up data. It is never part of a build.
  plugins: [react(), ...(process.env.DEMO ? [demo()] : [])],
  build: { emptyOutDir: true, assetsInlineLimit: 0 },
});
