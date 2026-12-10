import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "node_modules/.cache/platform-panels",
    rollupOptions: {
      input: fileURLToPath(new URL("./platform-panels.fixture.html", import.meta.url)),
    },
  },
});
