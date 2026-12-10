import { defineConfig } from "@playwright/test";
import path from "node:path";

const webDirectory = path.resolve(__dirname, "..");
const vite = `"${process.execPath}" "${path.join(webDirectory, "node_modules", "vite", "bin", "vite.js")}"`;
const fixtureConfig = "tests/platform-panels.vite.config.ts";

export default defineConfig({
  testDir: ".", testMatch: "platform-panels.browser.ts", workers: 1, retries: 0, timeout: 60_000,
  reporter: "list", outputDir: "../test-results/platform-panels",
  use: { baseURL: "http://127.0.0.1:4197", trace: "retain-on-failure" },
  webServer: {
    command: `${vite} build --config ${fixtureConfig} && ${vite} preview --config ${fixtureConfig} --host 127.0.0.1 --port 4197 --strictPort`,
    cwd: webDirectory,
    url: "http://127.0.0.1:4197/tests/platform-panels.fixture.html",
    reuseExistingServer: false,
    timeout: 180_000,
  },
});
