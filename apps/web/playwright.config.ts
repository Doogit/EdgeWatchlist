// U6.6a: browser tests against the built page served locally (e2e/server.ts). Chromium only.
import { defineConfig } from "@playwright/test";

const port = Number(process.env.E2E_PORT ?? 4391);

export default defineConfig({
  testDir: "e2e",
  testMatch: "*.spec.ts",
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [["list"], ["github"], ["./e2e/no-skips.ts"]] : "list",
  // On CI a failed test leaves its trace in test-results/ on the runner; nothing uploads it.
  use: { baseURL: `http://127.0.0.1:${port}`, browserName: "chromium", trace: process.env.CI ? "retain-on-failure" : "off" },
  webServer: {
    command: "tsx e2e/server.ts",
    url: `http://127.0.0.1:${port}/`,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
