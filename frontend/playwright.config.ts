import { defineConfig } from "@playwright/test";

// Uses the Chrome that is already installed. SITE tests a deployed copy instead
// of starting the two servers here. Build first: npm run build.
const site = process.env.SITE;

export default defineConfig({
  testDir: "e2e",
  outputDir: "test-results",
  fullyParallel: true,
  workers: site ? 2 : 6,
  timeout: 60_000,
  expect: { timeout: 8000 },
  reporter: "list",
  use: {
    channel: "chrome",
    baseURL: site ?? "http://localhost:3000",
    viewport: { width: 1366, height: 768 },
  },
  webServer: site
    ? undefined
    : [
        {
          command: "../backend/.venv/bin/python ../backend/tests/e2e_server.py 8000 http://localhost:3000",
          url: "http://localhost:8000/api/health",
          reuseExistingServer: true,
        },
        { command: "npm run start", url: "http://localhost:3000/terms", reuseExistingServer: true },
      ],
});
