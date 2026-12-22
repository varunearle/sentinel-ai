// What happens when things go wrong, or when somebody clicks at the wrong moment.
import { expect, test, type Page } from "@playwright/test";
import { attack, decisions, fail, message, open, serverState, step, story, wires } from "./helpers";

const run = "Run guided demo";

test("waking server: it says so, then starts", async ({ page }) => {
  await page.route("**/api/session", async (route) => {
    await new Promise((r) => setTimeout(r, 7000));
    await route.continue();
  });
  await page.goto("/");
  await expect(page.getByText("Setting up your lab")).toBeVisible();
  await expect(page.getByText("SENTINEL server is waking up. This may take a moment.")).toBeVisible();
  await expect(page.getByRole("button", { name: run })).toBeEnabled({ timeout: 15_000 });
});

test("no backend: an error with a retry that works", async ({ page }) => {
  await page.route("**/api/**", (route) => route.abort());
  await page.goto("/");
  await expect(page.getByText("Cannot start the lab yet")).toBeVisible();
  await expect(page.locator(".map")).toHaveCount(0);
  await page.unroute("**/api/**");
  await page.getByRole("button", { name: "Try again now" }).click();
  await expect(page.getByRole("button", { name: run })).toBeEnabled();
});

test("a broken answer is an error, not a crash", async ({ page }) => {
  await page.route("**/api/session", (route) =>
    route.fulfill({
      status: 201,
      headers: { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json" },
      body: JSON.stringify({ token: "x", state: { events: "nonsense" } }),
    }),
  );
  await page.goto("/");
  await expect(page.getByText("sent an answer this page cannot read")).toBeVisible();
});

test("a lost connection is never shown as live", async ({ page }) => {
  await open(page);
  await attack(page);
  await page.route("**/api/**", (route) => route.abort());
  await expect(story(page)).toContainText("Connection lost. Not live: shown as of", { timeout: 10_000 });
  await expect(page.locator(".map .caption")).toContainText("Not live.");
  await expect(page.locator(".wire.moving")).toHaveCount(0);
  await expect(page.getByRole("button", { name: run })).toBeDisabled();
  await expect(decisions(page).getByRole("button", { name: "Undo block" })).toBeDisabled();
  await page.unroute("**/api/**");
  await page.getByRole("button", { name: "Try again now" }).click();
  await expect(page.getByText("Connected, live")).toBeVisible();
});

test("a slow server is not shown as live either", async ({ page }) => {
  await open(page);
  await page.route("**/api/state**", async (route) => {
    await new Promise((r) => setTimeout(r, 25_000));
    await route.continue().catch(() => undefined);
  });
  await expect(story(page)).toContainText("SENTINEL server is slow or waking up", { timeout: 25_000 });
});

test("a failed attack step is not shown as done", async ({ page }) => {
  await open(page);
  await page.route("**/api/attack/scan**", (route) => fail(route, 500, "The server had a problem."));
  await step(page, 1).click();
  await expect(page.getByRole("alert").filter({ hasText: "The server had a problem." })).toBeVisible();
  await expect(step(page, 1)).not.toContainText("Done:");
  await expect(story(page)).toContainText("The home is quiet.");
});

test("a failed undo does not claim the block ended", async ({ page }) => {
  await open(page);
  await attack(page);
  await page.route("**/undo**", (route) => fail(route, 500, "The server had a problem."));
  await decisions(page).getByRole("button", { name: "Undo block" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "The server had a problem." })).toBeVisible();
  await expect(story(page)).toContainText("SENTINEL blocked the unknown device");
  await expect(page.locator(".node.blocked")).toHaveCount(1);
});

test("fast double clicks send one request", async ({ page }) => {
  const posts: string[] = [];
  page.on("request", (r) => r.method() === "POST" && posts.push(new URL(r.url()).pathname));
  await open(page);
  const twice = (name: string) =>
    page.getByRole("button", { name }).first().evaluate((b: HTMLButtonElement) => (b.click(), b.click(), b.click()));
  await twice("Infected owner's phone");
  // Clicks are ignored for a moment after a decision appears, so wait until the button is ready.
  await expect(decisions(page).getByRole("button", { name: "Approve" })).toBeEnabled();
  await twice("Approve");
  await expect(story(page)).toContainText("The owner approved the block.");
  expect(posts.filter((p) => p.includes("/scenario/"))).toHaveLength(1);
  expect(posts.filter((p) => p.endsWith("/approve"))).toHaveLength(1);
});

test("the demo starts once, can be stopped, and continues where it stopped", async ({ page }) => {
  const posts: string[] = [];
  page.on("request", (r) => r.method() === "POST" && r.url().includes("/attack/") && posts.push(r.url()));
  await open(page);
  await page.getByRole("button", { name: run }).evaluate((b: HTMLButtonElement) => (b.click(), b.click()));
  await expect(message(page)).toContainText("Step 1 is done.");
  expect(posts).toHaveLength(1);
  await expect(step(page, 2)).toBeDisabled();
  await page.getByRole("button", { name: "Stop the demo" }).click();
  await expect(message(page)).toContainText("Stopped before step 2 of 4.");
  await page.waitForTimeout(6000);
  expect(posts).toHaveLength(1);
  await page.getByRole("button", { name: "Continue from step 2" }).click();
  await expect(message(page)).toContainText("All four steps ran.", { timeout: 50_000 });
  expect(posts).toHaveLength(5);
});

test("a step that fails stops the demo and can be tried again", async ({ page }) => {
  await open(page);
  await page.route("**/api/attack/password**", (route) => fail(route, 503, "The server is busy."));
  await page.getByRole("button", { name: run }).click();
  await expect(message(page)).toContainText("Step 2 could not be completed. The server is busy.", { timeout: 20_000 });
  await expect(step(page, 2)).not.toContainText("Done:");
  await expect(message(page)).not.toContainText("All four");
  await page.unroute("**/api/attack/password**");
  await page.getByRole("button", { name: "Continue from step 2" }).click();
  await expect(message(page)).toContainText("All four steps ran.", { timeout: 50_000 });
});

test("reset during the demo stops it and leaves nothing behind", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: run }).click();
  await expect(message(page)).toContainText("Step 2 is done.", { timeout: 20_000 });
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await expect(message(page)).toContainText("Runs the four steps below");
  await page.waitForTimeout(6000);
  const state = await serverState(page);
  expect([state.incidents, state.actions, state.honeytokens, state.attacker.log]).toEqual([[], [], [], []]);
  await expect(story(page)).toContainText("The home is quiet.");
});

test("reset during a slow step does not let the old step into the new lab", async ({ page }) => {
  await open(page);
  await page.route("**/api/attack/scan**", async (route) => {
    await new Promise((r) => setTimeout(r, 2500));
    await route.continue();
  });
  await page.getByRole("button", { name: run }).click();
  await expect(message(page)).toContainText("Step 1 of 4");
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await page.waitForTimeout(5000);
  await expect(story(page)).toContainText("The home is quiet.");
  expect((await serverState(page)).incidents).toEqual([]);
  await expect(page.getByRole("button", { name: run })).toBeEnabled();
});

test("reset clears a pending approval and the demo starts clean after an attack", async ({ page }) => {
  await open(page);
  await attack(page, 2);
  await page.getByRole("button", { name: "Infected owner's phone" }).click();
  await expect(decisions(page).getByRole("button", { name: "Approve" })).toBeVisible();
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await expect(story(page)).toContainText("The home is quiet.");
  await expect(decisions(page).getByRole("button")).toHaveCount(0);
  for (const kind of ["suspicious", "diverted", "blocked"]) await expect(wires(page, kind)).toHaveCount(0);

  await attack(page, 1);
  await page.getByRole("button", { name: run }).click();
  await expect(message(page)).toContainText("All four steps ran.", { timeout: 50_000 });
  expect((await serverState(page)).generation).toBe(3);
});

test("only a report the AI wrote is called AI-generated", async ({ page }) => {
  await open(page);
  await attack(page);
  const heading = (text: string) => page.getByRole("tabpanel").getByText(text, { exact: true });
  await expect(heading("Rule-based investigation")).toBeVisible();
  // The server used for tests has no AI key, so its answer is changed on the way to the page.
  await page.route("**/api/state**", async (route) => {
    const response = await route.fetch();
    const state = await response.json();
    for (const report of state.investigations) {
      const steps = report.steps.filter((s: { phase: string }) => s.phase !== "investigate");
      Object.assign(report, { made_by: "ai", model: "test-model", steps });
    }
    await route.fulfill({ response, json: state });
  });
  await expect(heading("AI-generated investigation")).toBeVisible();
  await expect(heading("Rule-based investigation")).toHaveCount(0);
  await expect(page.getByRole("tabpanel")).toContainText("Written by test-model");
  await expect(page.getByRole("tabpanel")).toContainText("No further records were looked up.");
});

test("reset still works while another request is running", async ({ page }) => {
  await open(page);
  await attack(page);
  await page.route("**/api/scenario/guest**", async (route) => {
    await new Promise((r) => setTimeout(r, 2000));
    await route.continue();
  });
  await page.getByRole("button", { name: "Guest visit" }).click();
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await expect(story(page)).toContainText("The home is quiet.");
  expect((await serverState(page)).incidents).toEqual([]);
  await expect(page.getByRole("button", { name: "Guest visit" })).toBeEnabled();
});

test("after an undo the report describes the response still in force", async ({ page }) => {
  await open(page);
  await attack(page);
  await decisions(page).getByRole("button", { name: "Undo block" }).click();
  await expect(decisions(page).getByRole("button", { name: "Undo diversion" })).toBeVisible();
  await expect(page.getByRole("tabpanel")).toContainText("The policy engine set the diversion by itself");
});

test("the demo does not finish when the last request was not stopped", async ({ page }) => {
  await open(page);
  let tokens = 0;
  await page.route("**/api/attack/token**", async (route) => {
    tokens += 1;
    if (tokens === 1) return route.continue();
    // The server answers, but reports no new request.
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, events: [] } });
  });
  await page.getByRole("button", { name: run }).click();
  await expect(message(page)).toContainText("The last check failed.", { timeout: 50_000 });
  await expect(message(page)).not.toContainText("All four");
  await page.unroute("**/api/attack/token**");
  await page.getByRole("button", { name: "Try the last check again" }).click();
  await expect(message(page)).toContainText("the gateway stopped it", { timeout: 20_000 });
});

for (const [name, act] of [
  ["an attack step", (page: Page) => step(page, 1).click()],
  ["the guided demo", (page: Page) => page.getByRole("button", { name: run }).click()],
  ["a reset", (page: Page) => page.getByRole("button", { name: "Reset", exact: true }).click()],
] as const) {
  test(`the notice about an earlier lab goes away with ${name}`, async ({ page }) => {
    await page.addInitScript(() => {
      if (!sessionStorage.getItem("once")) localStorage.setItem("sentinel-lab", "a-lab-that-ended");
      sessionStorage.setItem("once", "1");
    });
    await open(page);
    await expect(page.getByText("Your earlier lab ended")).toBeVisible();
    await act(page);
    await expect(page.getByText("Your earlier lab ended")).toHaveCount(0);
  });
}
