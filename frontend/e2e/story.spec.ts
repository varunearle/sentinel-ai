// The judge's path, against the real backend.
import { expect, test } from "@playwright/test";
import { attack, decisions, message, noSidewaysScroll, open, openTab, serverState, step, story, wires } from "./helpers";

test("a new lab is idle and invents nothing", async ({ page }) => {
  await open(page);
  await expect(story(page)).toContainText("The home is quiet.");
  await expect(page.locator(".value")).toContainText("0 of 100");
  await expect(decisions(page)).toContainText("Nothing is blocked or diverted");
  await expect(page.getByRole("button", { name: /^(Undo|Approve|Reject)/ })).toHaveCount(0);
  for (const kind of ["suspicious", "diverted", "blocked"]) await expect(wires(page, kind)).toHaveCount(0);
  await expect(await openTab(page, "Investigation")).toContainText("No incidents yet");
  await expect(await openTab(page, "Score")).toContainText("The score is 0");
  await expect(await openTab(page, "Timeline")).toContainText("Nothing suspicious has happened yet");
  const { device_check: check, devices } = await serverState(page);
  const found = devices.filter((d) => !d.decoy && d.answered_last_scan).flatMap((d) => d.checks).filter((c) => c.result === "found");
  expect([check.status, check.problems]).toEqual(["done", found.length]);
  await expect(page.locator(".device-check")).toHaveText(`${found.length} device problems found`);
  await expect((await openTab(page, "Device Problems")).locator(".finding")).toHaveCount(found.length);
  await expect(await openTab(page, "Audit Log")).toContainText("Nothing has been decided yet");
});

test("the first screen fits 1366 by 768 at every step", async ({ page }) => {
  await open(page);
  const fits = async () => {
    const lowest = await page.evaluate(() => {
      const parts = [...document.querySelectorAll(".story, .map, .attack, .panel, [role=tablist]")];
      const clipped = parts.filter((e) => e.scrollHeight > e.clientHeight + 1 && !e.matches("[role=tablist]"));
      return { bottom: Math.max(...parts.map((e) => e.getBoundingClientRect().bottom)), clipped: clipped.map((e) => e.className) };
    });
    expect(lowest.bottom).toBeLessThanOrEqual(768);
    expect(lowest.clipped).toEqual([]);
    expect(await noSidewaysScroll(page)).toBe(true);
  };
  await fits();
  for (let n = 1; n <= 4; n += 1) {
    await step(page, n).click();
    await expect(step(page, n)).toContainText("Done:");
    await fits();
  }
  await page.getByRole("button", { name: "Infected owner's phone" }).click();
  await expect(decisions(page)).toContainText("Your decision is needed");
  await fits();
});

test("normal traffic arrives live and is drawn from stored events", async ({ page }) => {
  await open(page);
  await expect(wires(page, "normal").first()).toBeVisible({ timeout: 15_000 });
  await expect(page.locator(".map .caption")).toContainText("Live: normal traffic only.");
  const flows = await wires(page, "normal").evaluateAll((all) => all.map((w) => w.getAttribute("data-flow") ?? ""));
  const { events, home } = await serverState(page);
  const key = (ip: string) => home.find((d) => d.ip === ip)?.key ?? "internet";
  const stored = new Set(events.map((e) => `${key(e.src_ip)}>${key(e.dst_ip)}:normal`));
  for (const flow of flows) expect(stored).toContain(flow);
});

test("the full attack is shown step by step and blocked", async ({ page }) => {
  await open(page);
  await step(page, 1).click();
  await expect(story(page)).toContainText("The attacker searched the home for devices.");
  await expect(wires(page, "suspicious").first()).toBeVisible();
  await step(page, 2).click();
  await expect(story(page)).toContainText("logged in to the fake camera (decoy) with a default password");
  await expect(decisions(page).getByRole("button", { name: "Undo diversion" })).toBeVisible();
  // The bulb asks for no password, so no rule counts that try. It is still the attacker's.
  await expect(page.locator('[data-flow="attacker>bulb:suspicious"]')).toBeVisible();
  await expect(page.locator('[data-flow^="attacker>"][data-flow$=":normal"]')).toHaveCount(0);
  await page.waitForTimeout(1200);
  await step(page, 3).click();
  await expect(story(page)).toContainText("took a fake key (honeytoken)");
  await expect(page.locator('[data-flow="attacker>decoy_camera:diverted"]')).toBeVisible();
  await page.waitForTimeout(1200);
  await step(page, 4).click();
  await expect(story(page)).toContainText("The attacker used the fake key (honeytoken) on the smart lock.");
  await expect(story(page)).toContainText("SENTINEL blocked the unknown device for 15 minutes");
  await expect(page.locator('[data-flow="attacker>lock:suspicious"]')).toContainText("Fake key used");
  await expect(page.locator(".value")).toContainText("80 of 100 Critical");
  await expect(page.locator(".node.blocked")).toContainText("Attacker's laptop");
  const block = (await serverState(page)).actions.find((a) => a.kind === "block");
  expect(block?.status).toBe("active");

  // The attacker tries again. Now the lines end at the gateway.
  await page.waitForTimeout(1200);
  await step(page, 1).click();
  await expect(wires(page, "blocked").first()).toBeVisible();
  await expect(wires(page, "suspicious")).toHaveCount(0);
  await expect(story(page)).toContainText("the gateway stopped the request");
});

test("undo ends the block and says what is still in force", async ({ page }) => {
  await open(page);
  await attack(page);
  await decisions(page).getByRole("button", { name: "Undo block" }).click();
  await expect(story(page)).toContainText("The owner ended the block.");
  await expect(story(page)).not.toContainText("blocked the unknown device");
  await expect(decisions(page).getByRole("button", { name: "Undo diversion" })).toBeVisible();
  await expect(page.locator(".node.blocked")).toHaveCount(0);
  await expect(await openTab(page, "Audit Log")).toContainText("undone");
});

for (const [answer, result, status] of [
  ["Approve", "The owner approved the block.", "active"],
  ["Reject", "The owner said no to the block.", "rejected"],
] as const) {
  test(`the owner's phone is never blocked without an answer: ${answer}`, async ({ page }) => {
    await open(page);
    await page.getByRole("button", { name: "Infected owner's phone" }).click();
    await expect(decisions(page)).toContainText("Block the owner's phone?");
    await expect(story(page)).toContainText("SENTINEL changed nothing.");
    const [waiting] = (await serverState(page)).actions;
    expect([waiting.status, waiting.enforced_at]).toEqual(["pending_approval", null]);

    await decisions(page).getByRole("button", { name: answer }).click();
    await expect(story(page)).toContainText(result);
    await expect(decisions(page).getByRole("button", { name: /Approve|Reject/ })).toHaveCount(0);
    expect((await serverState(page)).actions[0].status).toBe(status);
    await expect(decisions(page).getByRole("button", { name: "Undo block" })).toHaveCount(answer === "Approve" ? 1 : 0);
    await expect(page.locator(".node.blocked")).toHaveCount(answer === "Approve" ? 1 : 0);
  });
}

test("a guest visit is not treated as an attack", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Guest visit" }).click();
  await expect(story(page)).toContainText("The guest's phone typed a wrong password on the smart speaker.");
  await expect(story(page)).toContainText("The score is low, so SENTINEL only watches.");
  await expect(page.locator(".value")).toContainText("10 of 100 Low");
  expect((await serverState(page)).actions).toEqual([]);
});

test("a reload shows the same lab", async ({ page }) => {
  await open(page);
  await attack(page);
  const before = await story(page).locator(".say").innerText();
  await page.reload();
  await expect(story(page).locator(".say")).toHaveText(before.replace(/\s+/g, " "));
  await expect(decisions(page).getByRole("button", { name: "Undo block" })).toBeVisible();
});

test("the guided demo runs the real attack and ends with a stopped request", async ({ page }) => {
  const posts: string[] = [];
  page.on("request", (r) => r.method() === "POST" && posts.push(new URL(r.url()).pathname));
  await open(page);
  await page.getByRole("button", { name: "Run guided demo" }).click();
  await expect(message(page)).toContainText("Step 1");
  await expect(message(page)).toContainText("The attacker tried again, and the gateway stopped it", { timeout: 50_000 });
  await expect(page.locator('[data-flow="attacker>lock:blocked"]')).toBeVisible();
  await expect(page.locator('[data-flow="attacker>lock:blocked"]')).toContainText("Fake key stopped");
  await expect(story(page)).toContainText("The attacker tried again, and the gateway stopped the request.");
  expect(posts.filter((p) => p.includes("/attack/"))).toEqual(
    ["scan", "password", "files", "token", "token"].map((s) => `/api/attack/${s}`),
  );
  const state = await serverState(page);
  const seq = Number((await message(page).innerText()).match(/event (\d+)/)![1]);
  const last = state.events.find((e) => e.seq === seq)!;
  expect([last.decision, last.outcome, last.origin, last.path]).toEqual(["block", "blocked", "home", "/unlock"]);
  expect(state.actions.find((a) => a.kind === "block")?.status).toBe("active");
  expect(state.honeytokens.some((t) => t.uses.length > 0)).toBe(true);
});

test("details: report source, score, evidence, timeline, devices and logs", async ({ page }) => {
  await open(page);
  await attack(page);
  const report = await openTab(page, "Investigation");
  await expect(report.getByText("Rule-based investigation", { exact: true })).toBeVisible();
  await expect(report.getByText("AI-generated investigation")).toHaveCount(0);
  await expect(report).toContainText("The AI investigator did not run");
  await expect(report).toContainText("Confidence: high");
  await expect(report).toContainText("What is uncertain");

  const state = await serverState(page);
  const linked = await report.getByRole("button", { name: /^Show event/ }).allInnerTexts();
  const stored = new Set(state.events.map((e) => String(e.seq)));
  expect(linked.length).toBeGreaterThan(5);
  for (const seq of linked) expect(stored).toContain(seq);

  const score = await openTab(page, "Score");
  const [incident] = state.incidents;
  await expect(score).toContainText(`Score: ${incident.score} of 100.`);
  await expect(score).toContainText(`add up to ${incident.added_points}`);
  await expect(score).toContainText("not the probability of an attack");
  await score.getByRole("button", { name: /^Show event/ }).first().click();
  await expect(page.getByRole("dialog", { name: /^Event/ })).toContainText("Attacker's laptop");
  await page.keyboard.press("Escape");

  const timeline = await openTab(page, "Timeline");
  const times = await timeline.locator("tbody time").evaluateAll((all) => all.map((t) => Date.parse(t.getAttribute("datetime") ?? "")));
  expect(times).toEqual([...times].sort((a, b) => a - b));
  await expect(timeline).toContainText("What the attacker saw");

  const devices = await openTab(page, "Device Problems");
  await devices.getByRole("button", { name: "Check devices again" }).click();
  await expect(devices.getByRole("heading", { name: "Real camera" })).toBeVisible();
  const found = (await serverState(page)).devices.filter((d) => !d.decoy).flatMap((d) => d.checks.filter((c) => c.result === "found"));
  await expect(devices.locator(".finding")).toHaveCount(found.length);

  const audit = await openTab(page, "Audit Log");
  for (const word of ["detected", "investigated", "Block", "verifier"]) await expect(audit).toContainText(word);

  const log = await openTab(page, "Gateway Log");
  await log.getByRole("button", { name: "Blocked or diverted" }).click();
  await expect(log.locator("tbody tr").first()).toContainText("Sent to the fake camera");
});

test("no raw key or password is on the page or sent to it", async ({ page }) => {
  const bodies: Promise<string>[] = [];
  page.on("response", (r) => {
    if (r.url().includes("/api/") && r.request().method() !== "OPTIONS") bodies.push(r.text().catch(() => ""));
  });
  await open(page);
  await attack(page);
  for (const tab of ["Investigation", "Timeline", "Audit Log", "Gateway Log"]) await openTab(page, tab);
  const seen = `${(await Promise.all(bodies)).join()}${await page.content()}`;
  expect(seen).not.toMatch(/lk_[0-9a-f]{8,}/);
  expect(seen).not.toContain("admin / admin");
  await expect(await openTab(page, "Timeline")).toContainText("(hidden, ends ");
});

test("two visitors never see each other's incidents", async ({ browser }) => {
  const [mine, other] = await Promise.all([browser.newPage(), browser.newPage()]);
  await Promise.all([open(mine), open(other)]);
  await attack(mine);
  await other.waitForTimeout(3000);
  await expect(story(other)).toContainText("The home is quiet.");
  await expect(other.locator(".node.blocked")).toHaveCount(0);
});
