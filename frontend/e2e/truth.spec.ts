// Every view has to agree with the gateway about who was asked and who answered.
import { expect, test, type Page } from "@playwright/test";
import type { GatewayEvent, LabState } from "../lib/api";
import { addressName, answeredBy } from "../lib/describe";
import { open, openTab, serverState, step, story } from "./helpers";

const REAL_CLAIM = /real camera (accepted|answered|handed|gave|let)|(logged in to|key from) the real camera/i;

const attackerEvents = (state: LabState) => {
  const attacker = state.home.find((d) => d.key === "attacker")!.ip;
  return state.events.filter((e) => e.src_ip === attacker && e.origin === "home");
};

async function openEvent(page: Page, event: GatewayEvent, state: LabState) {
  const dialog = page.getByRole("dialog", { name: /^Event/ });
  const value = (name: string) => dialog.locator("dt", { hasText: name }).locator("xpath=following-sibling::dd[1]");
  const by = answeredBy(event);
  await expect(value("Asked for")).toContainText(addressName(event.dst_ip, state.home));
  await expect(value("Answered by")).toHaveText(by ? addressName(by, state.home) : "Nobody");
  await page.keyboard.press("Escape");
}

// The home's addresses are random, so the real camera is tried before or after the diversion begins.
for (const round of [1, 2, 3]) {
  test(`all views name the device that really answered, round ${round}`, async ({ page }) => {
    await open(page);
    for (const n of [1, 2, 3, 4]) {
      await step(page, n).click();
      await expect(step(page, n)).toContainText("Done:");
      const state = await serverState(page);
      const camera = state.home.find((d) => d.key === "camera")!.ip;
      const letIn = attackerEvents(state).some((e) => answeredBy(e) === camera && e.auth === "accepted");
      if (!letIn) {
        expect(await story(page).innerText()).not.toMatch(REAL_CLAIM);
        expect(await page.locator(".attack").innerText()).not.toMatch(REAL_CLAIM);
      }
      if (n === 2) await expect(step(page, 2)).toContainText(letIn ? "the real and the fake camera" : "only the fake camera");
      if (n === 3) await expect(step(page, 3)).toContainText("the fake camera gave out a fake key");
    }

    const state = await serverState(page);
    const { home } = state;
    const byseq = new Map(state.events.map((e) => [e.seq, e]));

    const timeline = await openTab(page, "Timeline");
    for (const entry of state.incidents[0].timeline.filter((t) => t.decision === "divert")) {
      const cited = entry.events.map((seq) => byseq.get(seq)!);
      expect(cited.every((e) => answeredBy(e) === entry.answered_by && e.dst_ip === entry.dst_ip)).toBe(true);
      const row = timeline.locator("tbody tr", { has: page.getByRole("button", { name: `Show event ${entry.events[0]}`, exact: true }) }).first();
      await expect(row).toContainText("fake camera");
      await expect(row).toContainText("Asked for: Real camera");
      expect(await row.innerText()).not.toMatch(REAL_CLAIM);
    }
    const sent = state.attacker.log.flatMap((s) => s.lines).filter((l) => l.diverted_to).length;
    await expect(timeline.getByText("The gateway sent this to the fake camera")).toHaveCount(sent);

    const report = await openTab(page, "Investigation");
    const diverted = attackerEvents(state).filter((e) => e.decision === "divert");
    if (diverted.length > 0) await expect(report).toContainText("diverted");
    if (!attackerEvents(state).some((e) => answeredBy(e) === home.find((d) => d.key === "camera")!.ip && e.auth === "accepted")) {
      expect(await report.innerText()).not.toMatch(REAL_CLAIM);
    }

    const log = await openTab(page, "Gateway Log");
    await log.getByRole("button", { name: "Blocked or diverted" }).click();
    for (const event of diverted.slice(-3)) {
      const link = log.getByRole("button", { name: `Show event ${event.seq}`, exact: true });
      const row = log.locator("tbody tr", { has: page.getByRole("button", { name: `Show event ${event.seq}`, exact: true }) });
      await expect(row).toContainText("Real camera");
      await expect(row).toContainText("Fake camera");
      await link.click();
      await openEvent(page, event, state);
    }
  });
}
