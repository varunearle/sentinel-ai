// Results, access by keyboard, phone size, contrast and the other pages.
import path from "node:path";
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import latest from "../evidence/latest.json" with { type: "json" };
import { metricsOf, NOT_MEASURED, readReport } from "../lib/results";
import { attack, decisions, noSidewaysScroll, open, openTab, step, story } from "./helpers";

const report = readReport(latest);

test("the results page shows exactly what the recorded runs give", async ({ page }) => {
  await page.goto("/results");
  await expect(page.getByText("Controlled simulation", { exact: true }).first()).toBeVisible();
  const rows = page.getByRole("region", { name: "Measured results table" }).locator("tbody tr");
  const metrics = metricsOf(report);
  await expect(rows).toHaveCount(metrics.length);
  for (const [i, m] of metrics.entries()) {
    await expect(rows.nth(i)).toContainText(m.name);
    await expect(rows.nth(i).locator("td").first()).toHaveText(m.value ?? NOT_MEASURED);
    await expect(rows.nth(i).locator("td").nth(1)).toContainText(String(m.runs));
  }
  await expect(page.getByRole("region", { name: "Not measured table" }).getByText(NOT_MEASURED).first()).toBeVisible();
  expect(await noSidewaysScroll(page)).toBe(true);
  expect(await clippedCells(page)).toEqual([]);
});

/** Table cells whose text is cut off, or that lie outside their table's frame. */
const clippedCells = (page: Page) =>
  page.locator(".results .measures tbody :is(th, td)").evaluateAll((all) =>
    all
      .filter((c) => {
        const frame = c.closest(".table")!.getBoundingClientRect();
        const box = c.getBoundingClientRect();
        return box.width > 1 && (c.scrollWidth > c.clientWidth + 1 || box.right > frame.right + 1);
      })
      .map((c) => c.textContent),
  );

test("the evidence files are the ones the page was made from", async ({ page }) => {
  test.skip(!report, "no benchmark has been recorded");
  await page.goto("/results");
  const folder = `public/evidence/${report!.run_id}`;
  expect(JSON.parse(readFileSync(`${folder}/results.json`, "utf8"))).toEqual(latest);
  const script = readFileSync(`${folder}/benchmark.py.txt`);
  expect(createHash("sha256").update(script).digest("hex")).toBe(report!.script_sha256);
  expect(script.equals(readFileSync("../backend/benchmark.py"))).toBe(true);
  for (const file of ["results.json", "output.txt", "benchmark.py.txt"]) {
    expect(existsSync(`${folder}/${file}`)).toBe(true);
    expect((await page.request.get(`/evidence/${report!.run_id}/${file}`)).status()).toBe(200);
    expect(readFileSync(`${folder}/${file}`, "utf8")).not.toMatch(/lk_[0-9a-f]{8,}|Bearer [A-Za-z0-9_-]{20,}/);
  }
});

test("everything works with the keyboard", async ({ page }) => {
  await open(page);
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await step(page, 1).focus();
  const outline = await step(page, 1).evaluate((b) => getComputedStyle(b).outlineStyle);
  expect(outline).toBe("solid");
  await page.keyboard.press("Enter");
  await expect(step(page, 1)).toContainText("Done:");
  await step(page, 2).focus();
  await page.keyboard.press("Space");
  await expect(decisions(page).getByRole("button", { name: "Undo diversion" })).toBeVisible();

  await page.getByRole("tab", { name: "Investigation" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Score" })).toBeFocused();
  await expect(page.getByRole("tabpanel", { name: "Score" })).toBeVisible();
  await page.keyboard.press("End");
  await expect(page.getByRole("tab", { name: "Gateway Log" })).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Investigation" })).toBeFocused();

  await page.getByRole("button", { name: "What do these words mean?" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "What the words mean" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("every control has a name", async ({ page }) => {
  await open(page);
  await attack(page);
  for (const tab of ["Investigation", "Score", "Timeline", "Device Problems", "Audit Log", "Gateway Log"]) {
    await openTab(page, tab);
    const nameless = await page.locator("button, a").evaluateAll((all) =>
      all.filter((e) => !(e.getAttribute("aria-label") ?? e.textContent ?? "").trim()).length,
    );
    expect(nameless).toBe(0);
  }
});

/** The lowest text contrast on the page, for text on a plain background. */
const lowestContrast = (page: Page) =>
  page.evaluate(() => {
    const parse = (c: string) => (c.match(/[\d.]+/g) ?? []).map(Number);
    const light = ([r, g, b]: number[]) =>
      [r, g, b].map((v) => ((v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0);
    const behind = (e: Element | null): number[] => {
      for (; e; e = e.parentElement) {
        const c = parse(getComputedStyle(e).backgroundColor);
        if (c.length === 3 || c[3] === 1) return c;
      }
      return [255, 255, 255];
    };
    let worst = { ratio: 21, text: "" };
    for (const e of document.querySelectorAll("main *, header *, footer *")) {
      const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent?.trim());
      if (!own || e.closest("svg, .hidden, dialog:not([open])") || (e as HTMLButtonElement).disabled) continue;
      const [a, b] = [light(parse(getComputedStyle(e).color)), light(behind(e))];
      const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      if (ratio < worst.ratio) worst = { ratio, text: e.textContent?.slice(0, 40) ?? "" };
    }
    return worst;
  });

test("text has enough contrast", async ({ page }) => {
  await open(page);
  await attack(page);
  await page.getByRole("button", { name: "Infected owner's phone" }).click();
  await expect(decisions(page).getByRole("button", { name: "Approve" })).toBeVisible();
  for (const tab of ["Investigation", "Score", "Timeline", "Audit Log", "Gateway Log"]) {
    await openTab(page, tab);
    const worst = await lowestContrast(page);
    expect(worst.ratio, worst.text).toBeGreaterThanOrEqual(4.5);
  }
  await page.goto("/results");
  expect((await lowestContrast(page)).ratio).toBeGreaterThanOrEqual(4.5);
});

test.describe("phone", () => {
  test.use({ viewport: { width: 375, height: 812 }, hasTouch: true });

  test("the story, the decision and the controls come first, and nothing overflows", async ({ page }) => {
    await open(page);
    await attack(page);
    await page.getByRole("button", { name: "Infected owner's phone" }).click();
    await expect(decisions(page).getByRole("button", { name: "Approve" })).toBeVisible();
    const top = async (selector: string) => (await page.locator(selector).boundingBox())!.y;
    expect(await top(".story")).toBeLessThan(await top(".decisions"));
    expect(await top(".decisions")).toBeLessThan(await top(".attack"));
    expect(await top(".attack")).toBeLessThan(await top(".map"));
    for (const tab of ["Investigation", "Score", "Timeline", "Device Problems", "Audit Log", "Gateway Log"]) {
      await openTab(page, tab);
      expect(await noSidewaysScroll(page), tab).toBe(true);
    }
    // Map text is drawn, so its size on the screen has to be measured.
    const smallest = await page.locator(".map .node text").evaluateAll((all) => Math.min(...all.map((t) => t.getBoundingClientRect().height)));
    expect(smallest).toBeGreaterThanOrEqual(12);
    const outside = await page.locator(".map .node").evaluateAll((all) =>
      all.filter((n) => {
        const box = n.querySelector("rect")!.getBoundingClientRect();
        return [...n.querySelectorAll("text")].some((t) => t.getBoundingClientRect().right > box.right + 0.5);
      }).map((n) => n.textContent),
    );
    expect(outside).toEqual([]);
    await decisions(page).getByRole("button", { name: "Approve" }).tap();
    await expect(story(page)).toContainText("The owner approved the block.");
  });

  for (const path of ["/results", "/privacy", "/terms"]) {
    test(`${path} fits a phone`, async ({ page }) => {
      expect((await page.goto(path))?.status()).toBe(200);
      expect(await noSidewaysScroll(page)).toBe(true);
      expect(await clippedCells(page)).toEqual([]);
    });
  }
});

test("the whole gateway log fits a laptop", async ({ page }) => {
  await page.setViewportSize({ width: 1366, height: 768 });
  await open(page);
  await attack(page, 4);
  await openTab(page, "Gateway Log");
  const table = page.getByRole("region", { name: "Gateway log table" });
  expect(await table.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
});

test("privacy and terms still work", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("link", { name: "Privacy" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Privacy" })).toBeVisible();
  await page.getByRole("link", { name: "Terms" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Terms" })).toBeVisible();
});

test("the harder cases show the recorded numbers and every miss", async ({ page }) => {
  await page.goto("/results");
  const files = path.join(__dirname, "../public/evidence/accuracy");
  const saved = (name: string) => JSON.parse(readFileSync(`${files}/${name}.json`, "utf8"));
  // The page reads copies. They must be the files the measurement wrote.
  for (const name of ["before-final", "after-final", "before-tuning", "after-tuning", "iot23"])
    expect(saved(name)).toEqual(JSON.parse(readFileSync(path.join(__dirname, `../../backend/accuracy/results/${name}.json`), "utf8")));

  const [before, after] = [saved("before-final").summary, saved("after-final").summary];
  const table = page.getByRole("region", { name: "Final test, not used to improve the rules table" });
  const cells = (row: string) => table.locator("tr", { hasText: row }).locator("td.num").allInnerTexts();
  expect(await cells("Attacks caught")).toEqual([`${before.caught} of 10`, `${after.caught} of 10`]);
  expect(await cells("Attacks missed")).toEqual([`${before.missed.length} of 10`, `${after.missed.length} of 10`]);
  expect(await cells("False alarms")).toEqual([`${before.false_alarms.length} of 10`, `${after.false_alarms.length} of 10`]);
  const list = page.getByRole("region", { name: "Every case of the final test, with the misses table" });
  await expect(list.locator("tbody tr")).toHaveCount(20);
  await expect(list.locator("td.bad")).toHaveCount(after.missed.length + after.false_alarms.length);

  const { rule, model, attack_cases } = saved("iot23");
  const real = page.getByRole("region", { name: "IoT-23 results table" });
  await expect(real.locator("tr", { hasText: "Attack cases found" }).locator("td")).toHaveText([
    `${rule.attacks_found} of ${attack_cases}`,
    `${model.attacks_found} of ${attack_cases}`,
  ]);
  await expect(page.getByText("Research dataset, not live and not our home")).toBeVisible();
});
