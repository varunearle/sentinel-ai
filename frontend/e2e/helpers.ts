import { expect, type Page, type Route } from "@playwright/test";
import type { LabState } from "../lib/api";

export const API = process.env.SITE_API ?? "http://localhost:8000";
export const step = (page: Page, n: number) => page.locator(".steps li").nth(n - 1).getByRole("button");
export const story = (page: Page) => page.locator(".story");
export const decisions = (page: Page) => page.locator(".decisions");
export const message = (page: Page) => page.locator(".demo-message");
export const wires = (page: Page, kind: string) => page.locator(`.map > svg .wire.${kind}`);

/** Opens the page with the 2D map. home3d.spec.ts covers the 3D home that computers get first. */
export async function open(page: Page, view: "2d" | "3d" | "default" = "2d") {
  if (view !== "default") await page.addInitScript((v) => localStorage.setItem("sentinel-view", v), view);
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Run guided demo" })).toBeEnabled({ timeout: 90_000 });
}

export async function attack(page: Page, upTo = 4) {
  for (let n = 1; n <= upTo; n += 1) {
    await step(page, n).click();
    await expect(step(page, n)).toContainText("Done:", { timeout: 20_000 });
  }
}

/** The lab as the server has it, read with this page's own key. */
export async function serverState(page: Page): Promise<LabState> {
  const token = await page.evaluate(() => localStorage.getItem("sentinel-lab"));
  const response = await page.request.get(`${API}/api/state`, { headers: { Authorization: `Bearer ${token}` } });
  expect(response.status()).toBe(200);
  return response.json();
}

export const openTab = async (page: Page, name: string) => {
  await page.getByRole("tab", { name }).click();
  return page.getByRole("tabpanel", { name });
};

export const fail = (route: Route, status: number, text: string) =>
  route.fulfill({
    status,
    headers: { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json" },
    body: JSON.stringify({ error: { code: "broken", message: text } }),
  });

export const noSidewaysScroll = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
