// The 3D home: what it is given, and how it behaves on the page.
import { expect, test, type Page } from "@playwright/test";
import type { GatewayEvent, LabState } from "../lib/api";
import { DOOR_OPEN_MS, demoPlace, doorOpening, itemsOf, newestRoute, newestScan, sceneState } from "../lib/home3d/input";
import { attack, message, noSidewaysScroll, open, serverState, step, wires } from "./helpers";

const TS = "2026-12-22T10:00:00+00:00";
const IPS: Record<string, string> = { hub: "10.20.0.2", camera: "10.20.0.3", decoy_camera: "10.20.0.4", lock: "10.20.0.5", bulb: "10.20.0.6", owner_phone: "10.20.0.7", attacker: "10.20.0.9" };
const lab = (changes: Partial<LabState> = {}) =>
  ({
    home: Object.entries(IPS).map(([key, ip]) => ({ key, label: key, ip, connected: key !== "attacker" })),
    incidents: [], actions: [], events: [], honeytokens: [],
    boards: { pair: "0123456789ab", reached: { lock: 0, bulb: 0, camera: 0, decoy_camera: 0 }, items: [] },
    ...changes,
  }) as unknown as LabState;
const event = (seq: number, from: string, to: string, changes: Partial<GatewayEvent> = {}) =>
  ({ seq, ts: TS, origin: "home", src_ip: IPS[from], dst_ip: IPS[to] ?? to, decision: "allow", diverted_to: null, outcome: "answered", auth: "none", path: "/", token_sha256: null, ...changes }) as GatewayEvent;
const now = 1_000_000;
const arrived = [{ from: 1, to: 99, at: now - 500 }];
const route = (events: GatewayEvent[], at = arrived) => newestRoute(lab({ events }), at, now);

test.describe("what the 3D home is given", () => {
  test("a blocked path ends at the gateway, and a diverted one at the decoy", () => {
    expect(route([event(1, "attacker", "lock", { decision: "block", outcome: "blocked" })])).toMatchObject({ kind: "blocked", stops: ["attacker", "gateway"] });
    expect(route([event(2, "attacker", "camera", { decision: "divert", diverted_to: IPS.decoy_camera })])).toMatchObject({
      kind: "diverted", to: "decoy_camera", stops: ["attacker", "gateway", "decoy_camera"],
    });
    expect(route([event(3, "owner_phone", "lock")])).toMatchObject({ kind: "normal", stops: ["owner_phone", "gateway", "lock"] });
    expect(route([event(4, "bulb", "203.0.113.7")])).toMatchObject({ to: "internet", stops: ["bulb", "gateway"] });
  });

  test("only a recorded request that just arrived is drawn, and an attack goes before normal traffic", () => {
    const blocked = event(1, "attacker", "lock", { decision: "block", outcome: "blocked" });
    expect(route([])).toBeNull();
    expect(route([blocked], [])).toBeNull();
    expect(route([blocked], [{ from: 1, to: 1, at: now - 60_000 }])).toBeNull();
    expect(route([event(1, "attacker", "lock", { origin: "verifier" })])).toBeNull();
    expect(route([blocked, event(2, "hub", "bulb")])).toMatchObject({ event: 1, kind: "blocked" });
    const owner = (seq: number) => event(seq, "owner_phone", "lock", { path: "/unlock", auth: "accepted" });
    expect(route([blocked, owner(2)])).toMatchObject({ event: 2, kind: "normal", stops: ["owner_phone", "gateway", "lock"] });
    expect(route([owner(1), { ...blocked, seq: 2 }])).toMatchObject({ event: 2, kind: "blocked" });
    expect(route([event(1, "hub", "bulb"), event(2, "owner_phone", "lock")])).toMatchObject({ event: 2 });
    // The routine of the house is not drawn, or the picture would never come to rest.
    expect(route([event(1, "hub", "bulb"), event(2, "owner_phone", "camera")])).toBeNull();
  });

  test("the door opens only for the owner's accepted login", () => {
    const login = { path: "/unlock", auth: "accepted" } as const;
    const opening = (e: GatewayEvent) => doorOpening(lab({ events: [e] }), arrived);
    expect(opening(event(5, "owner_phone", "lock", login))).toEqual({ event: 5, until: now - 500 + DOOR_OPEN_MS });
    expect(opening(event(5, "attacker", "lock", { path: "/unlock", auth: "rejected", token_sha256: "x" }))).toBeNull();
    for (const change of [{ auth: "rejected" }, { decision: "block", outcome: "blocked" }, { origin: "verifier" }, { path: "/status" }] as Partial<GatewayEvent>[]) {
      expect(opening(event(5, "owner_phone", "lock", { ...login, ...change })), JSON.stringify(change)).toBeNull();
    }
    expect(opening(event(5, "attacker", "lock", login))).toBeNull();
    // A page that is opened later does not open the door for an old request.
    expect(doorOpening(lab({ events: [event(5, "owner_phone", "lock", login)] }), [])).toBeNull();
  });

  test("devices, bulb and panel follow the lab, and an unknown bulb stays unknown", () => {
    const reached = (bulb: number) => ({ ...lab().boards!, reached: { ...lab().boards!.reached, bulb } });
    expect(sceneState(lab())).toMatchObject({ lamp: true, mode: "WATCH", lights: [true, false, false, false], online: { camera: true, attacker: false } });
    expect(sceneState(lab({ boards: reached(1) })).lamp).toBe(false);
    expect(sceneState(lab({ boards: null })).lamp).toBeNull();
    const block = { kind: "block", status: "active", source_ip: IPS.attacker } as LabState["actions"][number];
    expect(sceneState(lab({ actions: [block] }))).toMatchObject({ mode: "BLOCK", lights: [false, false, true, false], panel: ["BLOCK", "1 device"] });
    const words = (l: LabState, open = false) => Object.fromEntries(itemsOf(l, open).map((i) => [i.key, i.state]));
    expect(words(lab({ boards: null, actions: [block] }))).toMatchObject({ bulb: "On or off is not known", attacker: "Blocked", lock: "Locked", camera: "Connected" });
    expect(words(lab(), true).lock).toBe("Open for the owner");
  });

  test("the fake key is shown only where the record has it", () => {
    const honeytokens = [{ number: 1, event: 2, uses: [3, 4] }] as LabState["honeytokens"];
    const key = (e: GatewayEvent) => newestRoute(lab({ events: [e], honeytokens }), arrived, now)!.key;
    const divert = { decision: "divert", diverted_to: IPS.decoy_camera } as const;
    expect(key(event(1, "attacker", "camera", divert))).toBeNull();
    expect(key(event(2, "attacker", "camera", divert))).toBe("taken");
    expect(key(event(3, "attacker", "lock", { auth: "rejected", token_sha256: "x" }))).toBe("refused");
    expect(key(event(4, "attacker", "lock", { decision: "block", outcome: "blocked", token_sha256: "x" }))).toBe("stopped");
    // A wrong key that SENTINEL did not plant is not a fake key.
    expect(key(event(5, "attacker", "lock", { auth: "rejected", token_sha256: "y" }))).toBeNull();
    expect(newestRoute(lab({ events: [event(1, "attacker", "camera", divert)] }), arrived, now)!.asked).toBe("camera");
    expect(newestRoute(lab({ events: [event(1, "attacker", "decoy_camera")] }), arrived, now)!.asked).toBeNull();
  });

  test("of the requests that arrived together, the one the gateway acted on is drawn", () => {
    const divert = event(1, "attacker", "camera", { decision: "divert", diverted_to: IPS.decoy_camera });
    const events = [divert, event(2, "attacker", "lock", { ts: "2026-12-22T10:00:09+00:00", auth: "rejected" })];
    const incidents = [{ number: 1, score: 50, timeline: [{ rule: "passwords", src_ip: IPS.attacker, ts: events[1].ts, events: [2] }] }] as unknown as LabState["incidents"];
    const kind = (arrivals: typeof arrived) => newestRoute(lab({ events, incidents }), arrivals, now)!.kind;
    expect(kind(arrived)).toBe("diverted");
    expect(kind([{ from: 1, to: 1, at: now - 5000 }, { from: 2, to: 2, at: now - 100 }])).toBe("suspicious");
  });

  test("a scan reaches only devices that answered, in the recorded order", () => {
    const probes = [event(1, "attacker", "lock"), event(2, "attacker", "10.20.0.99", { outcome: "timeout" }), event(3, "attacker", "hub"), event(4, "attacker", "bulb", { outcome: "timeout" }), event(5, "attacker", "camera")];
    const incidents = (rule: string) => [{ number: 1, score: 15, timeline: [{ rule, src_ip: IPS.attacker, ts: TS, events: [1] }] }] as unknown as LabState["incidents"];
    const scan = (changes: Partial<LabState>, at = arrived) => newestScan(lab({ events: probes, ...changes }), at, now);
    expect(scan({ incidents: incidents("scanning") })).toEqual({ event: 5, last: 5, from: "attacker", reached: ["lock", "hub", "camera"] });
    expect(scan({ incidents: incidents("passwords") })).toBeNull();
    expect(scan({ incidents: [] })).toBeNull();
    expect(scan({ incidents: incidents("scanning") }, [])).toBeNull();
  });

  test("the camera follows the demo", () => {
    const at = (phase: string, n: number) => demoPlace({ phase, step: n, message: "" } as Parameters<typeof demoPlace>[0]);
    expect([0, 1, 2, 3, 4].map((n) => at("running", n))).toEqual(["home", "front", "front", "door", "front"]);
    expect(at("pausing", 4)).toBe("door"); // the step that just ran
    expect([at("done", 4), at("idle", 0), at("failed", 2)]).toEqual(["front", null, null]);
  });
});

type Effects = { playing: boolean; shield: boolean; key: boolean; ghost: boolean; scan: boolean; gate: boolean; dark: boolean; found: string[]; light: number };
type Stats = { effects: Effects; frames: number; drawn: string[]; angle: number; mode: string; looping: boolean; end: number[] | null; at: number[]; geometries: number; triangles: number };
const canvas = (page: Page) => page.locator(".home3d-canvas canvas");
const stats = (page: Page) => canvas(page).evaluate((el) => (el as unknown as { stats: () => Stats }).stats());
const endsAt = (page: Page, key: string) =>
  canvas(page).evaluate((el, k) => {
    const s = (el as unknown as { stats: () => { end: number[]; where: (key: string) => number[] } }).stats();
    return Math.hypot(...s.end.map((v, i) => v - s.where(k)[i])) < 0.01;
  }, key);
const drawn3d = async (page: Page) => {
  await expect.poll(() => stats(page).then((s) => s.frames), { timeout: 20_000 }).toBeGreaterThan(0);
};
async function open3d(page: Page) {
  await page.getByRole("button", { name: "3D home" }).click();
  await drawn3d(page);
}
const devices = (page: Page) => page.getByRole("button", { name: "Devices", exact: true });
const threeFiles = (page: Page) => {
  const big: string[] = [];
  page.on("response", async (r) => {
    if (r.url().endsWith(".js") && (await r.text().catch(() => "")).includes("WebGLRenderer")) big.push(r.url());
  });
  return big;
};

test.describe("the 3D home on the page", () => {
  // Drawing 3D without a graphics card is slow, so these do not run beside each other.
  test.describe.configure({ mode: "serial", timeout: 90_000 });

  test("a phone gets the 2D map first, and 3D is not downloaded before the press", async ({ page }) => {
    const loaded = threeFiles(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await open(page, "default");
    await expect(page.locator(".map > svg")).toBeVisible();
    await page.waitForTimeout(2500);
    expect(loaded).toEqual([]);
    await open3d(page);
    expect(loaded.length).toBeGreaterThan(0);
    await expect(page.locator(".map > svg")).toHaveCount(0);
    await page.getByRole("button", { name: "2D map" }).click();
    await expect(page.locator(".map > svg")).toBeVisible();
    await expect(canvas(page)).toHaveCount(0);
  });

  test("a computer with a graphics card gets 3D first, and the page works before the house is there", async ({ page }) => {
    let release = () => {};
    const held = new Promise<void>((done) => (release = done));
    await page.route("**/*.js", async (route) => {
      const response = await route.fetch();
      const body = await response.text();
      if (body.includes("WebGLRenderer")) await held;
      await route.fulfill({ response, body });
    });
    await open(page, "default");
    test.skip(await page.evaluate(() => !document.createElement("canvas").getContext("webgl2", { failIfMajorPerformanceCaveat: true })), "no graphics card here");
    await expect(page.locator(".home3d-wait")).toBeVisible();
    await step(page, 1).click();
    await expect(step(page, 1)).toContainText("Done:");
    release();
    await drawn3d(page);
    await page.unrouteAll({ behavior: "wait" });
    // The visitor's own choice is kept.
    await page.getByRole("button", { name: "2D map" }).click();
    await page.reload();
    await expect(page.locator(".map > svg")).toBeVisible();
    await expect(page.getByRole("button", { name: "2D map" })).toHaveAttribute("aria-pressed", "true");
  });

  for (const size of [{ width: 1366, height: 768 }, { width: 1440, height: 900 }]) {
    test(`the house covers at least 45% of ${size.width} by ${size.height} during the whole demo`, async ({ page }) => {
      await page.setViewportSize(size);
      await open(page, "3d");
      await drawn3d(page);
      const seen: { share: number; bottom: number; clipped: string[]; view: string }[] = [];
      const look = async () =>
        seen.push({
          ...(await page.evaluate(() => {
            const box = document.querySelector(".home3d-canvas")!.getBoundingClientRect();
            const parts = [...document.querySelectorAll(".story, .lock-card, .attack, .risk, .decisions")];
            return {
              share: (box.width * box.height) / (innerWidth * innerHeight),
              bottom: document.querySelector("[role=tablist]")!.getBoundingClientRect().bottom,
              clipped: parts.filter((e) => e.scrollHeight > e.clientHeight + 1).map((e) => e.className),
            };
          })),
          view: (await stats(page)).mode,
        });
      await look();
      await page.getByRole("button", { name: "Run guided demo" }).click();
      await expect.poll(async () => (await look(), message(page).innerText()), { timeout: 60_000 }).toContain("All four steps ran");
      await look();
      expect(Math.min(...seen.map((s) => s.share))).toBeGreaterThanOrEqual(0.45);
      expect(Math.max(...seen.map((s) => s.bottom))).toBeLessThanOrEqual(size.height);
      expect(seen.flatMap((s) => s.clipped)).toEqual([]);
      // Compare opened by itself at the diversion, and closed again.
      const views = seen.map((s) => s.view);
      expect(views).toContain("compare");
      expect(views.at(-1)).toBe("house");
    });
  }

  for (const view of ["3d", "2d"] as const) {
    test(`a click that is on its way never lands on another device (${view})`, async ({ page }) => {
      await open(page, view);
      if (view === "3d") await drawn3d(page);
      await page.getByRole("button", { name: "Infected owner's phone" }).click();
      const card = page.locator(".decisions");
      const approve = card.getByRole("button", { name: "Approve" });
      await expect(approve).toBeEnabled();
      const box = (await approve.boundingBox())!;
      await step(page, 1).click();
      await expect(step(page, 1)).toContainText("Done:");
      const sent: string[] = [];
      page.on("request", (r) => /\/api\/actions\//.test(r.url()) && sent.push(r.url()));
      // Click where Approve was, in the very moment the attacker's diversion joins the list.
      const clicked = page.evaluate(
        ([x, y]) =>
          new Promise<string>((done) => {
            const list = document.querySelector(".decisions ul")!;
            new MutationObserver((_, watcher) => {
              if (!/Undo/.test(list.textContent ?? "")) return;
              watcher.disconnect();
              const hit = document.elementFromPoint(x, y)!.closest("button");
              hit?.click();
              done(hit?.getAttribute("aria-disabled") ?? "no button");
            }).observe(list, { childList: true });
          }),
        [box.x + box.width / 2, box.y + box.height / 2],
      );
      await step(page, 2).click();
      expect(await clicked).toBe("true");
      await expect(card.getByRole("button", { name: "Undo diversion" })).toBeEnabled();
      expect(sent).toEqual([]);
    });
  }

  test("a decision stays in sight, also with the device list open and in full screen", async ({ page }) => {
    await open(page, "3d");
    await drawn3d(page);
    await page.getByRole("button", { name: "Infected owner's phone" }).click();
    const approve = page.getByRole("button", { name: "Approve" }).first();
    await expect(approve).toBeInViewport({ ratio: 1 });
    await devices(page).click();
    await expect(approve).toBeInViewport({ ratio: 1 });
    await approve.click({ trial: true }); // nothing lies on it
    await page.getByRole("button", { name: "Full screen", exact: true }).click();
    await expect(page.getByRole("button", { name: "Leave full screen" })).toBeVisible();
    await expect(page.locator(".only-full")).toBeInViewport({ ratio: 1 });
    await expect(page.locator(".only-full")).toHaveText("Controlled simulation. No real devices.");
    for (const part of [".lock-card", ".risk", ".decisions"]) await expect(page.locator(part)).toBeInViewport({ ratio: 1 });
    await approve.click();
    await expect(page.locator(".decisions")).toContainText("Undo");
  });

  test("paths, fake key and block in the house, and Compare during the diversion", async ({ page }) => {
    await open(page);
    await open3d(page);
    await attack(page, 3);
    await expect.poll(() => stats(page).then((s) => s.drawn)).toEqual(["attacker", "gateway", "decoy_camera"]);
    expect(await endsAt(page, "decoy_camera")).toBe(true);
    await page.getByRole("button", { name: "Compare both cameras" }).click();
    expect((await stats(page)).mode).toBe("compare");
    await expect(page.locator(".feed-names")).toContainText("Home camera, simulated view");
    await expect(page.locator(".feed-names")).toContainText("Decoy camera, simulated view");
    await page.getByRole("button", { name: "House", exact: true }).click();
    await step(page, 4).click();
    await expect(step(page, 4)).toContainText("Done:");
    await devices(page).click();
    const list = page.getByRole("list", { name: "Devices in the 3D home" });
    await expect(list.getByRole("button", { name: /Attacker's laptop/ })).toContainText("Blocked");
    await page.waitForTimeout(1000);
    expect((await stats(page)).angle).toBe(0); // the fake key moved nothing
    await step(page, 4).click();
    await expect.poll(() => stats(page).then((s) => s.drawn), { timeout: 15_000 }).toEqual(["attacker", "gateway"]);
    expect(await endsAt(page, "gateway")).toBe(true);
    expect((await stats(page)).angle).toBe(0);
    await expect(page.locator(".home3d .caption")).toContainText("stopped at the gateway");
  });

  test("each effect follows its event, ends, and undoing the block lights the laptop again", async ({ page }) => {
    await open(page);
    await open3d(page);
    const effects = () => stats(page).then((s) => s.effects);
    const press = async (n: number) => {
      await step(page, n).click();
      await expect(step(page, n)).toContainText("Done:");
    };
    await press(1);
    await expect.poll(async () => (await effects()).found.length, { timeout: 15_000 }).toBe(7);
    expect(await effects()).toMatchObject({ shield: false, key: false, ghost: false, dark: false });
    await press(2);
    // The attacker tries the devices in any order, so only step 3 is sure to have a diverted request.
    await press(3);
    await expect.poll(async () => (await effects()).ghost, { timeout: 15_000 }).toBe(true);
    await expect.poll(async () => (await effects()).key, { timeout: 15_000 }).toBe(true);
    await press(4);
    await expect.poll(async () => (await effects()).dark, { timeout: 15_000 }).toBe(true);
    expect((await effects()).shield).toBe(false);
    await step(page, 4).click();
    await expect.poll(async () => (await effects()).shield, { timeout: 15_000 }).toBe(true);
    // Afterwards nothing keeps drawing, and the light is normal again.
    await expect.poll(async () => { const s = await stats(page); return [s.effects.playing, s.looping, s.effects.light]; }, { timeout: 20_000 }).toEqual([false, false, 1]);
    await page.getByRole("button", { name: "Undo block" }).first().click();
    await expect.poll(async () => (await effects()).dark, { timeout: 15_000 }).toBe(false);
  });

  test("the gateway is named, and every signal is shown passing it", async ({ page }) => {
    await open(page, "3d");
    await drawn3d(page);
    const label = page.locator(".home3d-canvas .marker:visible", { hasText: "Gateway" });
    await expect(label).toHaveCount(1);
    const gate = () => stats(page).then((s) => s.effects.gate);
    await step(page, 1).click();
    await expect.poll(gate, { timeout: 15_000, intervals: [50] }).toBe(true);
    expect((await stats(page)).effects.scan).toBe(true);
    await expect.poll(gate, { timeout: 15_000 }).toBe(false);
    await page.getByRole("button", { name: "Owner opens the door" }).first().click();
    await expect.poll(gate, { timeout: 15_000, intervals: [50] }).toBe(true);
    await expect(page.locator(".home3d .caption")).toContainText("Smart lock, normal");
    await expect(label).toHaveCount(1);
    await page.getByLabel("Go to a room").selectOption("front");
    await page.waitForTimeout(1600);
    await expect(label).toHaveCount(1);
  });

  test("the demo has a start and an end: afterwards nothing moves and the last scene stays", async ({ page }) => {
    test.setTimeout(120_000);
    await open(page, "3d");
    await drawn3d(page);
    const box = page.locator(".decisions");
    await expect(box).toContainText("What is going on");
    await page.getByRole("button", { name: "Run guided demo" }).click();
    await expect(box).toContainText("Part 1 of 5");
    const parts = new Set<string>();
    await expect.poll(async () => { const t = await box.innerText(); parts.add(t.match(/Part \d/)?.[0] ?? ""); return t; }, { timeout: 60_000, intervals: [150] }).toMatch(/Finished in 0:\d\d/);
    expect([1, 2, 3, 4].filter((n) => !parts.has(`Part ${n}`))).toEqual([]);
    await expect.poll(() => stats(page).then((s) => s.looping), { timeout: 20_000 }).toBe(false);
    // Longer than a request counts as new, and longer than three routine requests of the house take.
    const seen = [];
    for (let i = 0; i < 26; i += 1) {
      const s = await stats(page);
      seen.push([s.effects.playing, s.effects.shield, s.drawn.join()].join());
      await page.waitForTimeout(500);
    }
    expect([...new Set(seen)]).toEqual(["false,true,attacker,gateway"]);
    await expect(page.locator(".home3d .caption")).toContainText("End of the demo");
    await expect(box.getByRole("button", { name: "Undo block" })).toBeInViewport({ ratio: 1 });
  });

  test("with reduced motion the result is shown without movement", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await open(page);
    await open3d(page);
    await attack(page, 4);
    await step(page, 4).click();
    await expect.poll(() => stats(page).then((s) => s.effects.shield), { timeout: 15_000 }).toBe(true);
    expect((await stats(page)).effects).toMatchObject({ playing: false, dark: true, key: false, light: 1 });
  });

  test("the door opens for the owner and shuts again, and the guest switches the bulb", async ({ page }) => {
    await open(page);
    await open3d(page);
    await devices(page).click();
    const lock = page.locator(".home3d-list").getByRole("button", { name: /Smart lock/ });
    const bulb = page.locator(".home3d-list").getByRole("button", { name: /Smart bulb/ });
    await expect(lock).toContainText("Locked");
    await page.getByRole("button", { name: "Owner opens the door" }).first().click();
    await expect.poll(() => stats(page).then((s) => s.angle)).toBeGreaterThan(1.3);
    await expect(lock).toContainText("Open for the owner");
    await expect.poll(() => stats(page).then((s) => s.angle), { timeout: 15_000 }).toBe(0);
    await expect(lock).toContainText("Locked");
    await expect(bulb).toContainText("On");
    await page.getByRole("button", { name: "Guest visit" }).click();
    await expect(bulb).toContainText("Off");
    // It only shows: watching in 3D gave nobody a score or a block.
    expect((await serverState(page)).actions).toEqual([]);
  });

  test("devices can be picked with the keyboard", async ({ page }) => {
    await open(page);
    await open3d(page);
    const before = (await stats(page)).at;
    await devices(page).focus();
    await page.keyboard.press("Enter");
    const speaker = page.locator(".home3d-list").getByRole("button", { name: /Smart speaker/ });
    await speaker.focus();
    await page.keyboard.press("Enter");
    await expect(speaker).toHaveAttribute("aria-pressed", "true");
    await expect(page.locator(".home3d .caption")).toContainText("Smart speaker: Connected.");
    await expect.poll(() => stats(page).then((s) => s.at)).not.toEqual(before);
    await page.keyboard.press("Tab");
    await expect(page.locator(".home3d-list button:focus")).toHaveCount(1);
  });

  test("without WebGL the 2D map stays, with one line", async ({ page }) => {
    await page.addInitScript(() => {
      const original = HTMLCanvasElement.prototype.getContext;
      HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement, kind: string, ...rest: unknown[]) {
        return kind.startsWith("webgl") ? null : (original as (...a: unknown[]) => unknown).call(this, kind, ...rest);
      } as never;
    });
    await open(page);
    await page.getByRole("button", { name: "3D home" }).click();
    await expect(page.locator(".map")).toContainText("3D could not start on this device, so this is the 2D map.");
    await attack(page);
    await expect(wires(page, "blocked").or(wires(page, "suspicious")).first()).toBeVisible();
  });

  test("when the 3D files cannot be loaded, the 2D map stays", async ({ page }) => {
    await open(page);
    await page.route("**/*.js", (r) => r.abort());
    await page.getByRole("button", { name: "3D home" }).click();
    await expect(page.locator(".map")).toContainText("3D could not start on this device");
    await expect(page.locator(".map > svg")).toBeVisible();
  });

  test("opening and closing five times gives the same house and leaves nothing running", async ({ page }) => {
    const problems: string[] = [];
    page.on("console", (m) => ["error", "warning"].includes(m.type()) && problems.push(m.text()));
    page.on("pageerror", (e) => problems.push(String(e)));
    await open(page);
    const houses: number[][] = [];
    const old = [];
    for (let i = 0; i < 5; i += 1) {
      await open3d(page);
      const { geometries, triangles } = await stats(page);
      houses.push([geometries, triangles]);
      old.push(await canvas(page).elementHandle());
      await page.getByRole("button", { name: "2D map" }).click();
      await expect(canvas(page)).toHaveCount(0);
    }
    await page.waitForTimeout(500);
    for (const was of old) {
      expect(
        await was!.evaluate((el) => {
          const c = el as HTMLCanvasElement & { stats: () => Stats };
          return [c.getContext("webgl2")!.isContextLost(), c.stats().looping];
        }),
      ).toEqual([true, false]);
    }
    expect(new Set(houses.map(String)).size).toBe(1);
    expect(problems).toEqual([]);
  });

  test("the guided demo works in 3D, at laptop and phone size", async ({ page }) => {
    for (const size of [{ width: 1366, height: 768 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(size);
      await open(page);
      await open3d(page);
      const seen = new Set<string>();
      await page.getByRole("button", { name: "Run guided demo" }).click();
      await expect
        .poll(async () => {
          seen.add((await stats(page)).at.map((v) => v.toFixed(1)).join());
          return message(page).innerText();
        }, { timeout: 60_000 })
        .toContain("All four steps ran");
      expect(seen.size).toBeGreaterThanOrEqual(3); // the whole house, the decoy and the lock
      expect((await stats(page)).angle).toBe(0);
      expect(await noSidewaysScroll(page)).toBe(true);
    }
  });
});
