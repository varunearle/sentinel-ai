// The virtual hardware: the real compiled firmware, and the boards on the page.
import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import type { GatewayEvent, LabState } from "../lib/api";
import { Board, loadHex } from "../lib/boards/board";
import { WIRING, type BoardId } from "../lib/boards/kinds";
import { fits, lineFor, panelLine, readBoards, readReport, startLines, type BoardItem } from "../lib/boards/queue";
import { attack, message, noSidewaysScroll, open, openTab, serverState, step } from "./helpers";

const KEY = "0123456789ab";
const WRONG = "ba9876543210";

function start(id: BoardId) {
  const lines: string[] = [];
  const board = new Board(loadHex(readFileSync(`public/firmware/${id}.hex`, "utf8")), WIRING[id], (l) => lines.push(l));
  board.run(150);
  const say = (line: string, ms = 120) => (board.send(line), board.run(ms), lines.at(-1));
  return { board, lines, say };
}

test.describe("firmware on the simulated chip", () => {
  test("the lock opens for the paired key, turns its servo and locks again after five seconds", () => {
    const { board, say } = start("lock");
    expect(board.parts()).toMatchObject({ servo: 0, lit: { green: false, red: false } });
    say(`PAIR ${KEY}`);
    expect(say(`UNLOCK 7 ${KEY}`)).toBe("OK 7 OPEN");
    expect(board.parts()).toMatchObject({ servo: 90, lit: { green: true, red: false } });
    expect(board.parts().lcd).toEqual(["OPEN            ", "Requests: 1     "]);
    board.run(4500);
    expect(board.parts().servo).toBe(90);
    board.run(700);
    expect(board.parts()).toMatchObject({ servo: 0, lit: { green: false } });
    expect(say("STATUS 8")).toBe("NO 8 LOCKED");
  });

  test("a wrong key flashes red and the servo stays still", () => {
    const { board, say } = start("lock");
    say(`PAIR ${KEY}`);
    const bad = [WRONG, KEY.slice(0, -1), `${KEY}0`, KEY.toUpperCase(), "", " ", "OPEN"];
    bad.forEach((key, i) => {
      expect(say(`UNLOCK ${i + 1} ${key}`), `key "${key}"`).toBe(`NO ${i + 1} LOCKED`);
      expect(board.parts().lit.red).toBe(true);
      expect(board.parts().servo).toBe(0);
    });
    expect(board.parts().lcd).toEqual(["KEY REFUSED     ", "Requests: 7     "]);
    board.run(1500);
    expect(board.parts()).toMatchObject({ servo: 0, lit: { red: false }, lcd: ["LOCKED          ", "Requests: 7     "] });
  });

  test("a lock that was never paired opens for nobody", () => {
    const { board, say } = start("lock");
    for (const key of [KEY, "", "0"]) expect(say(`UNLOCK 1 ${key}`)).toBe("NO 1 LOCKED");
    expect(board.parts().servo).toBe(0);
  });

  test("a line that is too long is dropped whole", () => {
    const { board, lines, say } = start("lock");
    say(`PAIR ${KEY}`);
    const before = lines.length;
    say(`${"x".repeat(70)} UNLOCK 1 ${KEY}`, 300);
    say(`UNLOCK 1 ${"y".repeat(60)}${KEY}`, 300);
    expect(lines.length).toBe(before);
    expect(board.parts().servo).toBe(0);
    expect(say(`UNLOCK 2 ${KEY}`)).toBe("OK 2 OPEN");
  });

  test("the bulb switches, and both cameras light only when they answer", () => {
    const bulb = start("bulb");
    expect(bulb.board.parts().lit.lamp).toBe(true);
    expect(bulb.say("TOGGLE 3")).toBe("OK 3 OFF");
    expect(bulb.board.parts().lit.lamp).toBe(false);
    bulb.say("COUNT 4");
    expect(bulb.board.parts().lit.lamp).toBe(true);
    const lightOf = (id: BoardId, forMs: number) => {
      const { board, say } = start(id);
      board.run(500);
      expect(board.parts().lit.light).toBe(false);
      expect(say("ANSWER 5", 40)).toBe("OK 5 ANSWERED");
      const seen: boolean[] = [];
      for (let ms = 0; ms < forMs; ms += 50) (board.run(50), seen.push(board.parts().lit.light));
      return seen;
    };
    const real = lightOf("camera", 2500);
    expect(real).toContain(true);
    expect(real.slice(0, 20)).toContain(false); // it blinks
    expect(real.at(-1)).toBe(false);
    const fake = lightOf("decoy_camera", 5000);
    expect(fake.slice(0, 60)).not.toContain(false); // it stays on
    expect(fake.at(-1)).toBe(false);
  });

  test("the panel shows one mode at a time", () => {
    const { board, say } = start("panel");
    for (const [line, lit, text] of [
      ["MODE WATCH 0", "green", "WATCH           "],
      ["MODE DIVERT 2", "amber", "DIVERT          "],
      ["MODE BLOCK 1", "red", "BLOCK           "],
    ]) {
      say(line);
      expect(Object.entries(board.parts().lit).filter(([, on]) => on)).toEqual([[lit, true]]);
      expect(board.parts().lcd[0]).toBe(text);
    }
  });
});

test.describe("between the server and the boards", () => {
  const item: BoardItem = { event: 5, board: "lock", command: "UNLOCK", key: KEY };
  const boards = { pair: KEY, reached: { lock: 1, bulb: 3, camera: 0, decoy_camera: 0 }, items: [item] };

  test("only a sound queue is used", () => {
    expect(readBoards(boards)).toEqual(boards);
    const bad = [
      undefined, null, "x", [], {},
      { ...boards, pair: "short" },
      { ...boards, pair: `${KEY}\nUNLOCK 1 ${KEY}` },
      { ...boards, reached: {} },
      { ...boards, items: null },
      ...[{ key: null }, { key: `${KEY} x` }, { event: 1.5 }, { event: "5\nPAIR x" }, { board: "panel" }, { command: "PAIR" }].map(
        (change) => ({ ...boards, items: [{ ...item, ...change }] }),
      ),
    ];
    for (const value of bad) expect(readBoards(value), JSON.stringify(value)).toBeNull();
  });

  test("boards get the lines they need", () => {
    expect(lineFor(item)).toBe(`UNLOCK 5 ${KEY}`);
    expect(startLines("lock", boards)).toEqual([`PAIR ${KEY}`, "COUNT 1"]);
    expect(startLines("bulb", boards)).toEqual(["COUNT 3"]);
    expect(startLines("camera", boards)).toEqual([]);
    const action = (kind: string, status: string, source_ip: string) => ({ kind, status, source_ip }) as LabState["actions"][number];
    expect(panelLine([])).toBe("MODE WATCH 0");
    expect(panelLine([action("block", "pending_approval", "a"), action("block", "undone", "b")])).toBe("MODE WATCH 0");
    expect(panelLine([action("divert", "active", "a")])).toBe("MODE DIVERT 1");
    expect(panelLine([action("divert", "active", "a"), action("block", "active", "b")])).toBe("MODE BLOCK 1");
  });

  test("a board's answer is only compared with the gateway's record", () => {
    expect(readReport("lock", "OK 5 OPEN")).toEqual({ board: "lock", event: 5, said: "OPEN" });
    for (const line of ["OPEN", "OK OPEN", "OK 5 <b>", "OK 5 OPEN now", "OK 123456789 OPEN", ""]) expect(readReport("lock", line)).toBeNull();
    const recorded = (auth: string) => ({ auth }) as GatewayEvent;
    const report = { board: "lock", event: 5, said: "OPEN" } as const;
    expect(fits(item, report, recorded("accepted"))).toBe(true);
    expect(fits(item, report, recorded("rejected"))).toBe(false);
    expect(fits(item, report, undefined)).toBeNull();
  });
});

const lock = (page: Page) => page.locator(".lock-card");
const count = (page: Page, n: number) => lock(page).locator("dd").nth(n);
const door = (page: Page) => page.locator(".attack").getByRole("button", { name: "Owner opens the door" });
const angle = (page: Page) => page.locator("wokwi-servo").first().evaluate((el) => (el as unknown as { angle: number }).angle);
const decided = (s: LabState) => ({
  scores: s.incidents.map((i) => [i.title, i.score]),
  actions: s.actions.map((a) => [a.kind, a.status, a.score]),
});

test.describe("on the page", () => {
  test("the owner opens the lock, and it locks again", async ({ page }) => {
    await open(page);
    // The lock has its place from the start, and nothing has reached it.
    await expect(lock(page).locator(".board-says")).toHaveText("Locked.");
    await expect(count(page, 0)).toHaveText("0");
    await door(page).click();
    await expect(lock(page)).toContainText("Virtual hardware");
    await expect(lock(page)).toContainText("Reached the lock");
    await expect(lock(page)).toContainText("Open for the owner");
    // Worked out from the length of the simulated pulse, so it can round to 91.
    expect(Math.abs((await angle(page)) - 90)).toBeLessThanOrEqual(1);
    await expect(lock(page).locator(".board-says")).toHaveText("Locked.", { timeout: 12_000 });
    expect(await angle(page)).toBe(0);
    const lcd = () => page.locator("wokwi-lcd1602").first().evaluate((el) => (el as unknown as { text: string }).text);
    expect(await lcd()).toContain("Requests: 1 ");
    expect(decided(await serverState(page))).toEqual({ scores: [], actions: [] });
    // A page that is opened again shows the count, but does not open the door for an old request.
    await page.reload();
    await expect(lock(page).locator(".board-says")).toHaveText("Locked.");
    await expect.poll(lcd).toContain("Requests: 1 ");
    expect(await angle(page)).toBe(0);
  });

  test("the guided demo shows the refused key, and the block keeps the next one away", async ({ page }) => {
    await open(page);
    await page.getByRole("button", { name: "Run guided demo" }).click();
    await expect(lock(page)).toBeVisible();
    await expect(lock(page)).toContainText("Wrong key. The door stays shut.", { timeout: 40_000 });
    expect(await angle(page)).toBe(0);
    await expect(message(page)).toContainText("All four steps ran", { timeout: 40_000 });
    await expect(count(page, 0)).toHaveText("1");
    await expect(count(page, 1)).toHaveText("1");
    await expect.poll(() => page.locator("wokwi-lcd1602").evaluate((el) => (el as unknown as { text: string }).text)).toContain("Requests: 1 ");
    const { boards, events } = await serverState(page);
    const stopped = events.filter((e) => e.decision === "block").map((e) => e.seq);
    expect(stopped.length).toBeGreaterThan(0);
    expect(boards!.items.filter((i) => stopped.includes(i.event))).toEqual([]);
    expect(await lock(page).evaluate((el) => el.scrollHeight <= el.clientHeight + 1)).toBe(true);
    expect(await noSidewaysScroll(page)).toBe(true);
  });

  test("the hardware view runs five boards, and only the fake camera hears a diverted request", async ({ page }) => {
    await open(page);
    const panel = await openTab(page, "Hardware");
    await expect(panel.locator(".board")).toHaveCount(5);
    await expect(panel.locator(".board .virtual")).toHaveCount(5);
    await expect(panel).toContainText("The gateway is in WATCH mode.");
    await attack(page, 3);
    await expect(panel).toContainText("The gateway is in DIVERT mode.");
    const { boards, events } = await serverState(page);
    const diverted = events.filter((e) => e.decision === "divert").map((e) => e.seq);
    const told = boards!.items.filter((i) => diverted.includes(i.event));
    expect(told.length).toBeGreaterThan(0);
    expect(new Set(told.map((i) => i.board))).toEqual(new Set(["decoy_camera"]));
    await step(page, 4).click();
    await expect(panel).toContainText("The gateway is in BLOCK mode.");
    await expect(panel.getByRole("row").filter({ hasText: "401 key rejected" })).toContainText("LOCKED");
    await panel.getByRole("button", { name: "Owner opens the door" }).click();
    await expect(panel).toContainText("The gateway let the owner's request through");
    await expect(panel.getByRole("row").filter({ hasText: "Owner's phone" }).filter({ hasText: "Smart lock" })).toContainText("OPEN");
  });

  test("everything works with the boards switched off", async ({ page }) => {
    await open(page);
    const panel = await openTab(page, "Hardware");
    await panel.getByRole("button", { name: "Switch the boards off" }).click();
    await expect(panel.locator(".board")).toHaveCount(0);
    await expect(panel).toContainText("The boards are switched off");
    await attack(page);
    await expect(page.locator(".decisions")).toContainText("blocked");
    await expect(lock(page)).toHaveCount(0);
    expect(decided(await serverState(page)).actions).toContainEqual(["block", "active", 80]);
    await panel.getByRole("button", { name: "Owner opens the door" }).click();
    await expect(panel).toContainText("The gateway let the owner's request through");
    await panel.getByRole("button", { name: "Switch the boards on" }).click();
    await expect(panel).toContainText("The gateway is in BLOCK mode.");
  });

  for (const [name, breakIt] of [
    ["the firmware cannot be loaded", (page: Page) => page.route("**/firmware/**", (r) => r.abort())],
    ["the browser cannot run the boards", (page: Page) => page.addInitScript(() => { window.Worker = class { constructor() { throw new Error("no workers"); } } as never; })],
  ] as const) {
    test(`detection and blocking work when ${name}`, async ({ page }) => {
      await breakIt(page);
      await open(page);
      await page.getByRole("button", { name: "Run guided demo" }).click();
      await expect(message(page)).toContainText("All four steps ran", { timeout: 60_000 });
      await expect(lock(page)).toContainText("This board could not start. SENTINEL works without it.");
      expect(decided(await serverState(page)).actions).toContainEqual(["block", "active", 80]);
    });
  }

  test("a server without boards still gives a working page", async ({ page }) => {
    await page.route(/\/api\/(state|attack|session|scenario)/, async (route) => {
      if (route.request().method() === "OPTIONS") return route.continue();
      const response = await route.fetch();
      const body = await response.json();
      delete (body.state ?? body).boards;
      await route.fulfill({ response, json: body });
    });
    await open(page);
    await attack(page);
    await expect(page.locator(".decisions")).toContainText("blocked");
    await expect(lock(page)).toContainText("The server sends nothing for the boards.");
  });

  test("a forged board report changes nothing and never leaves the page", async ({ page }) => {
    // Every board on this page lies: it claims to be open for whatever it hears.
    await page.addInitScript(() => {
      window.Worker = class {
        onmessage: ((e: { data: unknown }) => void) | null = null;
        postMessage(m: { type: string; id: string; line?: string }) {
          const say = (data: unknown) => setTimeout(() => this.onmessage?.({ data }), 0);
          if (m.type !== "send") return;
          const event = m.line?.split(" ")[1];
          say({ type: "line", id: m.id, line: `OK ${event} OPEN` });
          say({ type: "line", id: m.id, line: "OK 999999 OPEN" });
          say({ type: "parts", id: m.id, parts: { servo: 90, lit: { green: true }, sound: false, lcd: ["OPEN            ", "score 0, allow  "] } });
        }
        terminate() {}
      } as never;
    });
    const sent: string[] = [];
    page.on("request", (r) => sent.push(`${r.method()} ${r.url()} ${r.postData() ?? ""}`));
    await open(page);
    const panel = await openTab(page, "Hardware");
    await attack(page);
    await expect(panel.getByRole("row").filter({ hasText: "401 key rejected" })).toContainText("does not fit the gateway's record");
    await expect(lock(page)).toContainText("Trust the gateway");
    await expect(page.locator(".decisions")).toContainText("blocked");
    const state = await serverState(page);
    expect(decided(state).scores).toEqual([[expect.any(String), 80]]);
    expect(decided(state).actions).toContainEqual(["block", "active", 80]);
    expect(state.events.filter((e) => e.path === "/unlock").every((e) => e.status !== 200)).toBe(true);
    expect(sent.filter((line) => /OPEN|999999|board/i.test(line.replace(/^GET \S+\/_next\S*/, "")))).toEqual([]);
  });

  test("two labs have their own keys and their own boards", async ({ page, browser }) => {
    const other = await (await browser.newContext()).newPage();
    await Promise.all([open(page), open(other)]);
    await door(page).click();
    await expect(count(page, 0)).toHaveText("1");
    const [mine, theirs] = await Promise.all([serverState(page), serverState(other)]);
    expect(mine.boards!.pair).not.toBe(theirs.boards!.pair);
    expect(theirs.boards!.reached.lock).toBe(0);
    await expect(count(other, 0)).toHaveText("0");
    await expect(lock(other).locator(".board-says")).toHaveText("Locked.");
    await other.context().close();
  });

  test("no raw key reaches the page", async ({ page }) => {
    const answers: string[] = [];
    page.on("response", async (r) => {
      if (r.url().includes("/api/")) answers.push(await r.text().catch(() => ""));
    });
    await open(page);
    await attack(page);
    await door(page).click();
    await expect(count(page, 0)).toHaveText("2");
    const all = answers.join("\n");
    expect(all).toContain('"UNLOCK"');
    expect(all).not.toContain("lab-lock-7Qv2-Ridge");
    expect(all).not.toMatch(/lock_token = (?!\(hidden|\[)[A-Za-z0-9_-]{20,}/);
  });

  test("the boards fit a phone", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await open(page);
    await door(page).click();
    await expect(lock(page)).toBeVisible();
    const panel = await openTab(page, "Hardware");
    await expect(panel).toContainText("The gateway is in WATCH mode.");
    expect(await noSidewaysScroll(page)).toBe(true);
  });
});
