import type { GatewayEvent, LabState } from "../api";
import { panelLine } from "../boards/queue";
import type { DemoState } from "../demo";
import { labelOf } from "../describe";
import { flowsFrom, LIVE_MS, type FlowKind } from "../flows";
import { stateOf } from "../nodeState";
import type { Arrival } from "../useLab";

// Turns the lab into what the 3D home shows. It only reads: the server has
// already decided everything here.

export type SceneState = {
  /** Which devices are connected, by the names the model uses. */
  online: Record<string, boolean>;
  /** Null when the server does not say whether the bulb is on. */
  lamp: boolean | null;
  mode: "WATCH" | "DIVERT" | "BLOCK";
  /** The four lamps of the status panel: watch, divert, block, and a spare one. */
  lights: [boolean, boolean, boolean, false];
  panel: [string, string];
};

/** `stops` are the places the request got to. A blocked one ends at the gateway. */
export type Route = { event: number; from: string; to: string; kind: FlowKind; stops: string[] };

/** The bulb starts switched on. The server counts the requests that switched it. */
export const bulbOn = (lab: LabState): boolean | null => (lab.boards ? lab.boards.reached.bulb % 2 === 0 : null);

export function sceneState(lab: LabState): SceneState {
  const [, mode, count] = panelLine(lab.actions).split(" ") as [string, SceneState["mode"], string];
  return {
    online: Object.fromEntries(lab.home.map((d) => [d.key, d.connected])),
    lamp: bulbOn(lab),
    mode,
    lights: [mode === "WATCH", mode === "DIVERT", mode === "BLOCK", false],
    panel: [mode, mode === "WATCH" ? "no response" : `${count} ${count === "1" ? "device" : "devices"}`],
  };
}

/**
 * The newest request that reached this page a moment ago. One that is not normal goes
 * first, so everyday traffic does not hide it. Only the owner at the door replaces it.
 */
export function newestRoute(lab: LabState, arrivals: Arrival[], now: number): Route | null {
  const recent = arrivals.filter((a) => now - a.at < LIVE_MS);
  const flows = flowsFrom(
    lab.events.filter((e) => recent.some((a) => e.seq >= a.from && e.seq <= a.to)),
    lab,
  );
  const unusual = flows.filter((f) => f.kind !== "normal");
  const newest = (unusual.length > 0 ? unusual : flows).reduce<(typeof flows)[number] | null>(
    (best, f) => (best && best.events.at(-1)! > f.events.at(-1)! ? best : f),
    null,
  );
  if (!newest) return null;
  const door = doorOpening(lab, recent);
  if (door && door.event > newest.events.at(-1)!) {
    return { event: door.event, from: "owner_phone", to: "lock", kind: "normal", stops: ["owner_phone", "gateway", "lock"] };
  }
  const { from, to, kind } = newest;
  // The internet is outside the model, so that line ends or starts at the gateway.
  const places = kind === "blocked" ? [from, "gateway"] : [from, "gateway", to];
  const stops = places.filter((p, i) => p !== "internet" && p !== places[i - 1]);
  return { event: newest.events.at(-1)!, from, to, kind, stops };
}

export const DOOR_OPEN_MS = 5000;

const openedDoor = (e: GatewayEvent, lab: LabState) => {
  const ip = (key: string) => lab.home.find((d) => d.key === key)?.ip;
  return (
    e.origin === "home" && e.src_ip === ip("owner_phone") && e.dst_ip === ip("lock") && e.path === "/unlock" &&
    e.decision === "allow" && e.outcome === "answered" && e.auth === "accepted"
  );
};

/** The owner's accepted login on the lock, and until when the door stays open for it. */
export function doorOpening(lab: LabState, arrivals: Arrival[]): { event: number; until: number } | null {
  const last = lab.events.findLast((e) => openedDoor(e, lab));
  const arrival = last && arrivals.find((a) => last.seq >= a.from && last.seq <= a.to);
  return last && arrival ? { event: last.seq, until: arrival.at + DOOR_OPEN_MS } : null;
}

/** Where the camera goes in the guided demo. The whole house stays in view wherever a path crosses it. Null leaves it where the visitor put it. */
export function demoPlace({ phase, step }: DemoState): string | null {
  if (phase === "done") return "home";
  if (phase !== "running" && phase !== "pausing") return null;
  // In a pause, `step` is already the next one.
  return ["home", "home", "decoy_camera", "lock", "home"][phase === "pausing" ? step - 1 : step] ?? null;
}

export type Item = { key: string; name: string; state: string };

/** Everything that can be picked in the house, in words. */
export function itemsOf(lab: LabState, doorOpen: boolean): Item[] {
  const { lamp, mode } = sceneState(lab);
  const extra: Record<string, string> = {
    lock: doorOpen ? "Open for the owner" : "Locked",
    bulb: lamp === null ? "On or off is not known" : lamp ? "On" : "Off",
  };
  // The attacker first: that is the one to watch.
  const home = [...lab.home].sort((a, b) => Number(b.key === "attacker") - Number(a.key === "attacker"));
  return [
    ...home.map((d) => {
      const { note } = stateOf(d.key, lab);
      return { key: d.key, name: labelOf(d), state: note || extra[d.key] || "Connected" };
    }),
    { key: "gateway", name: "Gateway", state: `${mode} mode` },
    { key: "panel", name: "Status panel", state: `Shows ${mode}` },
  ];
}
