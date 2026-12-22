import type { GatewayEvent, LabState } from "../api";
import { panelLine } from "../boards/queue";
import type { DemoState } from "../demo";
import { isProbe, labelOf } from "../describe";
import { flowsFrom, incidentOf, LIVE_MS, nodeOf, type Flow, type FlowKind } from "../flows";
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
  /** The gateway stops everything the attacker's laptop sends. */
  attackerBlocked: boolean;
};

/** What the request did with a fake key: got it from the decoy, was refused with it, or was stopped with it. */
export type FakeKey = "taken" | "refused" | "stopped" | null;
/** `stops` are the places the request got to. A blocked one ends at the gateway. `asked` is the device a diverted one wanted. */
export type Route = {
  event: number;
  from: string;
  to: string;
  kind: FlowKind;
  stops: string[];
  key: FakeKey;
  asked: string | null;
};
/** `reached` are the devices the scan got to, in the order of the gateway's record. */
export type Scan = { event: number; last: number; from: string; reached: string[] };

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
    attackerBlocked: stateOf("attacker", lab).mark === "blocked",
  };
}

// What the devices in the house ask each other all day, one request every few seconds.
// It is in the Gateway Log. Drawn here, it would look like an attack that never ends.
const ROUTINE = ["owner_phone>bulb", "owner_phone>camera", "owner_phone>hub", "hub>lock", "hub>speaker", "hub>bulb", "speaker>internet"];
const isRoutine = (f: Flow) => f.kind === "normal" && ROUTINE.includes(`${f.from}>${f.to}`);

/**
 * The newest request that reached this page a moment ago. One that is not normal goes
 * first, and the routine of the house is left out. Only the owner at the door replaces it.
 */
export function newestRoute(lab: LabState, arrivals: Arrival[], now: number): Route | null {
  const recent = arrivals.filter((a) => now - a.at < LIVE_MS);
  const flows = flowsFrom(
    lab.events.filter((e) => recent.some((a) => e.seq >= a.from && e.seq <= a.to)),
    lab,
  ).filter((f) => !isRoutine(f));
  const unusual = flows.filter((f) => f.kind !== "normal");
  const newer = (a: Flow | null, b: Flow) => (a && a.events.at(-1)! > b.events.at(-1)! ? a : b);
  const last = (unusual.length > 0 ? unusual : flows).reduce(newer, null as Flow | null);
  // Of the requests that arrived together, the one the gateway acted on says the most.
  const together = last && recent.find((a) => last.events.at(-1)! >= a.from && last.events.at(-1)! <= a.to);
  const acted = unusual.filter((f) => ["diverted", "blocked"].includes(f.kind) && together && f.events.at(-1)! >= together.from);
  const newest = acted.reduce(newer, null as Flow | null) ?? last;
  if (!newest) return null;
  const door = doorOpening(lab, recent);
  if (door && door.event > newest.events.at(-1)!) {
    return { event: door.event, from: "owner_phone", to: "lock", kind: "normal", stops: ["owner_phone", "gateway", "lock"], key: null, asked: null };
  }
  const { from, to, kind } = newest;
  // The internet is outside the model, so that line ends or starts at the gateway.
  const places = kind === "blocked" ? [from, "gateway"] : [from, "gateway", to];
  const stops = places.filter((p, i) => p !== "internet" && p !== places[i - 1]);
  const request = lab.events.find((e) => e.seq === newest.events.at(-1))!;
  const asked = kind === "diverted" ? nodeOf(request.dst_ip, lab.home) : null;
  return { event: request.seq, from, to, kind, stops, key: fakeKeyOf(request, lab), asked: asked === to ? null : asked };
}

function fakeKeyOf(event: GatewayEvent, lab: LabState): FakeKey {
  if (lab.honeytokens.some((h) => h.event === event.seq)) return "taken";
  // The server fills in the mark only for a key that it planted itself.
  if (!lab.honeytokens.some((h) => h.uses.includes(event.seq))) return null;
  if (event.decision === "block") return "stopped";
  return event.auth === "rejected" ? "refused" : null;
}

/** The last event the same device sent in the same second. */
const burstEnd = (e: GatewayEvent, lab: LabState) =>
  lab.events.findLast((o) => o.src_ip === e.src_ip && Math.abs(Date.parse(o.ts) - Date.parse(e.ts)) <= 1000)?.seq ?? e.seq;

/** The scan that reached this page a moment ago, if a rule recognised one. */
export function newestScan(lab: LabState, arrivals: Arrival[], now: number): Scan | null {
  const recent = arrivals.filter((a) => now - a.at < LIVE_MS);
  const isScan = (e: GatewayEvent) =>
    e.origin !== "verifier" && e.auth === "none" && e.decision === "allow" && incidentOf(e, lab.incidents) !== null &&
    lab.incidents.some((i) => i.timeline.some((t) => isProbe(t.rule) && t.src_ip === e.src_ip && Math.abs(Date.parse(e.ts) - Date.parse(t.ts)) <= 1000));
  const probes = lab.events.filter((e) => recent.some((a) => e.seq >= a.from && e.seq <= a.to) && isScan(e));
  const last = probes.at(-1);
  if (!last) return null;
  const from = nodeOf(last.src_ip, lab.home);
  const own = probes.filter((e) => e.src_ip === last.src_ip && e.outcome !== "timeout");
  const reached = [...new Set(own.map((e) => nodeOf(e.dst_ip, lab.home)))].filter((k) => k !== "nobody" && k !== "internet" && k !== from);
  return reached.length > 1 ? { event: last.seq, last: burstEnd(last, lab), from, reached } : null;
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

/** Where the camera goes in the guided demo. The gateway is always in view, because every signal passes it. Null leaves it where the visitor put it. */
export function demoPlace({ phase, step }: DemoState): string | null {
  if (phase === "done") return "front";
  if (phase !== "running" && phase !== "pausing") return null;
  // In a pause, `step` is already the next one.
  return ["home", "front", "front", "door", "front"][phase === "pausing" ? step - 1 : step] ?? null;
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
