import type { GatewayEvent, LabState } from "../api";
import type { BoardId } from "./kinds";
import type { BoardsView } from "./useBoards";

const ipOf = (lab: LabState, key: string) => lab.home.find((d) => d.key === key)?.ip;

const unlocks = (lab: LabState): GatewayEvent[] =>
  lab.events.filter((e) => e.origin === "home" && e.dst_ip === ipOf(lab, "lock") && e.path === "/unlock" && e.method === "POST");

/** Requests to open the door, as the gateway recorded them. */
export function doorRequests(lab: LabState) {
  const all = unlocks(lab);
  return {
    any: all.length > 0,
    reached: all.filter((e) => e.outcome === "answered").length,
    stopped: all.filter((e) => e.decision === "block").length,
  };
}

/** What happened to the owner's last request, from the gateway's record. */
export function ownerResult(lab: LabState): { event: number; text: string } | null {
  const last = unlocks(lab).findLast((e) => e.src_ip === ipOf(lab, "owner_phone") && e.username === "owner");
  if (!last) return null;
  const text =
    last.decision === "block"
      ? "The gateway stopped the owner's request, because this phone is blocked."
      : last.auth === "accepted"
        ? "The gateway let the owner's request through, and the lock accepted the login."
        : last.outcome === "answered"
          ? "The lock refused the login."
          : "The lock did not answer. It may be unplugged.";
  return { event: last.seq, text };
}

export function boardState(id: BoardId, view: BoardsView): "running" | "starting" | "failed" {
  if (view.failed[id]) return "failed";
  return view.parts[id] ? "running" : "starting";
}

const OPEN_ABOVE = 45; // degrees; the bolt moves between 0 and 90
const RECENT_MS = 20_000; // five open seconds, and the time an answer needs to get here

/** Whether the gateway recorded an accepted login on the lock a moment ago. */
function ownerCameIn(lab: LabState): boolean {
  const newest = Date.parse(lab.events.at(-1)?.ts ?? "");
  return unlocks(lab).some((e) => e.auth === "accepted" && e.outcome === "answered" && newest - Date.parse(e.ts) < RECENT_MS);
}

export function lockInWords(lab: LabState, view: BoardsView): string {
  if (!lab.boards) return "The server sends nothing for the boards. SENTINEL works without them.";
  const state = boardState("lock", view);
  if (state === "failed") return "This board could not start. SENTINEL works without it.";
  if (state === "starting") return "The board is starting.";
  const parts = view.parts.lock;
  if (parts?.lcd[0].startsWith("KEY REFUSED")) return "Wrong key. The door stays shut.";
  if ((parts?.servo ?? 0) <= OPEN_ABOVE) return "Locked.";
  return ownerCameIn(lab)
    ? "Open for the owner. It locks again by itself."
    : "This board shows an open door, but the gateway recorded no accepted login. Trust the gateway.";
}
