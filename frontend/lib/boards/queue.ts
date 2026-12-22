import type { Action, GatewayEvent } from "../api";
import { DEVICE_BOARDS, type DeviceBoard } from "./kinds";

// What the server tells the boards, and what the boards say back. Neither side
// is trusted: the server's part is checked before use, and an answer from a board
// is only ever shown next to the gateway's own record.

export type BoardItem = { event: number; board: DeviceBoard; command: "UNLOCK" | "TOGGLE" | "ANSWER" | "STATUS"; key: string | null };
export type Boards = { pair: string; reached: Record<DeviceBoard, number>; items: BoardItem[] };
export type Report = { board: DeviceBoard; event: number; said: string };

const KEY = /^[0-9a-f]{12}$/;
const COMMANDS = ["UNLOCK", "TOGGLE", "ANSWER", "STATUS"];
const count = (v: unknown) => Number.isInteger(v) && (v as number) >= 0;

/** The boards' part of an answer, or null. Without it everything else on the page still works. */
export function readBoards(value: unknown): Boards | null {
  const v = value as Boards | null | undefined;
  const sound =
    typeof v === "object" &&
    v !== null &&
    KEY.test(String(v.pair)) &&
    DEVICE_BOARDS.every((b) => count(v.reached?.[b])) &&
    Array.isArray(v.items) &&
    v.items.every(
      (i) =>
        count(i?.event) &&
        DEVICE_BOARDS.includes(i.board) &&
        COMMANDS.includes(i.command) &&
        (i.command === "UNLOCK" ? KEY.test(String(i.key)) : i.key === null),
    );
  return sound ? v : null;
}

export const lineFor = (item: BoardItem) => `${item.command} ${item.event}${item.key ? ` ${item.key}` : ""}`;

/** What a board has to know when it is switched on. */
export const startLines = (board: DeviceBoard, boards: Boards, stillToTell = 0) => [
  ...(board === "lock" ? [`PAIR ${boards.pair}`] : []),
  ...(board === "lock" || board === "bulb" ? [`COUNT ${Math.max(0, boards.reached[board] - stillToTell)}`] : []),
];

/**
 * The request that made the lock appear: its board was switched on for it, so it
 * should act on it. Anything the page already knew, up to `seen`, stays in the past.
 */
export function justNow(board: DeviceBoard, boards: Boards, seen: number): BoardItem | null {
  if (board !== "lock") return null;
  const last = boards.items.findLast((i) => i.board === board && i.command === "UNLOCK");
  return last && last.event > seen ? last : null;
}

/** What the gateway does now, for the panel. */
export function panelLine(actions: Action[]): string {
  const inForce = (kind: Action["kind"]) =>
    new Set(actions.filter((a) => a.kind === kind && (a.status === "active" || a.status === "unconfirmed")).map((a) => a.source_ip)).size;
  const [blocked, diverted] = [inForce("block"), inForce("divert")];
  return blocked ? `MODE BLOCK ${blocked}` : diverted ? `MODE DIVERT ${diverted}` : "MODE WATCH 0";
}

/** An answer from a board, or null when it is not one. */
export function readReport(board: DeviceBoard, line: string): Report | null {
  const [, event, said] = /^(?:OK|NO) (\d{1,8}) (OPEN|LOCKED|ON|OFF|ANSWERED)$/.exec(line) ?? [];
  return event ? { board, event: Number(event), said } : null;
}

/**
 * Whether the lock's answer fits the gateway's record. The record is what counts:
 * a board that says something else is shown as wrong, and nothing else happens.
 */
export function fits(item: BoardItem, report: Report, event: GatewayEvent | undefined): boolean | null {
  if (!event || item.command !== "UNLOCK") return null;
  return report.said === (event.auth === "accepted" ? "OPEN" : "LOCKED");
}
