import { Board, loadHex, type Parts } from "./board";
import { WIRING, type BoardId } from "./kinds";

/** The boards run here, away from the page, so that a slow phone can still scroll and click. */
export type ToWorker =
  | { type: "add"; id: BoardId; url: string }
  | { type: "send"; id: BoardId; line: string }
  | { type: "remove"; id: BoardId };
export type FromWorker =
  | { type: "line"; id: BoardId; line: string }
  | { type: "parts"; id: BoardId; parts: Parts }
  | { type: "failed"; id: BoardId };

const STEP_MS = 25;
const MOST_AT_ONCE_MS = 60;
/** A chip with nothing left to do is paused, because running all five at once is heavy. In simulated milliseconds. */
const START_MS = 400;
const JOB_MS: Record<string, number> = { UNLOCK: 6500, TOGGLE: 300, MODE: 300, STATUS: 300, PAIR: 300, COUNT: 300 };
const ANSWER_MS: Partial<Record<BoardId, number>> = { camera: 2000, decoy_camera: 4500 };
const jobMs = (id: BoardId, line: string) => JOB_MS[line.split(" ")[0]] ?? ANSWER_MS[id] ?? START_MS;

type Slot = { board: Board | null; waiting: string[]; awake: number; last: string };
const slots = new Map<BoardId, Slot>();
const post = (message: FromWorker) => self.postMessage(message);

async function add(id: BoardId, url: string): Promise<void> {
  const slot: Slot = { board: null, waiting: [], awake: START_MS, last: "" };
  slots.set(id, slot);
  try {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`firmware ${response.status}`);
    const program = loadHex(await response.text());
    if (slots.get(id) !== slot) return; // switched off while it was loading
    slot.board = new Board(program, WIRING[id], (line) => post({ type: "line", id, line }));
    for (const line of slot.waiting) slot.board.send(line);
  } catch {
    if (slots.get(id) !== slot) return;
    slots.delete(id);
    post({ type: "failed", id });
  }
}

self.onmessage = ({ data }: MessageEvent<ToWorker>) => {
  if (data.type === "add") void add(data.id, data.url);
  else if (data.type === "remove") slots.delete(data.id);
  else {
    const slot = slots.get(data.id);
    if (!slot) return;
    if (slot.board) slot.board.send(data.line);
    else slot.waiting.push(data.line);
    slot.awake = Math.max(slot.awake, jobMs(data.id, data.line));
  }
};

let before = performance.now();
setInterval(() => {
  const now = performance.now();
  const passed = Math.min(MOST_AT_ONCE_MS, now - before);
  before = now;
  for (const [id, slot] of slots) {
    if (!slot.board || slot.awake <= 0) continue;
    slot.board.run(passed);
    slot.awake -= passed;
    const parts = slot.board.parts();
    const text = JSON.stringify(parts);
    if (text === slot.last) continue;
    slot.last = text;
    post({ type: "parts", id, parts });
  }
}, STEP_MS);
