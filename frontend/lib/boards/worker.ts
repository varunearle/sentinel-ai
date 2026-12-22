import { Board, loadHex, type Parts, type Wiring } from "./board";

/** The boards run here, away from the page, so that a slow phone can still scroll and click. */
export type ToWorker =
  | { type: "add"; id: string; hex: string; wiring: Wiring }
  | { type: "send"; id: string; line: string }
  | { type: "shown"; ids: string[] };
export type FromWorker =
  | { type: "line"; id: string; line: string }
  | { type: "parts"; id: string; parts: Parts };

const STEP_MS = 25;
const MOST_AT_ONCE_MS = 60;
// A chip with nothing to do is paused. The longest job is the lock: it closes after five seconds.
const AWAKE_MS = 6500;

type Running = { board: Board; awake: number; last: string };
const boards = new Map<string, Running>();
let shown = new Set<string>();
let before = performance.now();
const post = (message: FromWorker) => self.postMessage(message);

self.onmessage = ({ data }: MessageEvent<ToWorker>) => {
  if (data.type === "add") {
    const board = new Board(loadHex(data.hex), data.wiring, (line) => post({ type: "line", id: data.id, line }));
    boards.set(data.id, { board, awake: AWAKE_MS, last: "" });
    shown.add(data.id);
  } else if (data.type === "send") {
    const one = boards.get(data.id);
    if (!one) return;
    one.board.send(data.line);
    one.awake = AWAKE_MS;
  } else shown = new Set(data.ids);
};

setInterval(() => {
  const now = performance.now();
  const passed = Math.min(MOST_AT_ONCE_MS, now - before);
  before = now;
  for (const [id, one] of boards) {
    if (one.awake <= 0 || !shown.has(id)) continue;
    one.board.run(passed);
    one.awake -= passed;
    const parts = one.board.parts();
    const text = JSON.stringify(parts.pins.length ? { ...parts, pins: parts.pins } : parts);
    if (text !== one.last) {
      one.last = text;
      post({ type: "parts", id, parts });
    }
  }
}, STEP_MS);
