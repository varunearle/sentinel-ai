import { useEffect, useRef, useState } from "react";
import type { LabState } from "../api";
import type { Parts } from "./board";
import type { BoardId } from "./kinds";
import { justNow, lineFor, panelLine, readReport, startLines, type Report } from "./queue";
import type { FromWorker, ToWorker } from "./worker";

const REPORTS_KEPT = 60;

export type BoardsView = {
  parts: Partial<Record<BoardId, Parts>>;
  failed: Partial<Record<BoardId, true>>;
  reports: Report[];
};
const NOTHING: BoardsView = { parts: {}, failed: {}, reports: [] };

type Running = { worker: Worker; told: Map<BoardId, number>; panel: string };

/**
 * Runs the boards in `wanted` and hands them what the gateway delivered. Nothing
 * goes back: what the boards answer is returned for showing, and never sent anywhere.
 */
export function useBoards(lab: LabState | null, wanted: readonly BoardId[]): BoardsView {
  const [view, setView] = useState<BoardsView>(NOTHING);
  const running = useRef<Running | null>(null);
  const names = wanted.join(" ");
  // Every lab and every reset has its own key, so this also tells two labs apart.
  const lock = lab?.boards?.pair ?? null;
  const on = names !== "" && lock !== null;

  useEffect(() => {
    if (!on) return;
    setView(NOTHING);
    const failAll = () =>
      setView((v) => ({ ...v, failed: { lock: true, bulb: true, camera: true, decoy_camera: true, panel: true } }));
    let worker: Worker;
    try {
      worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    } catch {
      return failAll();
    }
    worker.onerror = failAll;
    worker.onmessage = ({ data }: MessageEvent<FromWorker>) => {
      if (data.type === "parts") setView((v) => ({ ...v, parts: { ...v.parts, [data.id]: data.parts } }));
      else if (data.type === "failed") setView((v) => ({ ...v, failed: { ...v.failed, [data.id]: true } }));
      else if (data.id !== "panel") {
        const report = readReport(data.id, data.line);
        if (report) setView((v) => ({ ...v, reports: [...v.reports, report].slice(-REPORTS_KEPT) }));
      }
    };
    running.current = { worker, told: new Map(), panel: "" };
    return () => {
      worker.terminate();
      running.current = null;
      setView(NOTHING);
    };
  }, [on, lock]);

  const boards = lab?.boards;
  const actions = lab?.actions;
  const events = lab?.events;
  // The newest event this page had already seen, for the lab with this key.
  const seen = useRef<{ lock: string | null; event: number }>({ lock: null, event: 0 });
  useEffect(() => {
    const before = seen.current.lock === lock ? seen.current.event : Infinity;
    if (lock && events) seen.current = { lock, event: events.at(-1)?.seq ?? 0 };
    const run = running.current;
    if (!run || !boards || !actions || !events) return;
    const post = (message: ToWorker) => run.worker.postMessage(message);
    const want = names.split(" ").filter(Boolean) as BoardId[];
    for (const id of run.told.keys()) {
      if (want.includes(id)) continue;
      post({ type: "remove", id });
      run.told.delete(id);
      if (id === "panel") run.panel = "";
      setView((v) => ({ ...v, parts: { ...v.parts, [id]: undefined } }));
    }
    for (const id of want) {
      const fresh = !run.told.has(id);
      if (fresh) post({ type: "add", id, url: `${location.origin}/firmware/${id}.hex` });
      if (id === "panel") {
        run.told.set(id, 0);
        const line = panelLine(actions);
        if (line !== run.panel) post({ type: "send", id, line });
        run.panel = line;
        continue;
      }
      // A board that is switched on hears how many requests came before, but does
      // not act on them again: the door must not open for an old request.
      const recent = fresh ? justNow(id, boards, before) : null;
      if (fresh) for (const line of startLines(id, boards, recent ? 1 : 0)) post({ type: "send", id, line });
      const told = run.told.get(id) ?? (recent ? recent.event - 1 : (boards.items.at(-1)?.event ?? 0));
      for (const item of boards.items) {
        if (item.board === id && item.event > told) post({ type: "send", id, line: lineFor(item) });
      }
      run.told.set(id, Math.max(told, boards.items.at(-1)?.event ?? 0));
    }
  }, [names, on, lock, boards, actions, events]);

  return view;
}
