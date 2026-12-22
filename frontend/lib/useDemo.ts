import { useCallback, useEffect, useRef, useState } from "react";
import type { AttackStep, LabState } from "./api";
import { IDLE, runDemo, type DemoState } from "./demo";
import type { DemoClock } from "./goingOn";

const wait = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    if (signal.aborted) return resolve();
    const timer = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => (clearTimeout(timer), resolve()), { once: true });
  });

type Lab = {
  lab: LabState | null;
  attackNow: (step: AttackStep) => Promise<LabState>;
  resetNow: () => Promise<LabState>;
  labKey: () => string;
  reset: () => Promise<void>;
};

/** Runs the guided demo once at a time, and stops it before a reset. */
export function useDemo({ lab, attackNow, resetNow, labKey, reset }: Lab) {
  const [demo, setDemo] = useState<DemoState>(IDLE);
  const [clock, setClock] = useState<DemoClock>(null);
  const running = useRef<{ control: AbortController; ended: Promise<DemoState> } | null>(null);

  useEffect(() => () => running.current?.control.abort(), []);

  // A reset elsewhere, such as in another tab, makes an old result meaningless.
  const generation = lab?.generation;
  useEffect(() => {
    if (!running.current) setDemo(IDLE);
  }, [generation]);

  const start = useCallback(
    async (from: number) => {
      if (running.current || !lab) return;
      const control = new AbortController();
      setClock({ start: Date.now(), end: null });
      const ended = runDemo(
        { attack: attackNow, reset: resetNow, labKey, wait, report: setDemo, signal: control.signal },
        lab,
        from,
      );
      running.current = { control, ended };
      await ended;
      setClock((c) => c && { ...c, end: Date.now() });
      running.current = null;
    },
    [lab, attackNow, resetNow, labKey],
  );

  const stop = useCallback(() => {
    running.current?.control.abort();
    setDemo((d) => (d.phase === "running" ? { ...d, message: "Stopping after this step." } : d));
  }, []);

  const resetAll = useCallback(async () => {
    const run = running.current;
    run?.control.abort();
    await run?.ended;
    await reset();
    setDemo(IDLE);
  }, [reset]);

  return { demo, clock, start: () => start(0), resume: () => start(demo.step), stop, resetAll };
}
