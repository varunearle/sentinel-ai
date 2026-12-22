"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, type AttackStep, type AuditEntry, type Decision, type Scenario, type GatewayEvent, type LabState } from "./api";

const TOKEN_KEY = "sentinel-lab";
const POLL_MS = 2000;
const LIVE_POLL_MS = 1000;
const RETRY_MS = [4000, 8000, 15_000];
const EVENTS_KEPT = 1000;
const BOARD_ITEMS_KEPT = 200;

/** Events that reached this page at one moment. Their age decides what the map shows as live. */
export type Arrival = { from: number; to: number; at: number };
const ARRIVALS_KEPT_MS = 20_000;
type Call = (token: string, after: number) => Promise<LabState>;

const readToken = () => {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null; // storage is blocked; the lab still works until reload
  }
};
const writeToken = (token: string) => {
  try {
    localStorage.setItem(TOKEN_KEY, token);
  } catch {
    /* same as above */
  }
};

class LabReplaced extends Error {
  override name = "LabReplaced";
}
const isEnded = (error: unknown) => error instanceof ApiError && error.code === "session_ended";
const messageOf = (error: unknown) =>
  error instanceof ApiError || error instanceof LabReplaced ? error.message : "Cannot reach the lab server.";

export function useLab() {
  const [lab, setLab] = useState<LabState | null>(null);
  const [arrivals, setArrivals] = useState<Arrival[]>([]);
  /** When the server last answered, and what went wrong since. */
  const [answeredAt, setAnsweredAt] = useState<number | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const token = useRef<string | null>(null);
  const current = useRef<LabState | null>(null);
  // Requests run one at a time, so an old answer can never replace a newer one.
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const acting = useRef<string | null>(null);
  /** Changes with every new or reset lab. */
  const labs = useRef(0);
  const pollNow = useRef<() => void>(() => undefined);

  const show = useCallback((next: LabState): LabState => {
    const before = current.current;
    const sameLab = before !== null && before.generation === next.generation;
    // A notice about an earlier lab must not stay beside a lab that was reset since.
    if (before && !sameLab) setNotice(null);
    const last = sameLab ? (before.events.at(-1)?.seq ?? 0) : 0;
    const events: GatewayEvent[] = sameLab
      ? [...before.events, ...next.events.filter((e) => e.seq > last)]
      : next.events;
    const earlier = (sameLab && before.boards?.items) || [];
    const lastItem = earlier.at(-1)?.event ?? 0;
    const boards = next.boards && {
      ...next.boards,
      items: [...earlier, ...next.boards.items.filter((i) => i.event > lastItem)].slice(-BOARD_ITEMS_KEPT),
    };
    current.current = { ...next, events: events.slice(-EVENTS_KEPT), boards };
    const at = Date.now();
    const fresh = sameLab ? events.filter((e) => e.seq > last) : [];
    setArrivals((kept) => [
      ...(sameLab ? kept.filter((a) => at - a.at < ARRIVALS_KEPT_MS) : []),
      ...(fresh.length > 0 ? [{ from: fresh[0].seq, to: fresh[fresh.length - 1].seq, at }] : []),
    ]);
    setLab(current.current);
    setAnsweredAt(at);
    setProblem(null);
    return current.current;
  }, []);

  const startNew = useCallback(async () => {
    const created = await api.create();
    token.current = created.token;
    writeToken(created.token);
    current.current = null;
    labs.current += 1;
    return show(created.state);
  }, [show]);

  const run = useCallback(
    (call: Call): Promise<LabState> => {
      const step = async () => {
        token.current ??= readToken();
        if (!token.current) return startNew();
        const after = current.current?.events.at(-1)?.seq ?? 0;
        try {
          const next = await call(token.current, after);
          if (current.current && next.generation !== current.current.generation && after > 0) {
            // Reset from another tab: read the new lab from its beginning.
            return show(await api.state(token.current, 0));
          }
          return show(next);
        } catch (error) {
          if (!isEnded(error)) throw error;
          await startNew();
          throw new LabReplaced("Your earlier lab ended, so this is a new one.");
        }
      };
      const result = queue.current.then(step);
      queue.current = result.catch(() => undefined);
      return result;
    },
    [show, startNew],
  );

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    let polling = false;
    let failures = 0;

    const poll = async () => {
      clearTimeout(timer);
      if (polling || stopped) return;
      polling = true;
      let wait = POLL_MS;
      if (!document.hidden) {
        try {
          await run(api.state);
          failures = 0;
          if (current.current?.live) wait = LIVE_POLL_MS;
        } catch (error) {
          if (stopped) return;
          if (error instanceof LabReplaced) setNotice(error.message);
          else {
            wait = RETRY_MS[Math.min(failures, RETRY_MS.length - 1)];
            failures += 1;
            setProblem(messageOf(error));
          }
        }
      }
      polling = false;
      if (!stopped) timer = setTimeout(poll, wait);
    };
    const whenVisible = () => {
      if (!document.hidden) void poll();
    };
    pollNow.current = () => void poll();
    document.addEventListener("visibilitychange", whenVisible);
    void poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", whenVisible);
    };
  }, [run]);

  const act = useCallback(
    async (name: string, call: Call) => {
      // A second click can come before React disables the button.
      // Reset always gets through. It waits for the request that is running.
      if (acting.current && (name !== "reset" || acting.current === "reset")) return;
      acting.current = name;
      setBusy(name);
      setNotice(null);
      try {
        await run(call);
      } catch (error) {
        if (acting.current === name) setNotice(messageOf(error));
      } finally {
        if (acting.current === name) {
          acting.current = null;
          setBusy(null);
        }
      }
    },
    [run],
  );

  /** A demo action. Like any action, it takes down an old notice first. */
  const runNow = useCallback(
    (call: Call) => {
      setNotice(null);
      return run(call);
    },
    [run],
  );
  const attackNow = useCallback((step: AttackStep) => runNow((t, after) => api.attack(t, after, step)), [runNow]);
  const camera = (on: boolean) => act(on ? "camera-on" : "camera-off", (t, after) => api.camera(t, after, on));
  const resetNow = useCallback(() => runNow(api.reset), [runNow]);
  const labKey = useCallback(() => `${labs.current}:${current.current?.generation}`, []);

  const readEvent = useCallback(async (seq: number): Promise<GatewayEvent> => {
    const known = current.current?.events.find((e) => e.seq === seq);
    if (known) return known;
    if (!token.current) throw new Error("no lab");
    return api.event(token.current, seq);
  }, []);

  const readAudit = useCallback(async (): Promise<AuditEntry[]> => {
    if (!token.current) throw new Error("no lab");
    return (await api.audit(token.current)).entries;
  }, []);

  return {
    lab,
    arrivals,
    answeredAt,
    problem,
    retry: () => pollNow.current(),
    notice,
    busy,
    readEvent,
    readAudit,
    scan: () => act("owner-scan", api.scan),
    attack: (step: AttackStep) => act(step, (t, after) => api.attack(t, after, step)),
    scenario: (name: Scenario) => act(name, (t, after) => api.scenario(t, after, name)),
    decide: (id: string, decision: Decision) => act(decision, (t, after) => api.decide(t, after, id, decision)),
    investigate: (incident: number) => act("investigate", (t, after) => api.investigate(t, after, incident)),
    reset: () => act("reset", api.reset),
    // For the guided demo, which needs each result and handles failures itself.
    attackNow,
    resetNow,
    labKey,
    connect: (key: string, on: boolean) => act(key, (t, after) => api.connect(t, after, key, on)),
    camera,
  };
}
