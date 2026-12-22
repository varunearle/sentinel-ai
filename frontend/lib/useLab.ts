"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, type AttackStep, type AuditEntry, type Decision, type Scenario, type GatewayEvent, type LabState } from "./api";

const TOKEN_KEY = "sentinel-lab";
const POLL_MS = 2000;
const RETRY_MS = 4000;
const EVENTS_KEPT = 1000;

export type LabStatus = "connecting" | "ready" | "unreachable";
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

const isEnded = (error: unknown) => error instanceof ApiError && error.code === "session_ended";
const messageOf = (error: unknown) =>
  error instanceof ApiError ? error.message : "Cannot reach the lab server. Trying again.";

export function useLab() {
  const [lab, setLab] = useState<LabState | null>(null);
  const [status, setStatus] = useState<LabStatus>("connecting");
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const token = useRef<string | null>(null);
  const current = useRef<LabState | null>(null);
  // Requests run one at a time, so an old answer can never replace a newer one.
  const queue = useRef<Promise<unknown>>(Promise.resolve());

  const show = useCallback((next: LabState) => {
    const before = current.current;
    const sameLab = before !== null && before.generation === next.generation;
    const last = sameLab ? (before.events.at(-1)?.seq ?? 0) : 0;
    const events: GatewayEvent[] = sameLab
      ? [...before.events, ...next.events.filter((e) => e.seq > last)]
      : next.events;
    current.current = { ...next, events: events.slice(-EVENTS_KEPT) };
    setLab(current.current);
    setStatus("ready");
  }, []);

  const startNew = useCallback(async () => {
    const created = await api.create();
    token.current = created.token;
    writeToken(created.token);
    current.current = null;
    show(created.state);
  }, [show]);

  const run = useCallback(
    (call: Call): Promise<void> => {
      const step = async () => {
        token.current ??= readToken();
        if (!token.current) return startNew();
        const after = current.current?.events.at(-1)?.seq ?? 0;
        try {
          const next = await call(token.current, after);
          if (current.current && next.generation !== current.current.generation && after > 0) {
            // Reset from another tab: read the new lab from its beginning.
            show(await api.state(token.current, 0));
          } else {
            show(next);
          }
        } catch (error) {
          if (!isEnded(error)) throw error;
          await startNew();
          setNotice("Your earlier lab ended, so this is a new one.");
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

    const poll = async () => {
      let wait = POLL_MS;
      if (!document.hidden) {
        try {
          await run(api.state);
        } catch (error) {
          wait = RETRY_MS;
          if (!stopped) {
            setStatus("unreachable");
            setNotice(messageOf(error));
          }
        }
      }
      if (!stopped) timer = setTimeout(poll, wait);
    };
    void poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [run]);

  // An "unreachable" message is out of date once the server answers.
  useEffect(() => {
    if (status === "ready") setNotice((n) => (n?.startsWith("Cannot reach") ? null : n));
  }, [status]);

  const act = useCallback(
    async (name: string, call: Call) => {
      setBusy(name);
      setNotice(null);
      try {
        await run(call);
      } catch (error) {
        setNotice(messageOf(error));
      } finally {
        setBusy(null);
      }
    },
    [run],
  );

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
    status,
    notice,
    busy,
    readEvent,
    readAudit,
    scan: () => act("scan", api.scan),
    attack: (step: AttackStep) => act(step, (t, after) => api.attack(t, after, step)),
    scenario: (name: Scenario) => act(name, (t, after) => api.scenario(t, after, name)),
    decide: (id: string, decision: Decision) => act(decision, (t, after) => api.decide(t, after, id, decision)),
    investigate: (incident: number) => act("investigate", (t, after) => api.investigate(t, after, incident)),
    reset: () => act("reset", (t) => api.reset(t)),
    connect: (key: string, on: boolean) => act(key, (t, after) => api.connect(t, after, key, on)),
  };
}
