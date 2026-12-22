// Pure functions, with no browser and no server.
import { expect, test } from "@playwright/test";
import type { DeviceCheck, GatewayEvent, LabState } from "../lib/api";
import { isLabState } from "../lib/check";
import { runDemo, stoppedAfter, type DemoState } from "../lib/demo";
import { deviceCheckShort, deviceCheckText } from "../lib/describe";
import { metricsOf, readReport, type Report } from "../lib/results";

const lab = (changes: Partial<LabState> = {}): LabState => ({
  generation: 1,
  reset_at: null,
  expires_at: "2026-12-22T10:00:00+00:00",
  home: [{ key: "attacker", label: "Attacker's laptop", ip: "10.20.0.9", connected: true }],
  devices: [],
  last_scan: null,
  device_check: { status: "not_run", at: null, problems: null },
  incidents: [],
  honeytokens: [],
  actions: [],
  audit: [],
  agent: { ai: null, unavailable: null },
  investigations: [],
  attacker: { ready: { scan: true, password: false, files: false, token: false }, log: [] },
  events: [],
  boards: null,
  ...changes,
});

test("only a complete lab state is accepted", () => {
  expect(isLabState(lab())).toBe(true);
  for (const bad of [null, "x", [], {}, { ...lab(), events: null }, { ...lab(), incidents: [{}] }, { ...lab(), home: [{ key: 1 }] }]) {
    expect(isLabState(bad)).toBe(false);
  }
});

test("the demo never reports a step the server did not confirm", async () => {
  const states: DemoState[] = [];
  const control = new AbortController();
  const end = await runDemo(
    {
      attack: async () => lab(), // answers, but shows no result
      reset: async () => lab(),
      labKey: () => "1:1",
      wait: async () => undefined,
      report: (s) => states.push(s),
      signal: control.signal,
    },
    lab(),
  );
  expect(end.phase).toBe("failed");
  expect(end.message).toContain("The scan found no devices");
  expect(states.some((s) => s.phase === "done" || s.phase === "pausing")).toBe(false);
});

const ATTACKER = "10.20.0.9";
const event = (seq: number, changes: Partial<GatewayEvent> = {}): GatewayEvent =>
  ({ seq, ts: "2026-12-22T10:00:00+00:00", origin: "home", src_ip: ATTACKER, dst_ip: "10.20.0.5", decision: "block", outcome: "blocked", ...changes }) as GatewayEvent;

test("the last check of the demo accepts only new requests that the gateway stopped", () => {
  const seqs = (events: GatewayEvent[]) => stoppedAfter(10, lab({ events })).map((e) => e.seq);
  expect(seqs([event(11)])).toEqual([11]);
  expect(seqs([])).toEqual([]);
  expect(seqs([event(10)])).toEqual([]); // from before the check
  expect(seqs([event(11, { origin: "verifier" })])).toEqual([]); // SENTINEL's own test
  expect(seqs([event(11, { src_ip: "10.20.0.7" })])).toEqual([]);
  expect(seqs([event(11), event(12, { decision: "allow", outcome: "answered" })])).toEqual([]);
});

test("a device check that broke never reads as clean", () => {
  const say = (status: DeviceCheck["status"], problems: number | null) => deviceCheckText({ status, at: null, problems });
  expect(say("done", 0)).toBe("0 problems found on your devices.");
  expect(say("done", 1)).toBe("1 problem found on your devices.");
  expect(say("partial", 3)).toContain("not every device could be checked");
  for (const text of [say("failed", null), say("not_run", null), deviceCheckShort({ status: "failed", at: null, problems: null })]) expect(text).not.toMatch(/\d|no problem/);
});

test("the demo stops when the lab was reset by somebody else", async () => {
  let key = "1:1";
  const end = await runDemo(
    {
      attack: async () => {
        key = "1:2";
        return lab({ generation: 2 });
      },
      reset: async () => lab(),
      labKey: () => key,
      wait: async () => undefined,
      report: () => undefined,
      signal: new AbortController().signal,
    },
    lab(),
  );
  expect(end).toEqual({ phase: "stopped", step: 0, message: "The lab was reset, so the demo stopped." });
});

const report = (runs: unknown[]): Report =>
  ({
    run_id: "20261222-100000",
    started_at: "a",
    finished_at: "b",
    source_type: "controlled_simulation",
    target: "t",
    server_version: "v",
    client: "c",
    command: "x",
    labs_at_once: 1,
    script_sha256: "s",
    runs,
  }) as Report;

test("missing results are never turned into numbers", () => {
  for (const nothing of [null, undefined, {}, [], { runs: [] }, { ...report([{ kind: "attack", completed: true }]), source_type: "real" }]) {
    expect(readReport(nothing)).toBeNull();
  }
  expect(metricsOf(null).every((m) => m.value === null && m.runs === 0)).toBe(true);
  // Completed, but the script recorded no answers.
  const empty = metricsOf(readReport(report([{ kind: "attack", completed: true }])));
  expect(empty.filter((m) => m.value !== null).map((m) => m.name)).toEqual(["Attack runs completed"]);
});

test("results are counted from the runs, and failures are left out", () => {
  const attack = { kind: "attack", completed: true, detected: true, contained: true, tests_sent: 2, tests_passed: 2 };
  const metrics = metricsOf(
    report([
      { ...attack, clock: "perf_counter_ns", enforced_ms: 1, confirmed_ms: 2 },
      { ...attack, enforced_ms: 900, confirmed_ms: 901 }, // an older run, timed with another clock
      { ...attack, clock: "perf_counter_ns", enforced_ms: 3, confirmed_ms: 4, contained: false, tests_passed: 1 },
      { kind: "attack", completed: false },
      { kind: "guest", completed: true, false_alarm: true, tests_sent: 0, tests_passed: 0 },
    ]),
  );
  const value = (name: string) => metrics.find((m) => m.name === name)?.value;
  expect(value("Attack runs completed")).toBe("3");
  expect(value("Attacks contained")).toBe("2 of 3");
  expect(value("Guest false alarms")).toBe("1 of 1");
  expect(value("Server processing time to active block")).toBe("2.000 ms median (1.000 to 3.000)");
  expect(value("Verification tests passed")).toBe("5 of 6");
  expect(value("Owner's devices blocked without asking")).toBeNull();
});
