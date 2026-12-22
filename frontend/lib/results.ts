// The Results page is worked out here from the recorded runs of one benchmark.
// Nothing is typed in by hand. What was not recorded stays "Not measured yet."

export type Run = {
  lab: number;
  kind: "attack" | "guest" | "phone";
  started_at: string;
  completed: boolean;
  error?: string;
  score?: number;
  detected?: boolean;
  contained?: boolean;
  false_alarm?: boolean;
  asked_owner?: boolean;
  acted_without_owner?: boolean;
  tests_sent?: number;
  tests_passed?: number;
  clock?: string | null;
  enforced_ms?: number | null;
  confirmed_ms?: number | null;
};

export type Report = {
  run_id: string;
  started_at: string;
  finished_at: string;
  source_type: string;
  target: string;
  server_version: string;
  client: string;
  command: string;
  labs_at_once: number;
  script_sha256: string;
  runs: Run[];
};

export type Metric = { name: string; value: string | null; runs: number; meaning: string };
export const NOT_MEASURED = "Not measured yet.";
/** Only this clock may measure times. Earlier runs used the clock on the wall, which can jump. */
const CLOCK = "perf_counter_ns";
export const EARLIER = [
  { run_id: "20261222-100254", why: "It timed blocks with the computer's wall clock, so its times cannot be compared with the ones above." },
];

const TEXTS = ["run_id", "started_at", "finished_at", "target", "server_version", "client", "command", "script_sha256"];

/** The report, or null when there is none or its shape is wrong. */
export function readReport(data: unknown): Report | null {
  if (typeof data !== "object" || data === null) return null;
  const report = data as Record<string, unknown>;
  const complete =
    TEXTS.every((key) => typeof report[key] === "string") &&
    report.source_type === "controlled_simulation" &&
    /^\d{8}-\d{6}$/.test(String(report.run_id)) &&
    Array.isArray(report.runs) &&
    report.runs.length > 0 &&
    report.runs.every((r) => typeof r === "object" && r !== null && typeof r.completed === "boolean" && typeof r.kind === "string");
  return complete ? (data as Report) : null;
}

export function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = sorted.length >> 1;
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

const isNumber = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

export function metricsOf(report: Report | null): Metric[] {
  const done = (kind: Run["kind"]) => (report?.runs ?? []).filter((r) => r.kind === kind && r.completed);
  const attacks = done("attack");
  const guests = done("guest");
  const phones = done("phone");

  const share = (runs: Run[], is: (r: Run) => boolean | undefined) => {
    // A run that did not record the answer must not count as a "no".
    const known = runs.filter((r) => typeof is(r) === "boolean");
    return { value: known.length ? `${known.filter(is).length} of ${known.length}` : null, runs: known.length };
  };
  const time = (pick: (r: Run) => number | null | undefined) => {
    const values = attacks.filter((r) => r.clock === CLOCK).map(pick).filter(isNumber);
    return {
      value: values.length
        ? `${median(values).toFixed(3)} ms median (${Math.min(...values).toFixed(3)} to ${Math.max(...values).toFixed(3)})`
        : null,
      runs: values.length,
    };
  };
  const tested = [...attacks, ...guests, ...phones].filter((r) => isNumber(r.tests_sent) && r.tests_sent > 0 && isNumber(r.tests_passed));
  const sent = tested.reduce((sum, r) => sum + (r.tests_sent ?? 0), 0);
  const passed = tested.reduce((sum, r) => sum + (r.tests_passed ?? 0), 0);

  return [
    {
      name: "Attack runs completed",
      value: attacks.length ? String(attacks.length) : null,
      runs: attacks.length,
      meaning: "All four attack steps were run through the gateway: scan, passwords, files, fake key.",
    },
    {
      name: "Attacks detected",
      ...share(attacks, (r) => r.detected),
      meaning: "An incident about the attacker's laptop reached a score of 25 or more, which raises an alert.",
    },
    {
      name: "Attacks contained",
      ...share(attacks, (r) => r.contained),
      meaning: "The block was confirmed by a test request, and when the attacker scanned the home again, every request was stopped.",
    },
    {
      name: "Guest false alarms",
      ...share(guests, (r) => r.false_alarm),
      meaning: "A guest used the bulb and typed a wrong password twice. Any alert or response counts as a false alarm.",
    },
    {
      name: "Owner's devices blocked without asking",
      ...share(phones, (r) => r.acted_without_owner),
      meaning: "An infected owner's phone used a fake key. SENTINEL has to ask the owner and change nothing before that.",
    },
    {
      name: "Server processing time to active block",
      ...time((r) => r.enforced_ms),
      meaning: "From the gateway receiving the fake key to the block being active: checking the request, scoring it and setting the block. No network time.",
    },
    {
      name: "Server processing time to confirmed block",
      ...time((r) => r.confirmed_ms),
      meaning: "The same start, until SENTINEL's own test request was stopped by the gateway. No network time.",
    },
    {
      name: "Verification tests passed",
      value: sent ? `${passed} of ${sent}` : null,
      runs: tested.length,
      meaning: "After each block or diversion SENTINEL sends a test request and compares the result with what it expected.",
    },
  ];
}

export const UNMEASURED: { name: string; why: string }[] = [
  { name: "Detection accuracy in real homes", why: "Needs traffic from real homes and unknown attacks." },
  { name: "Time to block on a real router", why: "The gateway here is a program, not network hardware." },
  { name: "Quality of AI-generated investigations", why: "Needs an AI key on the server and people to rate the reports." },
  { name: "Attacks the rules were not designed for", why: "Every run repeats the same four known steps." },
];
