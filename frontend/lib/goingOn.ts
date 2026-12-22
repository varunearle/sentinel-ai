import type { AttackStep, LabState } from "./api";
import { resultOf } from "./attackResult";
import { STEPS, type DemoState } from "./demo";
import { inForce, tellStory } from "./story";

// Says in plain words what the animation shows. The results come from the lab, not from here.

/** The four attack steps, and the last check after the block. */
export const PARTS = STEPS.length + 1;

/** When the demo that is shown started, and when it ended. */
export type DemoClock = { start: number; end: number | null } | null;

const DOING: Record<AttackStep, string> = {
  scan: "The attacker searches the home. Every request goes to the gateway first.",
  password: "The attacker tries default passwords.",
  files: "The attacker opens the fake camera's files.",
  token: "The attacker tries the fake key on the smart lock.",
};
const LAST = "The attacker tries the fake key again.";

/** The part the demo is in, counted from 0. */
export function partOf({ phase, step }: DemoState): number | null {
  if (phase === "running") return step;
  // In a pause, `step` is already the next one.
  if (phase === "pausing") return step - 1;
  return phase === "done" ? PARTS - 1 : null;
}

function after(step: AttackStep, lab: LabState): string {
  const result = resultOf(step, lab);
  const ip = lab.home.find((d) => d.key === "attacker")?.ip;
  const action = lab.actions.find((a) => a.source_ip === ip && inForce(a) && a.status === "active");
  const then =
    action?.kind === "block" ? " SENTINEL blocks the laptop."
    : action?.kind === "divert" && step === "password" ? " SENTINEL now sends it to the fake camera."
    : "";
  return `${DOING[step]}${result ? ` Result: ${result}.` : ""}${then}`;
}

export function goingOn(lab: LabState, demo: DemoState): string {
  if (demo.phase === "clearing") return "The lab is reset, so the demo starts with a clean home.";
  if (demo.phase === "done") return `${LAST} The gateway stops it, so it never reaches the lock. This is the end.`;
  const part = partOf(demo);
  if (part !== null) {
    if (part >= STEPS.length) return LAST;
    const { id } = STEPS[part];
    return demo.phase === "pausing" ? after(id, lab) : DOING[id];
  }
  const last = lab.attacker.log.at(-1);
  if (last) return after(last.step as AttackStep, lab);
  if (lab.incidents.length > 0) return tellStory(lab).did;
  if (lab.live) return "Waiting for a request from the other laptop.";
  return "No attack is running. Press Run guided demo to start.";
}

const minutes = (ms: number) => {
  const s = Math.max(0, Math.round(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

export function progressOf(demo: DemoState, clock: DemoClock, now: number): string {
  const part = partOf(demo);
  if (part === null || !clock) return "";
  const time = minutes((clock.end ?? Math.max(now, clock.start)) - clock.start);
  return demo.phase === "done" ? `Finished in ${time}` : `Part ${part + 1} of ${PARTS}, ${time}`;
}
