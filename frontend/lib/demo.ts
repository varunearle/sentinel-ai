import type { AttackStep, LabState } from "./api";
import { nodeOf } from "./flows";

// Runs the four attack steps through the server, one after another. A step
// counts only when the state the server sent back shows its result.

export const STEPS: { id: AttackStep; label: string; short: string }[] = [
  { id: "scan", label: "Scan the home", short: "Look for devices on the network" },
  { id: "password", label: "Try default passwords", short: "Log in with factory passwords" },
  { id: "files", label: "Open the fake camera's files", short: "Find a key left in a backup file" },
  { id: "token", label: "Use the fake key on the smart lock", short: "Try to open the door" },
];

export type DemoState = {
  phase: "idle" | "clearing" | "running" | "pausing" | "done" | "stopped" | "failed";
  /** Index of the step running now, or the next one to run. */
  step: number;
  message: string;
};

export const IDLE: DemoState = { phase: "idle", step: 0, message: "" };
export const PAUSE_MS = 5000;
export const isRunning = (d: DemoState) => ["clearing", "running", "pausing"].includes(d.phase);

export type DemoTools = {
  attack: (step: AttackStep) => Promise<LabState>;
  reset: () => Promise<LabState>;
  /** Names the lab and its reset count, so a step never runs in another lab. */
  labKey: () => string;
  /** Resolves early when the signal is aborted. */
  wait: (ms: number, signal: AbortSignal) => Promise<void>;
  report: (state: DemoState) => void;
  signal: AbortSignal;
};

export const isClean = (lab: LabState) =>
  lab.incidents.length === 0 && lab.actions.length === 0 && lab.attacker.log.length === 0;

/** What the server has to show before a step counts as done. */
export function confirmed(step: AttackStep, lab: LabState): boolean {
  if (step === "scan") return lab.attacker.ready.password;
  if (step === "password") return lab.attacker.ready.files;
  if (step === "files") return lab.attacker.ready.token && lab.honeytokens.length > 0;
  const attacker = lab.home.find((d) => nodeOf(d.ip, lab.home) === "attacker")?.ip;
  return lab.actions.some((a) => a.source_ip === attacker && a.kind === "block" && a.status === "active");
}

const NOT_CONFIRMED: Record<AttackStep, string> = {
  scan: "The scan found no devices.",
  password: "No camera accepted a default password.",
  files: "No fake key was found in the files.",
  token: "SENTINEL has not confirmed a block.",
};

/** Runs from step `from`. Step 0 starts with a clean home. */
export async function runDemo(tools: DemoTools, lab: LabState, from = 0): Promise<DemoState> {
  const { signal, report } = tools;
  let step = from;
  const end = (phase: DemoState["phase"], message: string): DemoState => {
    const state = { phase, step, message };
    report(state);
    return state;
  };
  // Another lab has nothing from the earlier steps, so there is nothing to continue.
  const otherLab = () => {
    step = 0;
    return end("stopped", "The lab was reset, so the demo stopped.");
  };
  const stopped = () => end("stopped", `Stopped before step ${step + 1} of ${STEPS.length}.`);

  try {
    let key = tools.labKey();
    if (from === 0 && !isClean(lab)) {
      report({ phase: "clearing", step, message: "Resetting the lab, so the demo starts with a clean home." });
      await tools.reset();
      key = tools.labKey();
    }
    for (; step < STEPS.length; step += 1) {
      if (signal.aborted) return stopped();
      if (tools.labKey() !== key) return otherLab();
      const { id, label } = STEPS[step];
      report({ phase: "running", step, message: `Step ${step + 1} of ${STEPS.length}: ${label}` });
      const after = await tools.attack(id);
      if (tools.labKey() !== key) return otherLab();
      if (!confirmed(id, after)) return end("failed", `Step ${step + 1} did not work. ${NOT_CONFIRMED[id]}`);
      if (step < STEPS.length - 1) {
        if (signal.aborted) {
          step += 1;
          return stopped();
        }
        report({ phase: "pausing", step: step + 1, message: `Step ${step + 1} is done. Step ${step + 2} is next.` });
        await tools.wait(PAUSE_MS, signal);
      }
    }
    return end("done", "All four steps ran. SENTINEL blocked the attacker and tested the block.");
  } catch (error) {
    if (error instanceof Error && error.name === "LabReplaced") return otherLab();
    const why = error instanceof Error ? error.message : "The server did not answer.";
    return end("failed", `Step ${step + 1} could not be completed. ${why}`);
  }
}
