// The harder cases and the IoT-23 test, worked out from the recorded files.
// Nothing is typed in by hand.
import afterFinal from "@/public/evidence/accuracy/after-final.json";
import afterTuning from "@/public/evidence/accuracy/after-tuning.json";
import beforeFinal from "@/public/evidence/accuracy/before-final.json";
import beforeTuning from "@/public/evidence/accuracy/before-tuning.json";
import iot23 from "@/public/evidence/accuracy/iot23.json";
import { median } from "./results";

export const FILES = "/evidence/accuracy";
export const dataset = iot23;

type Case = (typeof afterFinal)["cases"][number];
type Run = Case["runs"][number];
const HALVES = {
  final: { before: beforeFinal.cases as Case[], after: afterFinal.cases as Case[] },
  tuning: { before: beforeTuning.cases as Case[], after: afterTuning.cases as Case[] },
};
export type Half = keyof typeof HALVES;
export const measuredAt = { before: beforeFinal.measured_at, after: afterFinal.measured_at };
export const runsPerCase = afterFinal.runs_per_case;

const isNumber = (v: number | null): v is number => typeof v === "number";
export function duration(seconds: number): string {
  if (seconds < 1) return "at once";
  if (seconds < 120) return `${Math.round(seconds)} s`;
  return `${Math.round(seconds / 60)} min`;
}
const middle = (cases: Case[], pick: (r: Run) => number | null) => {
  const known = cases.flatMap((c) => c.runs.map(pick)).filter(isNumber);
  return known.length ? duration(median(known)) : null;
};

function count(cases: Case[]) {
  const attacks = cases.filter((c) => c.attack);
  const normal = cases.filter((c) => !c.attack);
  const caught = attacks.filter((c) => c.caught);
  const blocked = attacks.filter((c) => c.runs.every((r) => r.blocked));
  return {
    caught: `${caught.length} of ${attacks.length}`,
    missed: `${attacks.length - caught.length} of ${attacks.length}`,
    falseAlarms: `${normal.filter((c) => c.false_alarm).length} of ${normal.length}`,
    timeToAlert: middle(caught, (r) => r.alert_after) ?? "No attack was caught",
    blocked: `${blocked.length} of ${attacks.length}`,
    timeToBlock: middle(blocked, (r) => r.block_after) ?? "Nothing was blocked",
  };
}

export const compare = (half: Half) => ({ before: count(HALVES[half].before), after: count(HALVES[half].after) });

const ROW = (c: Case) => ({
  result: c.attack ? (c.caught ? "Caught" : "Missed") : c.false_alarm ? "False alarm" : "Quiet",
  score: Math.max(...c.runs.map((r) => r.score)),
  alert: c.caught ? middle([c], (r) => r.alert_after) : null,
});
export const casesOf = (half: Half) =>
  HALVES[half].after.map((c, i) => ({
    id: c.id,
    title: c.title,
    attack: c.attack,
    before: ROW(HALVES[half].before[i]),
    after: ROW(c),
  }));

export const percent = (share: number | null) => (share === null ? "Does not apply" : `${(share * 100).toFixed(1)}%`);
