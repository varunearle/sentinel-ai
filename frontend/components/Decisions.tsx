import type { Action, Decision, LabState } from "@/lib/api";
import type { DemoState } from "@/lib/demo";
import { nameOf } from "@/lib/describe";
import { goingOn, partOf, PARTS, progressOf, type DemoClock } from "@/lib/goingOn";
import { inForce, isPending, target } from "@/lib/story";
import { useSettled } from "@/lib/useSettled";

type Props = {
  lab: LabState;
  demo: DemoState;
  clock: DemoClock;
  busy: string | null;
  blocked: boolean;
  now: number;
  onDecide: (id: string, decision: Decision) => void;
};

function timeLeft(action: Action, now: number): string {
  if (!action.expires_at) return "No time limit.";
  const seconds = Math.max(0, Math.round((Date.parse(action.expires_at) - now) / 1000));
  return `${Math.floor(seconds / 60)} min ${String(seconds % 60).padStart(2, "0")} s left.`;
}

function tested(action: Action): string {
  const check = action.checks.at(-1);
  if (!check) return "Not tested yet.";
  return check.passed ? `Tested: the request was ${check.actual}.` : `Test failed: got ${check.actual}.`;
}

/** What is going on, and the owner's answers to it. */
export function Decisions({ lab, demo, clock, busy, blocked, now, onDecide }: Props) {
  const pending = lab.actions.filter(isPending);
  const active = lab.actions.filter(inForce);
  // Spoken when it changes. The countdown is left out, or it would be read every second.
  const spoken = [
    ...pending.map((a) => `Your decision is needed about ${target(a.source_ip, lab)}.`),
    ...active.map((a) => `${nameOf(a.source_ip, lab.home)} is ${a.kind === "block" ? "blocked" : "diverted"}.`),
  ].join(" ");
  const part = partOf(demo);
  const progress = progressOf(demo, clock, now);
  const off = busy !== null || blocked;
  const settled = useSettled([...pending, ...active].map((a) => `${a.id} ${a.status}`).join());
  // Not "disabled" while it settles, so somebody using the keyboard keeps their place.
  const press = (id: string, decision: Decision) => ({
    disabled: off,
    "aria-disabled": !settled || undefined,
    onClick: () => settled && onDecide(id, decision),
  });
  return (
    <section
      className={`panel decisions ${pending.length > 0 ? "waiting-owner" : ""}`}
      aria-labelledby="decide-title"
    >
      <div className="going">
        <h2 id="decide-title">{pending.length > 0 ? "Your decision is needed" : "What is going on"}</h2>
        {progress && <span className="progress">{progress}</span>}
      </div>
      {part !== null && (
        <div className="demo-parts" aria-hidden="true">
          {Array.from({ length: PARTS }, (_, i) => (
            <i key={i} className={i < part || demo.phase === "done" ? "past" : i === part ? "current" : ""} />
          ))}
        </div>
      )}
      <p className="hidden" role="status">
        {spoken}
      </p>
      {pending.length === 0 && <p className="now">{goingOn(lab, demo)}</p>}
      <ul>
        {pending.map((action) => (
          <li key={action.id}>
            <p>
              <strong>
                {action.kind === "block" ? "Block" : "Divert"} {target(action.source_ip, lab)}?
              </strong>{" "}
              Score {action.score}. Household devices need your approval.
            </p>
            <span className="choices">
              <button type="button" className="primary" {...press(action.id, "approve")}>
                Approve
              </button>
              <button type="button" {...press(action.id, "reject")}>
                Reject
              </button>
            </span>
          </li>
        ))}
        {active.map((action) => (
          <li key={action.id}>
            <p>
              <strong>
                {nameOf(action.source_ip, lab.home)}: {action.kind === "block" ? "blocked" : "diverted"}
              </strong>{" "}
              {action.kind === "block" && timeLeft(action, now)} {tested(action)}
            </p>
            <button type="button" {...press(action.id, "undo")}>
              Undo {action.kind === "block" ? "block" : "diversion"}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
