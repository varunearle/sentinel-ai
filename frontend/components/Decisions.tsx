import type { Action, Decision, LabState } from "@/lib/api";
import { nameOf } from "@/lib/describe";
import { inForce, isPending, target } from "@/lib/story";
import { useSettled } from "@/lib/useSettled";

type Props = {
  lab: LabState;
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

export function Decisions({ lab, busy, blocked, now, onDecide }: Props) {
  const pending = lab.actions.filter(isPending);
  const active = lab.actions.filter(inForce);
  // Spoken when it changes. The countdown is left out, or it would be read every second.
  const spoken = [
    ...pending.map((a) => `Your decision is needed about ${target(a.source_ip, lab)}.`),
    ...active.map((a) => `${nameOf(a.source_ip, lab.home)} is ${a.kind === "block" ? "blocked" : "diverted"}.`),
  ].join(" ");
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
      className={`panel decisions ${pending.length > 0 ? "waiting-owner" : active.length === 0 ? "nothing" : ""}`}
      aria-labelledby="decide-title"
    >
      <h2 id="decide-title">{pending.length > 0 ? "Your decision is needed" : "Your controls"}</h2>
      <p className="hidden" role="status">
        {spoken}
      </p>
      {pending.length + active.length === 0 && (
        <p className="muted">
          Nothing is blocked or diverted. Undo, Approve and Reject appear here when SENTINEL acts or needs your answer.
        </p>
      )}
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
              {action.kind === "block" ? timeLeft(action, now) : "Camera requests go to the fake camera."} {tested(action)}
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
