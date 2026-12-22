import type { Action, Decision, HomeDevice } from "@/lib/api";
import { addressName, clockTime } from "@/lib/describe";
import { EventLinks } from "./EventLinks";

type Props = {
  actions: Action[];
  home: HomeDevice[];
  busy: string | null;
  /** False just after the list changed, when a button may have moved. */
  settled: boolean;
  onDecide: (id: string, decision: Decision) => void;
  onEvent: (seq: number) => void;
};

function headline(action: Action): string {
  const verb = action.kind === "block" ? "Block" : "Divert";
  switch (action.status) {
    case "pending_approval":
      return `${verb} this household device?`;
    case "active":
      return action.kind === "block" ? "Blocked, confirmed by a test" : "Diverted to the fake camera, confirmed by a test";
    case "unconfirmed":
      return `${verb} is set, but the test did not confirm it`;
    case "rejected":
      return `${verb} rejected by the owner`;
    case "undone":
      return `${verb} undone by the owner`;
    case "expired":
      return `${verb} ended after 15 minutes`;
    case "replaced":
      return action.kind === "divert" ? "Diversion, replaced by a block" : "Block request withdrawn";
  }
}

function effect(action: Action): string {
  if (action.status === "pending_approval")
    return "Nothing has been changed. The policy never acts on a household device by itself.";
  if (action.status !== "active" && action.status !== "unconfirmed") return "";
  if (action.kind === "divert")
    return "Requests to the real camera are answered by the fake camera. The sender is not told. It has no time limit.";
  return `Every request is stopped at the gateway until ${clockTime(action.expires_at ?? "")}. New requests do not extend this.`;
}

function ActionEntry({ action, home, busy, settled, onDecide, onEvent }: Omit<Props, "actions"> & { action: Action }) {
  const waiting = action.status === "pending_approval";
  const inForce = action.status === "active" || action.status === "unconfirmed";
  const check = action.checks.at(-1);
  const text = effect(action);
  const press = (decision: Decision) => ({
    disabled: busy !== null,
    "aria-disabled": !settled || undefined,
    onClick: () => settled && onDecide(action.id, decision),
  });
  return (
    <li className={waiting || inForce ? "action open" : "action"}>
      <div className="bar">
        <strong>{headline(action)}</strong>
        {waiting && (
          <span className="choices">
            <button type="button" className="primary" {...press("approve")}>
              Approve
            </button>
            <button type="button" {...press("reject")}>
              Reject
            </button>
          </span>
        )}
        {inForce && (
          <button type="button" {...press("undo")}>
            Undo {action.kind}
          </button>
        )}
      </div>
      <p>
        Action {action.number} on {addressName(action.source_ip, home)}, at score {action.score}. {text}
      </p>
      {check && (
        <p className={check.passed ? "muted" : "flag"}>
          Last test: expected {check.expected}, got {check.actual}. <EventLinks events={[check.event]} onEvent={onEvent} />
          {action.stopped > 0 && ` ${action.stopped} real ${action.stopped === 1 ? "request" : "requests"} ${action.kind === "block" ? "blocked" : "diverted"} so far.`}
        </p>
      )}
      {action.timing && (
        <p>
          Server processing time: block active {action.timing.enforced_ms.toFixed(3)} ms after the gateway received the fake key,
          confirmed by a test after {action.timing.confirmed_ms.toFixed(3)} ms. <EventLinks events={[action.timing.token_event]} onEvent={onEvent} />{" "}
          <span className="muted">Time inside the server only. No network time, and not a real router.</span>
        </p>
      )}
    </li>
  );
}

export function Response({ actions, ...rest }: Props) {
  if (actions.length === 0) return null;
  return (
    <>
      <h4>What SENTINEL did</h4>
      <ul className="actions">
        {actions.map((action) => (
          <ActionEntry key={action.id} action={action} {...rest} />
        ))}
      </ul>
    </>
  );
}
