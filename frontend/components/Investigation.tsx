import type { Action, Claim, HomeDevice, Investigation as Report } from "@/lib/api";
import { addressName, clockTime, withNames } from "@/lib/describe";
import { inForce, isPending } from "@/lib/story";
import { EventLinks } from "./EventLinks";

type OnEvent = (seq: number) => void;
type Props = {
  report: Report;
  actions: Action[];
  home: HomeDevice[];
  busy: string | null;
  aiAvailable: boolean;
  newerEvidence: boolean;
  onInvestigate: () => void;
  onEvent: OnEvent;
};

const RECOMMENDED: Record<string, string> = {
  monitor: "keep watching",
  alert: "alert the owner",
  divert: "divert to the fake camera",
  block: "block",
  request_approval: "ask the owner to approve a block",
};
const inWords = (action: string) => RECOMMENDED[action] ?? action;

function Claims({ claims, home, onEvent }: { claims: Claim[]; home: HomeDevice[]; onEvent: OnEvent }) {
  return (
    <ul className="claims">
      {claims.map((claim, i) => (
        <li key={i}>
          {withNames(claim.text, home)} <EventLinks events={claim.events} onEvent={onEvent} />
        </li>
      ))}
    </ul>
  );
}

/** What counts now: the response in force, else an open question, else the newest one. */
const mainAction = (actions: Action[]): Action | undefined =>
  actions.find(inForce) ?? actions.find(isPending) ?? actions[0];

function whatWasDone(action: Action | undefined): string {
  if (!action) return "The policy engine took no action at this score.";
  const what = action.kind === "block" ? "block" : "diversion";
  const by = action.household ? "with the owner's approval" : "by itself";
  if (action.status === "pending_approval") return `The policy engine is waiting for the owner before any ${what}.`;
  if (action.status === "rejected") return `The owner rejected the ${what}, so nothing was done.`;
  if (!action.enforced_at) return `The request for a ${what} was withdrawn, so nothing was done.`;
  const at = action.enforced_at ? ` at ${clockTime(action.enforced_at)}` : "";
  const ended = action.ended_at ? ` It ended at ${clockTime(action.ended_at)}.` : "";
  return `The policy engine set the ${what} ${by}${at}. It did not wait for this report.${ended}`;
}

export function Investigation(props: Props) {
  const { report, actions, home, busy, aiAvailable, newerEvidence, onInvestigate, onEvent } = props;
  const main = mainAction(actions);
  const check = main?.checks.at(-1);
  const steps = (phase: string) => report.steps.filter((s) => s.phase === phase);
  const { review } = report;

  return (
    <div className="investigation">
      <div className="bar">
        <h4>Investigation report</h4>
        <button type="button" disabled={busy !== null || report.ai_running} onClick={onInvestigate}>
          {report.ai_running ? "AI is working" : "Investigate again"}
        </button>
      </div>
      <p>
        <strong className="source">
          {report.made_by === "ai" ? "AI-generated investigation" : "Rule-based investigation"}
        </strong>{" "}
        <span className="muted">
          {report.made_by === "ai" ? `Written by ${report.model}` : "Written by fixed rules, not by AI"} at{" "}
          {clockTime(report.started_at)}, took {report.duration_ms} ms.
        </span>
      </p>
      {report.ai_note && <p className="muted">{report.ai_note}</p>}
      {report.ai_running && <p className="muted">The AI investigator is reading the evidence. The response is already done.</p>}
      {newerEvidence && <p className="muted">Newer events came in after this report.</p>}

      <h4>What happened</h4>
      <Claims home={home} claims={report.summary} onEvent={onEvent} />
      <p>Confidence: {report.confidence}</p>
      <h4>What is uncertain</h4>
      <Claims home={home} claims={report.uncertain} onEvent={onEvent} />
      <h4>How it was handled, step by step</h4>
      <ol className="loop">
        <li>
          <strong>Observe</strong>
          {steps("observe").map((s, i) => (
            <p key={i}>
              {withNames(s.text, home)} <EventLinks events={s.events} onEvent={onEvent} />
            </p>
          ))}
        </li>
        <li>
          <strong>Investigate</strong>
          {steps("investigate").map((s, i) => (
            <p key={i}>
              <code>{s.tool}</code> {withNames(s.text, home)}
            </p>
          ))}
          {steps("investigate").length === 0 && (
            <p>The report was written from the recorded incident. No further records were looked up.</p>
          )}
        </li>
        <li>
          <strong>Decide</strong>
          <p>
            Recommendation: {inWords(report.recommended_action)}, for {addressName(report.target_ip, home)}.
          </p>
          <p className={review.accepted ? "" : "flag"}>
            Policy engine {review.accepted ? "accepted" : "refused"} it. {withNames(review.reason, home)}
          </p>
        </li>
        <li>
          <strong>Act</strong>
          <p>{whatWasDone(main)}</p>
        </li>
        <li>
          <strong>Verify</strong>
          {check ? (
            <p>
              Test request expected {check.expected}, got {check.actual}. {check.passed ? "Confirmed." : "Not confirmed."}{" "}
              <EventLinks events={[check.event]} onEvent={onEvent} />
            </p>
          ) : (
            <p>Nothing to test, because nothing was enforced.</p>
          )}
        </li>
      </ol>

      <details open>
        <summary>Affected devices and timeline</summary>
        {report.affected_devices.length > 0 && (
          <Claims
            home={home}
            claims={report.affected_devices.map((d) => ({ ...d, text: `${d.ip}: ${d.text}` }))}
            onEvent={onEvent}
          />
        )}
        <Claims home={home} claims={report.timeline} onEvent={onEvent} />
      </details>
      {!aiAvailable && report.made_by === "rules" && (
        <p className="muted">The AI can only read evidence and recommend. Fixed rules decide, with or without it.</p>
      )}
    </div>
  );
}
