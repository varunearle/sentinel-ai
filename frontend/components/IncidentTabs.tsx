import type { Action, Decision, HomeDevice, Honeytoken, Incident, Investigation as Report, LabState } from "@/lib/api";
import { addressName, clockTime } from "@/lib/describe";
import { EventLinks } from "./EventLinks";
import { Investigation } from "./Investigation";
import { Response } from "./Response";
import { useSettled } from "@/lib/useSettled";

// The Investigation and Score tabs. Both list the worst incident first.

const MAX_LISTED = 20; // the server sends no more than this
type OnEvent = (seq: number) => void;

const worstFirst = (incidents: Incident[]) =>
  [...incidents].sort((a, b) => b.score - a.score || a.number - b.number);

function Heading({ incident, home }: { incident: Incident; home: HomeDevice[] }) {
  return (
    <header>
      <h3>
        Incident {incident.number}: {incident.title}
      </h3>
      <p className="score">
        <strong>{incident.score}</strong> of 100, <span className="severity">{incident.severity}</span>
      </p>
      <p className="wide">
        From {incident.sources.map((ip) => addressName(ip, home)).join(" and ")}. Started{" "}
        {clockTime(incident.opened_at)}, last activity {clockTime(incident.updated_at)}.
      </p>
    </header>
  );
}

function Tokens({ tokens, home, onEvent }: { tokens: Honeytoken[]; home: HomeDevice[]; onEvent: OnEvent }) {
  return (
    <>
      <h3>Fake keys (honeytokens)</h3>
      {tokens.length >= MAX_LISTED && <p className="muted">Showing {MAX_LISTED}, used ones first.</p>}
      {tokens.length === 0 ? (
        <p className="muted">None taken. The fake camera makes a new one each time its backup file is opened.</p>
      ) : (
        <ul className="tokens">
          {[...tokens].reverse().map((token) => (
            <li key={token.number}>
              Fake key {token.number}, ending <code>{token.hint}</code>. Taken {clockTime(token.created_at)} by{" "}
              {addressName(token.source_ip, home)}. <EventLinks events={[token.event]} onEvent={onEvent} />{" "}
              {token.uses.length > 0 ? (
                <strong>
                  Used. <EventLinks events={token.uses} onEvent={onEvent} />
                </strong>
              ) : (
                "Not used."
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

type InvestigationProps = {
  lab: LabState;
  busy: string | null;
  onDecide: (id: string, decision: Decision) => void;
  onInvestigate: (incident: number) => void;
  onEvent: OnEvent;
};

export function InvestigationTab({ lab, busy, onDecide, onInvestigate, onEvent }: InvestigationProps) {
  const { home } = lab;
  const settled = useSettled([...lab.incidents.map((i) => i.number), ...lab.actions.map((x) => `${x.id} ${x.status}`)].join());
  return (
    <>
      <p className="muted">
        For each incident, SENTINEL collects the evidence and writes a report. Every number opens the stored event behind
        a statement. The report can only recommend. Fixed rules decide.
      </p>
      {lab.incidents.length === 0 && <p className="empty">No incidents yet. Run the guided demo to create one.</p>}
      {worstFirst(lab.incidents).map((incident) => {
        const actions: Action[] = lab.actions.filter((a) => incident.sources.includes(a.source_ip));
        const report: Report | undefined = lab.investigations.find((r) => r.incident === incident.number);
        return (
          <article key={incident.number} className={`incident ${incident.severity}`}>
            <Heading incident={incident} home={home} />
            {report ? (
              <Investigation
                report={report}
                actions={actions.filter((a) => a.source_ip === report.target_ip)}
                home={home}
                busy={busy}
                aiAvailable={lab.agent.ai !== null}
                newerEvidence={report.evidence_until !== incident.updated_at}
                onInvestigate={() => onInvestigate(incident.number)}
                onEvent={onEvent}
              />
            ) : (
              <p className="muted">No report. SENTINEL investigates from a score of 25.</p>
            )}
            <Response actions={actions} home={home} busy={busy} settled={settled} onDecide={onDecide} onEvent={onEvent} />
          </article>
        );
      })}
      <Tokens tokens={lab.honeytokens} home={home} onEvent={onEvent} />
    </>
  );
}

function ScoreTable({ incident, onEvent }: { incident: Incident; onEvent: OnEvent }) {
  const raised = incident.score > incident.added_points;
  return (
    <>
      <div className="table" tabIndex={0} role="region" aria-label={`Score of incident ${incident.number}`}>
        <table className="wrap">
          <thead>
            <tr>
              <th scope="col">Signal</th>
              <th scope="col">Weight</th>
              <th scope="col">Points</th>
              <th scope="col">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {incident.inputs.map((input) => (
              <tr key={input.rule} className={input.seen ? "" : "unseen"}>
                <td className="details">
                  <strong>{input.title}</strong>
                  <br />
                  {input.when}
                </td>
                <td>{input.rule === "token_reuse" ? "Sets at least 80" : input.weight}</td>
                <td>
                  <strong>
                    {input.rule === "token_reuse" && input.seen ? `At least ${incident.minimum_score}` : input.points}
                  </strong>
                </td>
                <td className="details">
                  {input.seen ? (
                    <EventLinks events={input.events} total={input.event_count} onEvent={onEvent} />
                  ) : (
                    "Not seen"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        The seen signals add up to {incident.added_points}.{" "}
        {raised && `A used fake key raises the score to at least ${incident.minimum_score}. `}
        <strong>Score: {incident.score} of 100.</strong>
      </p>
    </>
  );
}

export function ScoreTab({ lab, onEvent }: { lab: LabState; onEvent: OnEvent }) {
  return (
    <>
      <p>
        The score adds the weight of each signal that was seen. A signal counts once, however often it repeats, and each
        event supports only one signal.
      </p>
      <p>
        25 raises an alert, 50 diverts to the fake camera, 80 blocks an unknown device. A household device always needs the
        owner&apos;s approval.
      </p>
      <p className="muted">
        This is a designed warning level, not the probability of an attack. The weights are design choices, not validated
        values.
      </p>
      {lab.incidents.length === 0 && <p className="empty">The score is 0. No signal has been seen.</p>}
      {worstFirst(lab.incidents).map((incident) => (
        <article key={incident.number} className={`incident ${incident.severity}`}>
          <Heading incident={incident} home={lab.home} />
          <ScoreTable incident={incident} onEvent={onEvent} />
        </article>
      ))}
    </>
  );
}
