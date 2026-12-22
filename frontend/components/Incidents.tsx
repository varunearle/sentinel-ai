import type { Action, Decision, Device, Honeytoken, Incident, Investigation as Report } from "@/lib/api";
import { addressName, clockTime } from "@/lib/describe";
import { EventLinks } from "./EventLinks";
import { Investigation } from "./Investigation";
import { Response } from "./Response";

const MAX_LISTED = 20; // the server sends no more than this

type OnEvent = (seq: number) => void;

function sourceName(ip: string, devices: Device[]): string {
  const device = devices.find((d) => d.ip === ip);
  if (!device) return `${ip}, a device no scan has found yet`;
  return `${addressName(ip, devices)}${device.registered ? "" : ", not registered by the owner"}`;
}

type EntryProps = {
  incident: Incident;
  actions: Action[];
  report: Report | undefined;
  devices: Device[];
  busy: string | null;
  aiAvailable: boolean;
  onDecide: (id: string, decision: Decision) => void;
  onInvestigate: (incident: number) => void;
  onEvent: OnEvent;
};

function IncidentEntry(props: EntryProps) {
  const { incident, actions, report, devices, busy, aiAvailable, onDecide, onInvestigate, onEvent } = props;
  const raised = incident.score > incident.added_points;
  return (
    <article className={`incident ${incident.severity}`}>
      <header>
        <h3>
          Incident {incident.number}: {incident.title}
        </h3>
        <p className="score">
          <strong>{incident.score}</strong> of 100, <span className="severity">{incident.severity}</span>
        </p>
      </header>
      <p>
        From {incident.sources.map((ip) => sourceName(ip, devices)).join(" and ")}. Started{" "}
        {clockTime(incident.opened_at)}, last activity {clockTime(incident.updated_at)}.
      </p>

      <Response actions={actions} devices={devices} busy={busy} onDecide={onDecide} onEvent={onEvent} />
      {report && (
        <Investigation
          report={report}
          actions={actions.filter((a) => a.source_ip === report.target_ip)}
          devices={devices}
          busy={busy}
          aiAvailable={aiAvailable}
          newerEvidence={report.evidence_until !== incident.updated_at}
          onInvestigate={() => onInvestigate(incident.number)}
          onEvent={onEvent}
        />
      )}

      <h4>Timeline</h4>
      <ol className="timeline">
        {incident.timeline.map((entry) => (
          <li key={entry.events[0]}>
            <time dateTime={entry.ts}>{clockTime(entry.ts)}</time>
            <span>
              {entry.text}
              {entry.dst_ip && `, on ${addressName(entry.dst_ip, devices)}`}.{" "}
              <EventLinks events={entry.events} total={entry.event_count} onEvent={onEvent} />
            </span>
          </li>
        ))}
      </ol>
      {incident.timeline_omitted > 0 && (
        <p className="muted">At least {incident.timeline_omitted} steps in the middle are not shown.</p>
      )}

      <h4>How the score was reached</h4>
      <ul className="inputs">
        {incident.inputs.map((input) => (
          <li key={input.rule} className={input.seen ? "" : "unseen"}>
            <span className="points">
              {input.rule === "token_reuse" && input.seen ? `min ${incident.minimum_score}` : `+${input.points}`}
            </span>
            <span>
              {input.title}
              {input.seen ? (
                <>
                  . {input.when} <EventLinks events={input.events} total={input.event_count} onEvent={onEvent} />
                </>
              ) : (
                <> not seen{input.weight > 0 && ` (worth ${input.weight})`}</>
              )}
            </span>
          </li>
        ))}
      </ul>
      <p>
        {incident.added_points} points in total
        {raised ? `, raised to ${incident.score} because a honeytoken was used` : ""}. Each event counts once.
      </p>
      <p className="muted">
        The weights are design choices, not validated values. This shows suspicious behaviour. It does not prove that a
        device is compromised.
      </p>
    </article>
  );
}

function Tokens({ tokens, devices, onEvent }: { tokens: Honeytoken[]; devices: Device[]; onEvent: OnEvent }) {
  return (
    <>
      <h3>Honeytokens</h3>
      {tokens.length >= MAX_LISTED && <p className="muted">Showing {MAX_LISTED}, used ones first.</p>}
      {tokens.length === 0 ? (
        <p className="muted">None handed out. The decoy makes a new one each time its backup file is opened.</p>
      ) : (
        <ul className="tokens">
          {[...tokens].reverse().map((token) => (
            <li key={token.number}>
              Token {token.number}, ending <code>{token.hint}</code>. Taken {clockTime(token.created_at)} by{" "}
              {addressName(token.source_ip, devices)}. <EventLinks events={[token.event]} onEvent={onEvent} />{" "}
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

type Props = Omit<EntryProps, "incident" | "report"> & {
  incidents: Incident[];
  investigations: Report[];
  tokens: Honeytoken[];
};

export function Incidents({ incidents, investigations, tokens, actions, devices, onEvent, ...rest }: Props) {
  const worstFirst = [...incidents].sort((a, b) => b.score - a.score || a.number - b.number);
  return (
    <section aria-labelledby="incidents-title">
      <h2 id="incidents-title">What the owner sees</h2>
      {worstFirst.length === 0 ? (
        <p className="empty">No incidents. Normal home traffic does not raise one.</p>
      ) : (
        worstFirst.map((incident) => (
          <IncidentEntry
            key={incident.number}
            incident={incident}
            actions={actions.filter((a) => incident.sources.includes(a.source_ip))}
            report={investigations.find((r) => r.incident === incident.number)}
            devices={devices}
            onEvent={onEvent}
            {...rest}
          />
        ))
      )}
      <Tokens tokens={tokens} devices={devices} onEvent={onEvent} />
    </section>
  );
}
