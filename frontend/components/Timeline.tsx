import type { GatewayEvent, LabState } from "@/lib/api";
import { addressName, clockTime, gatewayDecision, howItEnded, isProbe, withNames } from "@/lib/describe";
import { Address } from "./Address";
import { EventLinks } from "./EventLinks";

type Row = {
  key: string;
  ts: string;
  source: string | null;
  target: string | null;
  /** Said under the affected device when it is not the one that was asked for. */
  asked: string | null;
  text: string;
  result: string;
  events: number[];
  total: number;
};

const RESULT: Record<string, string> = {
  pending_approval: "Waiting for the owner",
  unconfirmed: "Set, test follows",
  active: "Confirmed by a test",
  undone: "Ended by the owner",
  replaced: "Replaced",
};

/** Signals from incidents and decisions from the audit log, oldest first. */
export function timelineRows(lab: LabState): Row[] {
  const byNumber = new Map<number, GatewayEvent>(lab.events.map((e) => [e.seq, e]));
  const signals = lab.incidents.flatMap((incident) =>
    incident.timeline.map((entry): Row => {
      const event = byNumber.get(entry.events[0]);
      return {
        key: `i${incident.number}-${entry.events[0]}`,
        ts: entry.ts,
        source: entry.src_ip,
        target: entry.answered_by ?? entry.dst_ip,
        asked: entry.decision === "divert" ? entry.dst_ip : null,
        text: entry.text,
        result:
          isProbe(entry.rule) || !event ? "Recorded" : `${gatewayDecision(event)}. ${howItEnded(event)}`,
        events: entry.events,
        total: entry.event_count,
      };
    }),
  );
  const decisions = lab.audit.map(
    (entry): Row => ({
      key: `a${entry.number}`,
      ts: entry.ts,
      source: null,
      target: entry.source_ip,
      asked: null,
      text: entry.kind ? `${entry.kind === "block" ? "Block" : "Diversion"}. ${entry.text}` : entry.text,
      result: RESULT[entry.step] ?? entry.step.charAt(0).toUpperCase() + entry.step.slice(1),
      events: entry.events,
      total: entry.events.length,
    }),
  );
  return [...signals, ...decisions].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
}

export function Timeline({ lab, onEvent }: { lab: LabState; onEvent: (seq: number) => void }) {
  const rows = timelineRows(lab);
  const { home } = lab;
  const omitted = lab.incidents.reduce((sum, i) => sum + i.timeline_omitted, 0);
  const older = (lab.audit.at(-1)?.number ?? 1) - 1;
  return (
    <>
      <p className="muted">What happened and how SENTINEL answered, oldest first. Normal traffic is in the gateway log.</p>
      {omitted > 0 && <p className="muted">At least {omitted} incident steps in the middle are not shown.</p>}
      {older > 0 && <p className="muted">{older} older decisions are not shown here. The audit log can load them.</p>}
      {rows.length === 0 ? (
        <p className="empty">Nothing suspicious has happened yet.</p>
      ) : (
        <div className="table" tabIndex={0} role="region" aria-label="Timeline table">
          <table className="wrap">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Source</th>
                <th scope="col">Affected device</th>
                <th scope="col">What happened</th>
                <th scope="col">Result</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.key}>
                  <td>
                    <time dateTime={row.ts}>{clockTime(row.ts)}</time>
                  </td>
                  <td>{row.source ? <Address ip={row.source} home={home} /> : "SENTINEL"}</td>
                  <td>
                    {row.target ? <Address ip={row.target} home={home} /> : "Whole home"}
                    {row.asked && <span className="muted asked">Asked for: {addressName(row.asked, home)}</span>}
                  </td>
                  <td className="details">
                    {withNames(row.text, home)} <EventLinks events={row.events} total={row.total} onEvent={onEvent} />
                  </td>
                  <td className="details narrow">{row.result}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
