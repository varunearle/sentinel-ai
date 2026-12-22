"use client";

import { useState } from "react";
import type { GatewayEvent, HomeDevice, Incident } from "@/lib/api";
import { answeredBy, clockTime, gatewayDecision, howItEnded, reached, sentBy, whatHappened } from "@/lib/describe";
import { incidentOf } from "@/lib/flows";
import { Address } from "./Address";

const ROWS = 60;
const FILTERS = [
  { id: "all", label: "Everything" },
  { id: "home", label: "Home traffic" },
  { id: "sentinel", label: "SENTINEL probes" },
  { id: "stopped", label: "Blocked or diverted" },
] as const;

type Props = { events: GatewayEvent[]; home: HomeDevice[]; incidents: Incident[]; onEvent: (seq: number) => void };

function matches(event: GatewayEvent, filter: string): boolean {
  if (filter === "home") return event.origin === "home";
  if (filter === "sentinel") return event.origin !== "home";
  if (filter === "stopped") return event.origin === "home" && event.decision !== "allow";
  return true;
}

export function GatewayLog({ events, home, incidents, onEvent }: Props) {
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["id"]>("all");
  const matching = events.filter((e) => matches(e, filter));
  const rows = matching.slice(-ROWS).reverse();
  const answerer = (event: GatewayEvent) => {
    const ip = answeredBy(event);
    return ip ? <Address ip={ip} home={home} /> : "Nobody";
  };

  return (
    <>
      <div className="bar">
        <p className="muted">
          Every request passes through the gateway and is stored. Showing {rows.length} of {matching.length} loaded,
          newest first.
        </p>
        <div className="filters" role="group" aria-label="Filter the log">
          {FILTERS.map((f) => (
            <button key={f.id} type="button" aria-pressed={filter === f.id} onClick={() => setFilter(f.id)}>
              {f.label}
            </button>
          ))}
        </div>
      </div>
      {rows.length === 0 ? (
        <p className="empty">No traffic yet. Normal home traffic starts within a few seconds.</p>
      ) : (
        <div className="table" tabIndex={0} role="region" aria-label="Gateway log table">
          <table className="log">
            <thead>
              <tr>
                <th scope="col">Event</th>
                <th scope="col">Time</th>
                <th scope="col">Source</th>
                <th scope="col">Asked for</th>
                <th scope="col">Request</th>
                <th scope="col">Gateway decision</th>
                <th scope="col">Reached it</th>
                <th scope="col">Answered by</th>
                <th scope="col">Result</th>
                <th scope="col">Incident</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((event) => (
                <tr key={event.seq}>
                  <td>
                    <button
                      type="button"
                      className="link"
                      onClick={() => onEvent(event.seq)}
                      aria-label={`Show event ${event.seq}`}
                    >
                      {event.seq}
                    </button>
                  </td>
                  <td>{clockTime(event.ts)}</td>
                  <td>
                    <Address ip={event.src_ip} home={home} />
                    {event.origin === "verifier" && <span className="muted" title={sentBy(event)}> (SENTINEL test)</span>}
                  </td>
                  <td>
                    <Address ip={event.dst_ip} home={home} />
                  </td>
                  <td>{whatHappened(event)}</td>
                  <td className={`decision ${event.decision}`}>{gatewayDecision(event)}</td>
                  <td>{reached(event)}</td>
                  <td>{answerer(event)}</td>
                  <td>{howItEnded(event)}</td>
                  <td>{incidentOf(event, incidents) ?? "None"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
