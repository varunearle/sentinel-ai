"use client";

import { useState } from "react";
import type { Device, GatewayEvent } from "@/lib/api";
import { addressName, clockTime, howItEnded, whatHappened } from "@/lib/describe";

const ROWS = 60;
const FILTERS = [
  { id: "all", label: "Everything" },
  { id: "home", label: "Home traffic" },
  { id: "sentinel", label: "SENTINEL probes" },
  { id: "stopped", label: "Blocked or diverted" },
] as const;

type Props = { events: GatewayEvent[]; devices: Device[]; onEvent: (seq: number) => void };

function matches(event: GatewayEvent, filter: string): boolean {
  if (filter === "home") return event.origin === "home";
  if (filter === "sentinel") return event.origin !== "home";
  if (filter === "stopped") return event.origin === "home" && event.decision !== "allow";
  return true;
}

export function GatewayLog({ events, devices, onEvent }: Props) {
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["id"]>("all");
  const matching = events.filter((e) => matches(e, filter));
  const rows = matching.slice(-ROWS).reverse();

  return (
    <section aria-labelledby="log-title">
      <div className="bar">
        <h2 id="log-title">Gateway log</h2>
        <div className="filters" role="group" aria-label="Filter the log">
          {FILTERS.map((f) => (
            <button key={f.id} type="button" aria-pressed={filter === f.id} onClick={() => setFilter(f.id)}>
              {f.label}
            </button>
          ))}
        </div>
      </div>
      <p className="muted">
        Every request between devices passes through the gateway and is stored here. Showing {rows.length} of{" "}
        {matching.length} loaded, newest first.
      </p>
      {rows.length === 0 ? (
        <p className="empty">No traffic yet. Normal home traffic starts within a few seconds.</p>
      ) : (
        <div className="table" tabIndex={0} role="region" aria-label="Gateway log table">
          <table>
            <thead>
              <tr>
                <th scope="col">Event</th>
                <th scope="col">Time</th>
                <th scope="col">From</th>
                <th scope="col">To</th>
                <th scope="col">Request</th>
                <th scope="col">Result</th>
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
                  <td>{addressName(event.src_ip, devices)}</td>
                  <td>{addressName(event.dst_ip, devices)}</td>
                  <td>{whatHappened(event)}</td>
                  <td>{howItEnded(event)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
