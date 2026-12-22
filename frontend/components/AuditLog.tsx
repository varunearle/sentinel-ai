"use client";

import { useEffect, useState } from "react";
import type { AuditEntry, LabState } from "@/lib/api";
import { addressName, clockTime, withNames } from "@/lib/describe";
import { EventLinks } from "./EventLinks";

type Props = {
  lab: LabState;
  readAudit: () => Promise<AuditEntry[]>;
  onEvent: (seq: number) => void;
};

type Row = Omit<AuditEntry, "number" | "action"> & { key: string; number: number | null; action: number | null };

const STEP: Record<string, string> = {
  pending_approval: "waiting for the owner",
  unconfirmed: "set, not yet confirmed",
  active: "confirmed",
};

/** Detections, reports and the reset have their own records. They are shown between the decisions. */
export function otherRecords(lab: LabState): Row[] {
  const none = { number: null, action: null, kind: null, source_ip: null };
  const detections = lab.incidents.flatMap((incident) =>
    incident.timeline.map((entry) => ({
      ...none,
      key: `d${incident.number}-${entry.events[0]}`,
      ts: entry.ts,
      actor: "detector",
      source_ip: entry.src_ip,
      step: "detected",
      text: `Incident ${incident.number}. ${entry.text}.`,
      events: entry.events.slice(0, 1),
    })),
  );
  const reports = lab.investigations.map((report) => ({
    ...none,
    key: `r${report.incident}`,
    ts: report.started_at,
    actor: "investigator",
    source_ip: report.target_ip,
    step: "investigated",
    text: `${report.made_by === "ai" ? "AI-generated" : "Rule-based"} report on incident ${report.incident}, latest version.`,
    events: [],
  }));
  const reset = lab.reset_at
    ? [
        {
          ...none,
          key: "reset",
          ts: lab.reset_at,
          actor: "visitor",
          step: "reset",
          text: "The lab was reset. All earlier records were deleted.",
          events: [],
        },
      ]
    : [];
  return [...detections, ...reports, ...reset];
}

export function AuditLog({ lab, readAudit, onEvent }: Props) {
  const { audit: entries, home } = lab;
  const [full, setFull] = useState<AuditEntry[] | null>(null);
  const [failed, setFailed] = useState(false);
  const total = entries[0]?.number ?? 0;
  const newest = full?.[0]?.number ?? 0;
  // New entries arrive with every poll. The full copy fills in what is older.
  const decisions = full && newest <= total ? [...entries.filter((e) => e.number > newest), ...full] : entries;

  const rows: Row[] = [...decisions.map((e) => ({ ...e, key: `a${e.number}` })), ...otherRecords(lab)].sort(
    (a, b) => Date.parse(b.ts) - Date.parse(a.ts) || (b.number ?? 0) - (a.number ?? 0),
  );

  // After a reset the numbers start again, so an old copy must go.
  useEffect(() => {
    if (total < newest) setFull(null);
  }, [total, newest]);

  const showAll = () => {
    setFailed(false);
    readAudit().then(setFull, () => setFailed(true));
  };

  return (
    <>
      <div className="bar">
        <p className="muted">
          Detections, reports, decisions, tests, approvals, undos and expiries, newest first. Numbered entries are only
          added, never changed. A reset deletes the whole lab.
        </p>
        {decisions.length < total && (
          <button type="button" onClick={showAll}>
            Load all {total} decisions
          </button>
        )}
      </div>
      {failed && <p className="notice">The full log could not be loaded. Try again.</p>}
      {rows.length === 0 ? (
        <p className="empty">Nothing has been decided yet.</p>
      ) : (
        <div className="table" tabIndex={0} role="region" aria-label="Audit log table">
          <table className="wrap">
            <thead>
              <tr>
                <th scope="col">No.</th>
                <th scope="col">Time</th>
                <th scope="col">By</th>
                <th scope="col">About</th>
                <th scope="col">Step</th>
                <th scope="col">Details</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((entry) => (
                <tr key={entry.key}>
                  <td>{entry.number ?? ""}</td>
                  <td>
                    <time dateTime={entry.ts}>{clockTime(entry.ts)}</time>
                  </td>
                  <td>{entry.actor}</td>
                  <td className="details narrow">
                    {entry.action && `${entry.kind === "block" ? "Block" : "Diversion"} ${entry.action}, `}
                    {entry.source_ip ? addressName(entry.source_ip, home) : "Whole lab"}
                  </td>
                  <td>{STEP[entry.step] ?? entry.step}</td>
                  <td className="details">
                    {withNames(entry.text, home)} <EventLinks events={entry.events} onEvent={onEvent} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
