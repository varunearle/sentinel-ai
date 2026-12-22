"use client";

import { useEffect, useState } from "react";
import type { AuditEntry } from "@/lib/api";
import { clockTime } from "@/lib/describe";
import { EventLinks } from "./EventLinks";

type Props = {
  entries: AuditEntry[];
  readAudit: () => Promise<AuditEntry[]>;
  onEvent: (seq: number) => void;
};

const STEP: Record<string, string> = {
  pending_approval: "waiting for the owner",
  unconfirmed: "set, not yet confirmed",
  active: "confirmed",
};

export function AuditLog({ entries, readAudit, onEvent }: Props) {
  const [full, setFull] = useState<AuditEntry[] | null>(null);
  const [failed, setFailed] = useState(false);
  const total = entries[0]?.number ?? 0;
  const newest = full?.[0]?.number ?? 0;
  // New entries arrive with every poll. The full copy fills in what is older.
  const rows = full && newest <= total ? [...entries.filter((e) => e.number > newest), ...full] : entries;

  // After a reset the numbers start again, so an old copy must go.
  useEffect(() => {
    if (total < newest) setFull(null);
  }, [total, newest]);

  const showAll = () => {
    setFailed(false);
    readAudit().then(setFull, () => setFailed(true));
  };

  return (
    <section aria-labelledby="audit-title">
      <div className="bar">
        <h2 id="audit-title">Audit log</h2>
        {rows.length < total && (
          <button type="button" onClick={showAll}>
            Show all {total}
          </button>
        )}
      </div>
      <p className="muted">Every decision, test, approval, undo and expiry. Entries are added and never changed.</p>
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
                <th scope="col">Action</th>
                <th scope="col">Step</th>
                <th scope="col">Details</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((entry) => (
                <tr key={entry.number}>
                  <td>{entry.number}</td>
                  <td>
                    <time dateTime={entry.ts}>{clockTime(entry.ts)}</time>
                  </td>
                  <td>{entry.actor}</td>
                  <td>{entry.action ? `${entry.action}, ${entry.kind} ${entry.source_ip}` : "none"}</td>
                  <td>{STEP[entry.step] ?? entry.step}</td>
                  <td className="details">
                    {entry.text} <EventLinks events={entry.events} onEvent={onEvent} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
