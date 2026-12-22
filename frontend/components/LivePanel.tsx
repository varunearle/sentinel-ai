import type { LabState, LiveInfo } from "@/lib/api";
import { clockTime, howItEnded, isReal, whatHappened } from "@/lib/describe";

type Props = { lab: LabState; live: LiveInfo; busy: string | null; blocked: boolean; onReset: () => void };

/** What to open on the other laptop, and which real computers have sent something. */
export function LivePanel({ lab, live, busy, blocked, onReset }: Props) {
  const senders = lab.home.filter((d) => d.real_ip);
  return (
    <section className="attack live-panel" aria-labelledby="live-title">
      <h2 id="live-title">Real computers</h2>
      <p>Open this on the other laptop:</p>
      <p className="live-address">{live.address}</p>
      {senders.length === 0 ? (
        <p role="status">No computer has sent a request yet.</p>
      ) : (
        <ul className="live-senders" role="status">
          {senders.map((device) => {
            const last = lab.events.findLast((e) => isReal(e) && e.src_ip === device.ip);
            return (
              <li key={device.key}>
                <strong>{device.label}</strong>
                Real address <b>{device.real_ip}</b>
                {last && (
                  <p className="muted">
                    Last request at {clockTime(last.ts)}: {whatHappened(last)}. {howItEnded(last)}.
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {live.refused.length > 0 && (
        <p className="flag">No place left, so these got no answer: {live.refused.join(", ")}. Press Start fresh to free the places.</p>
      )}
      <button type="button" onClick={onReset} disabled={busy === "reset" || blocked}>
        {busy === "reset" ? "Starting fresh" : "Start fresh"}
      </button>
    </section>
  );
}
