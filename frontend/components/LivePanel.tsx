import type { LabState, LiveInfo } from "@/lib/api";
import { clockTime, howItEnded, isReal, whatHappened } from "@/lib/describe";

type Props = {
  lab: LabState;
  live: LiveInfo;
  busy: string | null;
  blocked: boolean;
  onReset: () => void;
  onCamera: (on: boolean) => void;
};

const CAMERA_NOTE: Record<string, string> = {
  off: "The camera is off. The other laptop sees an off screen at the camera's address.",
  live: "On. The Mac's webcam is live. Nothing is recorded or sent off this Mac.",
  test: "On, but no camera could be read on this Mac, so a labelled test picture is shown. It is not a real camera.",
};

/** What to open on the other laptop, the real computers seen, and the webcam switch. */
export function LivePanel({ lab, live, busy, blocked, onReset, onCamera }: Props) {
  const senders = lab.home.filter((d) => d.real_ip);
  const camera = live.camera.status;
  const on = camera !== "off";
  return (
    <section className="attack live-panel" aria-labelledby="live-title">
      <h2 id="live-title">Real computers</h2>
      <p>Open this on the other laptop:</p>
      <p className="live-address">{live.address}</p>
      <p className="muted">This address is the camera. Other devices are at the next-door ports.</p>

      <div className="camera-switch">
        <button
          type="button"
          className={on ? "primary" : ""}
          disabled={busy !== null || blocked}
          aria-pressed={on}
          onClick={() => onCamera(!on)}
        >
          {busy === "camera-on" || busy === "camera-off" ? "Switching" : on ? "Turn camera off" : "Turn camera on"}
        </button>
        <p className={`muted ${camera === "live" ? "camera-live" : ""}`} role="status">
          {CAMERA_NOTE[camera]}
        </p>
      </div>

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
