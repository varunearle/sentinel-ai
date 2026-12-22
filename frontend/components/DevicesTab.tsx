import type { LabState } from "@/lib/api";
import { DeviceEntry } from "./DeviceEntry";
import { labelOf } from "@/lib/describe";

type Props = {
  lab: LabState;
  busy: string | null;
  onScan: () => void;
  onConnect: (key: string, on: boolean) => void;
  onEvent: (seq: number) => void;
};

export function DevicesTab({ lab, busy, onScan, onConnect, onEvent }: Props) {
  const scanned = lab.last_scan;
  const problems = lab.devices.filter((d) => !d.decoy && d.answered_last_scan).flatMap((d) => d.checks).filter((c) => c.result === "found").length;
  return (
    <>
      <div className="bar">
        <p className="muted">
          {scanned
            ? `Scan ${scanned.number} tried ${scanned.addresses_tried} addresses with ${scanned.probes_sent} probes in ${scanned.duration_ms} ms. ${scanned.devices_answered} devices answered. ${problems} ${problems === 1 ? "problem" : "problems"} found, not counting the fake camera.`
            : "SENTINEL checks its own home for weak devices. It learns only what they answer."}
        </p>
        <button type="button" className="primary" onClick={onScan} disabled={busy !== null}>
          {busy === "owner-scan" ? "Checking" : "Check devices for problems"}
        </button>
      </div>
      {!scanned && <p className="empty">Not checked yet, so no problems are listed.</p>}
      {lab.devices.map((device) => (
        <DeviceEntry
          key={device.mac}
          device={device}
          name={lab.home.find((h) => h.ip === device.ip)}
          onEvent={onEvent}
        />
      ))}

      <h3 className="gap">Plug devices in or out</h3>
      <p className="muted">
        What is really connected. The check above cannot see this list, so unplug something and check again to test it.
      </p>
      <ul className="plugs">
        {lab.home.map((device) => (
          <li key={device.key}>
            <span>
              {labelOf(device)} <span className="muted">{device.connected ? "connected" : "not connected"}</span>
            </span>
            <button
              type="button"
              disabled={busy !== null}
              aria-label={`${device.connected ? "Disconnect" : "Connect"} ${labelOf(device)}`}
              onClick={() => onConnect(device.key, !device.connected)}
            >
              {device.connected ? "Disconnect" : "Connect"}
            </button>
          </li>
        ))}
      </ul>
    </>
  );
}
