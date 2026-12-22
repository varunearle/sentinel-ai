import type { LabState } from "@/lib/api";
import { DeviceEntry } from "./DeviceEntry";
import { deviceCheckText, labelOf } from "@/lib/describe";

type Props = {
  lab: LabState;
  busy: string | null;
  onScan: () => void;
  onConnect: (key: string, on: boolean) => void;
  onEvent: (seq: number) => void;
};

export function DevicesTab({ lab, busy, onScan, onConnect, onEvent }: Props) {
  const scanned = lab.last_scan;
  const { status } = lab.device_check;
  return (
    <>
      <div className="bar">
        <p className="muted">
          {deviceCheckText(lab.device_check)} Every new home is checked by itself. The fake camera is weak on purpose and not
          counted.{" "}
          {scanned && status !== "failed" &&
            `Check ${scanned.number} tried ${scanned.addresses_tried} addresses with ${scanned.probes_sent} probes in ${scanned.duration_ms} ms. ${scanned.devices_answered} devices answered.`}
        </p>
        <button type="button" className="primary" onClick={onScan} disabled={busy !== null}>
          {busy === "owner-scan" ? "Checking" : "Check devices again"}
        </button>
      </div>
      {(status === "failed" || status === "partial") && (
        <p className="flag" role="status">
          {status === "failed" ? "The last check did not finish. Anything listed below is from an earlier check." : "At least one device could not be checked."}{" "}
          Press the button to try again.
        </p>
      )}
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
        {lab.home.filter((d) => !lab.live || d.real_ip === null && !d.label.startsWith("Unknown")).map((device) => (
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
