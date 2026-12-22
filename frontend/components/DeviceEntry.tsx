import type { Check, Device } from "@/lib/api";
import { clockTime, deviceName } from "@/lib/describe";

type OnEvent = (seq: number) => void;

function EventLinks({ events, onEvent }: { events: number[]; onEvent: OnEvent }) {
  if (events.length === 0) return null;
  return (
    <span className="evidence">
      Events{" "}
      {events.map((seq) => (
        <button key={seq} type="button" className="link" onClick={() => onEvent(seq)} aria-label={`Show event ${seq}`}>
          {seq}
        </button>
      ))}
    </span>
  );
}

function Finding({ check, onEvent }: { check: Check; onEvent: OnEvent }) {
  return (
    <li className={`finding ${check.severity}`}>
      <h4>
        {check.title} <span className="severity">{check.severity}</span>
      </h4>
      <p>
        {check.evidence} <EventLinks events={check.events} onEvent={onEvent} />
      </p>
      <p>
        <strong>Fix:</strong> {check.fix}
      </p>
      <p className="muted">OWASP IoT Top 10 (2018): {check.owasp}</p>
    </li>
  );
}

const CONFIDENCE = {
  high: "High confidence, three clues agree",
  medium: "Medium confidence",
  low: "Low confidence",
  none: "No clues",
};
const OTHER_RESULT = { passed: "Passed", not_applicable: "Not applicable" } as const;

export function DeviceEntry({ device, onEvent }: { device: Device; onEvent: OnEvent }) {
  const found = device.checks.filter((c) => c.result === "found");
  const others = device.checks.filter((c) => c.result !== "found");
  const services = device.services.map((s) => `${s.port} ${s.tls ? "encrypted" : "plain"}`).join(", ");

  return (
    <article className={device.answered_last_scan ? "device" : "device gone"}>
      <header>
        <h3>{deviceName(device)}</h3>
        <span className="muted">{device.type}</span>
        {!device.registered && <span className="flag">Not registered by the owner</span>}
        {!device.answered_last_scan && (
          <span className="flag">Did not answer the last scan. Last seen {clockTime(device.last_seen)}</span>
        )}
      </header>
      <dl>
        <div>
          <dt>Address</dt>
          <dd>{device.ip}</dd>
        </div>
        <div>
          <dt>Hardware</dt>
          <dd>{device.mac}</dd>
        </div>
        <div>
          <dt>Open ports</dt>
          <dd>{services || "none found"}</dd>
        </div>
        <div>
          <dt>Firmware</dt>
          <dd>{device.firmware ?? "not reported"}</dd>
        </div>
      </dl>

      {found.length > 0 && (
        <ul className="findings">
          {found.map((check) => (
            <Finding key={check.id} check={check} onEvent={onEvent} />
          ))}
        </ul>
      )}

      <details>
        <summary>
          {CONFIDENCE[device.confidence]}. {others.length} other {others.length === 1 ? "check" : "checks"}.
        </summary>
        <ul>
          {device.clues.map((clue) => (
            <li key={`${clue.kind}-${clue.events.join()}`}>
              {clue.text}. <EventLinks events={clue.events} onEvent={onEvent} />
            </li>
          ))}
          {others.map((check) => (
            <li key={check.id}>
              {check.title}: {OTHER_RESULT[check.result as keyof typeof OTHER_RESULT]}. {check.evidence}{" "}
              <EventLinks events={check.events} onEvent={onEvent} />
            </li>
          ))}
        </ul>
      </details>
    </article>
  );
}
