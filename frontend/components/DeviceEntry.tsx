import type { Check, Device, HomeDevice } from "@/lib/api";
import { clockTime, labelOf } from "@/lib/describe";
import { EventLinks } from "./EventLinks";

type OnEvent = (seq: number) => void;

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

type Props = { device: Device; name: HomeDevice | undefined; onEvent: OnEvent };

export function DeviceEntry({ device, name, onEvent }: Props) {
  const found = device.checks.filter((c) => c.result === "found");
  const others = device.checks.filter((c) => c.result !== "found");
  const services = device.services.map((s) => `${s.port} ${s.tls ? "encrypted" : "plain"}`).join(", ");

  return (
    <article className={device.answered_last_scan ? "device" : "device gone"}>
      <header>
        <h3>{name ? labelOf(name) : (device.model ?? device.hostname ?? "Unknown device")}</h3>
        <span className="muted">{[device.model, `looks like: ${device.type}`].filter(Boolean).join(", ")}</span>
        {device.decoy && <span className="flag">Weak on purpose, holds nothing real</span>}
        {!device.registered && <span className="flag">Not registered by the owner</span>}
        {!device.answered_last_scan && (
          <span className="flag">Did not answer the last check. Last seen {clockTime(device.last_seen)}</span>
        )}
      </header>
      <dl>
        <div>
          <dt>Status</dt>
          <dd>{device.answered_last_scan ? "Answered the last check" : "Did not answer"}</dd>
        </div>
        <div>
          <dt>IP address</dt>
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

      {device.decoy && found.length > 0 && (
        <p>It shows the same {found.length} problems as the camera it copies. They are bait, not something to fix.</p>
      )}
      {!device.decoy && found.length > 0 && (
        <ul className="findings">
          {found.map((check) => (
            <Finding key={check.id} check={check} onEvent={onEvent} />
          ))}
        </ul>
      )}

      {!device.decoy && found.length === 0 && <p>No problems found by the {device.checks.length} checks.</p>}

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
