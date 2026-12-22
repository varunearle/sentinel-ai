import type { LabState } from "@/lib/api";
import { deviceCheckShort, nameOf } from "@/lib/describe";
import { worstIncident } from "@/lib/story";

const LEVELS = [
  { at: 25, label: "Alert" },
  { at: 50, label: "Divert" },
  { at: 80, label: "Block" },
];
const SEVERITY = { monitor: "Low", alert: "Alert", high: "High", critical: "Critical" };

export function ScorePanel({ lab }: { lab: LabState }) {
  const incident = worstIncident(lab);
  const score = incident?.score ?? 0;
  const severity = incident ? (SEVERITY[incident.severity] ?? incident.severity) : "Quiet";
  return (
    <section className={`panel risk ${incident?.severity ?? "monitor"}`} aria-labelledby="risk-title">
      <div className="risk-top">
        <h2 id="risk-title">Risk score</h2>
        <p className="device-check">{deviceCheckShort(lab.device_check)}</p>
      </div>
      <p className="value">
        <strong>{score}</strong> <span>of 100</span> <b className="severity">{severity}</b>
      </p>
      <div className="gauge" aria-hidden="true">
        <i style={{ width: `${Math.min(100, Math.max(0, score))}%` }} />
        {LEVELS.map((l) => (
          <span key={l.at} style={{ left: `${l.at}%` }}>
            {l.label}
          </span>
        ))}
      </div>
      <p className="muted">
        {incident
          ? `Highest incident: ${incident.sources.map((ip) => nameOf(ip, lab.home)).join(" and ")}. `
          : "No incident is open. "}
        A warning level, not a probability.
      </p>
    </section>
  );
}
