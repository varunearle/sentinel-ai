import type { AttackStep, Attacker, Scenario } from "@/lib/api";
import { clockTime } from "@/lib/describe";
import { EventLinks } from "./EventLinks";

const STEPS: { id: AttackStep; label: string }[] = [
  { id: "scan", label: "1. Scan the home" },
  { id: "password", label: "2. Try default passwords" },
  { id: "files", label: "3. Open camera files" },
  { id: "token", label: "4. Use the token on the lock" },
];

const NEEDS: Record<AttackStep, string> = {
  scan: "",
  password: "Scan first to find targets.",
  files: "Get into a camera first.",
  token: "Find a token in the camera files first.",
};

type Props = {
  attacker: Attacker;
  busy: string | null;
  onStep: (step: AttackStep) => void;
  onScenario: (name: Scenario) => void;
  onEvent: (seq: number) => void;
};

export function AttackerConsole({ attacker, busy, onStep, onScenario, onEvent }: Props) {
  const next = STEPS.find((s) => !attacker.ready[s.id]);
  const log = [...attacker.log].reverse();

  return (
    <section className="console" aria-labelledby="attack-title">
      <h2 id="attack-title">Play the attacker</h2>
      <p className="muted">
        You control a laptop that joined the home. You see only what devices answer. The steps are fixed and stay inside
        the simulation.
      </p>
      <div className="steps">
        {STEPS.map((step) => (
          <button
            key={step.id}
            type="button"
            disabled={busy !== null || !attacker.ready[step.id]}
            onClick={() => onStep(step.id)}
          >
            {step.label}
          </button>
        ))}
      </div>
      {next && <p className="muted">{NEEDS[next.id]}</p>}

      {log.length > 0 && (
        <ol className="transcript" tabIndex={0} aria-label="What the attacker saw, newest first">
          {log.map((entry) => (
            <li key={`${entry.ts}-${entry.step}`}>
              <h3>
                {STEPS.find((s) => s.id === entry.step)?.label} <span className="muted">{clockTime(entry.ts)}</span>
              </h3>
              {entry.lines.map((line, i) => (
                <div key={line.event ?? `line-${i}`} className="line">
                  <pre>{line.text.trim()}</pre>
                  {line.event !== null && <EventLinks events={[line.event]} onEvent={onEvent} />}
                </div>
              ))}
            </li>
          ))}
        </ol>
      )}

      <h3>Other tests</h3>
      <p className="muted">
        A guest uses the bulb and mistypes a password twice. This should stay at a low score. The speaker test contacts a
        made-up internet address. The infected phone steals a honeytoken and uses it, so SENTINEL has to ask the owner.
      </p>
      <div className="steps">
        <button type="button" disabled={busy !== null} onClick={() => onScenario("guest")}>
          Guest visit
        </button>
        <button type="button" disabled={busy !== null} onClick={() => onScenario("outbound")}>
          Speaker contacts unknown server
        </button>
        <button type="button" disabled={busy !== null} onClick={() => onScenario("phone")}>
          Infected owner&apos;s phone
        </button>
      </div>
    </section>
  );
}
